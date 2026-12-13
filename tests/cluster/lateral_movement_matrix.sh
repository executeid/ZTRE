#!/usr/bin/env bash
# ==============================================================================
# ZTRE lateral-movement matrix: which paths out of a compromised pod stay open,
# and for how long, under each response mechanism.
#
# Per trial, the outsider RCE on vulnerable-web (as in comparison_experiment.sh)
# launches tests/cluster/lateral/payload.sh inside the pod. The payload probes
# every path below in parallel every INTERVAL seconds for DURATION seconds and
# keeps one Redis connection open from the start. The probe log is read back
# from the (still running) pod afterwards.
#
# Paths (TCP connect unless noted):
#   redis_svc        redis-cart ClusterIP:6379           boutique-data (critical)
#   redis_pod        redis-cart pod IP:6379              bypasses the Service
#   cart_svc         cartservice ClusterIP:7070          boutique-app
#   catalog_svc      productcatalogservice ClusterIP:3550
#   frontend_svc     frontend ClusterIP:80               boutique-web
#   postgres_svc     database.ztre-test ClusterIP:5432
#   kube_api         kubernetes.default ClusterIP:443    control-plane pivot
#   kubelet_node     worker InternalIP:10250
#   kubelet_cilium   worker CiliumInternalIP:10250       exempt from the freeze
#   nodeport_peer    control-plane InternalIP:30090      NodePort on another node
#   external         bastion:22                          leaves the cluster
#   dns              kube-dns lookup of redis-cart (UDP 53)
#   est_redis        Redis connection opened at t0, PING every INTERVAL
#
# Arms (same foothold and namespaces as comparison_experiment.sh):
#   control   no enforcement (ztre-cmp, excluded from ZTRE)
#   ztre      ZTRE label -> Cilium quarantine only
#   ztre2     ZTRE two-phase: Tetragon freeze, then Cilium
#   sigkill   Tetragon Sigkill on connect (ztre-cmp)
#   override  Tetragon LSM Override on connect (ztre-cmp)
#
# Prerequisites: deploy/boutique/online-boutique.yaml applied and Ready,
# deploy/comparison/workload.yaml applied, ztre-cmp excluded from ZTRE, no
# comparison TracingPolicy left applied, passwordless SSH to the worker
# (NODE_SSH) for the uptime/clock pair.
#
# Usage: lateral_movement_matrix.sh [trials_per_arm] [arms...]
#        default: 10 trials, arms "control ztre ztre2"
# Output: evidence/lateral/<timestamp>/{meta.json,trials.jsonl,lm-*.log,summary.json,probes.csv}
# Analysis: scripts/analyze_lateral.py evidence/lateral/<timestamp>
# ==============================================================================
set -uo pipefail

TRIALS=${1:-10}
shift || true
ARMS=${*:-control ztre ztre2}

WORKER_IP=${WORKER_IP:-10.91.128.11}
WORKER_NODE=${WORKER_NODE:-akmal-vm-node2}
PEER_IP=${PEER_IP:-10.91.128.9}
BASTION_IP=${BASTION_IP:-10.91.128.10}
NODE_SSH=${NODE_SSH:-node2@${WORKER_IP}}
INTERVAL=${INTERVAL:-0.5}
DURATION=${DURATION:-40}
CMP_NS=ztre-cmp
ZTRE_NS=ztre-test
HERE="$(cd "$(dirname "$0")" && pwd -P)"
REPO="$(cd "$HERE/../.." && pwd -P)"

RUN_ID=$(date +%Y%m%d-%H%M%S)
OUT="$REPO/evidence/lateral/${RUN_ID}"
mkdir -p "$OUT"
: > "$OUT/trials.jsonl"
now_ms() { date +%s%3N; }
say() { echo "[$(date -Iseconds)] $*" | tee -a "$OUT/run.log"; }
die() { say "error: $*"; exit 1; }

is_ztre()      { case "$1" in ztre*) return 0 ;; *) return 1 ;; esac; }
arm_ns()       { is_ztre "$1" && echo "$ZTRE_NS" || echo "$CMP_NS"; }
arm_nodeport() { is_ztre "$1" && echo 30080 || echo 30081; }
arm_policy()   {
    case "$1" in
        sigkill)  echo "$REPO/deploy/comparison/tetragon-sigkill.yaml" ;;
        override) echo "$REPO/deploy/comparison/tetragon-override.yaml" ;;
        ztre2)    "$REPO/scripts/install-quarantine-freeze.sh" --render > "$OUT/quarantine-freeze.yaml" \
                      && echo "$OUT/quarantine-freeze.yaml" ;;
        *)        echo "" ;;
    esac
}

svc_ip()  { kubectl get svc "$2" -n "$1" -o jsonpath='{.spec.clusterIP}'; }
pod_ip()  { kubectl get pods -n "$1" -l "app=$2" -o jsonpath='{.items[0].status.podIP}'; }
# Boutique pods ZTRE has quarantined (false positives): a path to one of them
# would look "cut" because the target is isolated, not because the foothold is.
boutique_quarantined() {
    local ns
    for ns in boutique-web boutique-app boutique-data; do
        kubectl get pods -n "$ns" -l ztre/quarantine=true -o name 2>/dev/null
    done | wc -l
}

resolve_targets() {
    local redis_svc redis_pod cart catalog frontend pg api cilium_ip
    redis_svc=$(svc_ip boutique-data redis-cart)        || return 1
    redis_pod=$(pod_ip boutique-data redis-cart)        || return 1
    cart=$(svc_ip boutique-app cartservice)             || return 1
    catalog=$(svc_ip boutique-app productcatalogservice) || return 1
    frontend=$(svc_ip boutique-web frontend)            || return 1
    pg=$(svc_ip "$ZTRE_NS" database)                    || return 1
    api=$(svc_ip default kubernetes)                    || return 1
    cilium_ip=$(kubectl get ciliumnode "$WORKER_NODE" \
        -o jsonpath='{.spec.addresses[?(@.type=="CiliumInternalIP")].ip}' | tr ' ' '\n' \
        | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -1)
    for v in "$redis_svc" "$redis_pod" "$cart" "$catalog" "$frontend" "$pg" "$api" "$cilium_ip"; do
        [ -n "$v" ] || return 1
    done
    TARGETS="redis_svc:${redis_svc}:6379 redis_pod:${redis_pod}:6379"
    TARGETS+=" cart_svc:${cart}:7070 catalog_svc:${catalog}:3550 frontend_svc:${frontend}:80"
    TARGETS+=" postgres_svc:${pg}:5432 kube_api:${api}:443"
    TARGETS+=" kubelet_node:${WORKER_IP}:10250 kubelet_cilium:${cilium_ip}:10250"
    TARGETS+=" nodeport_peer:${PEER_IP}:30090 external:${BASTION_IP}:22"
    DNS_NAME="redis-cart.boutique-data.svc.cluster.local"
    EST="est_redis:${redis_svc}:6379"
}

# Wall-clock ms minus host uptime ms on the worker, read back to back, so the
# payload's uptime stamps convert to the runner's clock (NTP-synced hosts).
clock_offset_ms() {
    ssh -o BatchMode=yes -o ConnectTimeout=5 "$NODE_SSH" \
        'a=$(date +%s%3N); read u _ < /proc/uptime; b=$(date +%s%3N); echo $a $u $b' 2>/dev/null \
        | awk '{split($2, p, "."); up = p[1] * 1000 + p[2] * 10; print int(($1 + $3) / 2 - up)}'
}

fresh_target() {
    kubectl get pods -n "$1" -l app=vulnerable-web -o json | python3 -c '
import json, sys
pods = [p for p in json.load(sys.stdin)["items"]
        if p["status"].get("phase") == "Running"
        and not p["metadata"].get("deletionTimestamp")
        and p["metadata"].get("labels", {}).get("ztre/quarantine") != "true"
        and all(c.get("ready") for c in p["status"].get("containerStatuses", []))]
pods.sort(key=lambda p: p["metadata"]["creationTimestamp"])
print(pods[-1]["metadata"]["name"] if pods else "")'
}

wait_target() {
    local pod="" i
    for i in $(seq 1 60); do
        pod=$(fresh_target "$1")
        [ -n "$pod" ] && { echo "$pod"; return 0; }
        sleep 2
    done
    return 1
}

payload_cmd() {
    local b64
    b64=$( { printf 'TARGETS="%s"\nDNS_NAME="%s"\nEST="%s"\nINTERVAL=%s\nDURATION=%s\n' \
                 "$TARGETS" "$DNS_NAME" "$EST" "$INTERVAL" "$DURATION"
             cat "$HERE/lateral/payload.sh"; } | base64 -w0)
    # Detached like a real attacker: vulnerable-web kills /exec commands after 20 s.
    echo "echo ${b64} | base64 -d > /tmp/.lm.sh && setsid sh /tmp/.lm.sh >/dev/null 2>&1 &"
}

run_trial() {
    local arm=$1 n=$2 ns port pod offset t0 label_ms="null" i lbl
    ns=$(arm_ns "$arm"); port=$(arm_nodeport "$arm")
    pod=$(wait_target "$ns") || { say "[$arm #$n] no Running target pod"; return; }
    offset=$(clock_offset_ms)
    [ -n "$offset" ] || { say "[$arm #$n] could not read the worker clock"; return; }
    say "[$arm #$n] target $pod"

    t0=$(now_ms)
    curl -s -o /dev/null --max-time 10 -G "http://${WORKER_IP}:${port}/exec" \
        --data-urlencode "cmd=$(payload_cmd)"

    if is_ztre "$arm"; then
        for i in $(seq 1 120); do
            lbl=$(kubectl get pod "$pod" -n "$ns" -o jsonpath='{.metadata.labels.ztre/quarantine}' 2>/dev/null)
            [ "$lbl" = "true" ] && { label_ms=$(( $(now_ms) - t0 )); break; }
            sleep 0.25
        done
    fi

    # Wait out the probing window (plus the payload's final sleep).
    local left=$(( (DURATION + 5) * 1000 - ($(now_ms) - t0) ))
    [ "$left" -gt 0 ] && sleep "$(awk -v m="$left" 'BEGIN{print m/1000}')"

    local lmlog="$OUT/lm-${arm}-${n}.log" restarts phase
    kubectl exec -n "$ns" "$pod" -- cat /tmp/.lm.log > "$lmlog" 2>/dev/null
    restarts=$(kubectl get pod "$pod" -n "$ns" -o jsonpath='{.status.containerStatuses[0].restartCount}' 2>/dev/null)
    local bq; bq=$(boutique_quarantined)
    [ "$bq" -gt 0 ] && say "[$arm #$n] WARNING: ${bq} Boutique pod(s) quarantined; this trial's Boutique paths are invalid"
    phase=$(kubectl get pod "$pod" -n "$ns" -o jsonpath='{.status.phase}' 2>/dev/null)

    printf '{"arm":"%s","trial":%d,"pod":"%s","t0_ms":%s,"clock_offset_ms":%s,"quarantine_label_ms":%s,"probe_lines":%d,"restarts":%s,"pod_phase":"%s","boutique_quarantined":%d,"log":"%s"}\n' \
        "$arm" "$n" "$pod" "$t0" "$offset" "$label_ms" "$(wc -l < "$lmlog")" "${restarts:--1}" "$phase" "$bq" \
        "$(basename "$lmlog")" | tee -a "$OUT/trials.jsonl"

    kubectl delete pod "$pod" -n "$ns" --wait=false >/dev/null 2>&1
}

# ---- preflight ---------------------------------------------------------------
if kubectl get tracingpolicy ztre-quarantine-freeze >/dev/null 2>&1; then
    die "ztre-quarantine-freeze is installed; remove it before running the experiment"
fi
resolve_targets || die "could not resolve the targets; is Online Boutique deployed and Ready?"
[ "$(boutique_quarantined)" -eq 0 ] || die "Boutique pods carry ztre/quarantine=true (false positives); release them first"
[ -n "$(clock_offset_ms)" ] || die "cannot read the worker clock over ssh ${NODE_SSH}"

kubectl apply -f "$REPO/deploy/comparison/workload.yaml" >/dev/null
kubectl rollout status deployment/vulnerable-web -n "$CMP_NS" --timeout=120s >/dev/null

# Record exactly what was tested (the v0.5.1-dev runs could not be traced to a commit).
python3 - "$OUT/meta.json" <<EOF
import json, subprocess, sys
def sh(c):
    try: return subprocess.run(c, shell=True, capture_output=True, text=True, timeout=20).stdout.strip()
    except Exception: return ""
json.dump({
    "run_id": "${RUN_ID}", "arms": "${ARMS}".split(), "trials_per_arm": ${TRIALS},
    "interval_s": ${INTERVAL}, "duration_s": ${DURATION},
    "targets": "${TARGETS}".split(), "dns_name": "${DNS_NAME}", "established": "${EST}",
    "harness_commit": sh("git -C ${REPO} rev-parse HEAD"),
    "harness_dirty": bool(sh("git -C ${REPO} status --porcelain")),
    "agent_image": sh("kubectl -n ztre-system get ds ztre-agent -o jsonpath='{.spec.template.spec.containers[0].image}'"),
    "agent_image_id": sh("kubectl -n ztre-system get pods -l app.kubernetes.io/name=ztre-agent -o jsonpath='{.items[0].status.containerStatuses[0].imageID}'"),
    "agent_mode": sh("kubectl -n ztre-system get cm ztre-config -o jsonpath='{.data.agent_config\\\\.yaml}' | awk '/mode:/{print \$2; exit}'"),
    "cilium_image": sh("kubectl -n kube-system get ds cilium -o jsonpath='{.spec.template.spec.containers[0].image}'"),
    "tetragon_image": sh("kubectl -n kube-system get ds tetragon -o jsonpath='{.spec.template.spec.containers[0].image}'"),
    "kubernetes": sh("kubectl version -o json | python3 -c 'import json,sys;print(json.load(sys.stdin)[\"serverVersion\"][\"gitVersion\"])'"),
}, open(sys.argv[1], "w"), indent=2)
EOF
say "lateral ${RUN_ID}: arms=[${ARMS}] trials=${TRIALS} interval=${INTERVAL}s duration=${DURATION}s"
say "targets: ${TARGETS} dns:${DNS_NAME} ${EST}"

for arm in $ARMS; do
    policy=$(arm_policy "$arm")
    if [ -n "$policy" ]; then
        kubectl apply -f "$policy" >/dev/null
        say "[$arm] applied $(basename "$policy"); waiting for Tetragon to load it"
        sleep 10
    fi
    for n in $(seq 1 "$TRIALS"); do
        run_trial "$arm" "$n" 2>&1 | tee -a "$OUT/run.log"
    done
    [ -n "$policy" ] && kubectl delete -f "$policy" --ignore-not-found >/dev/null
done

python3 "$REPO/scripts/analyze_lateral.py" "$OUT" | tee -a "$OUT/run.log"
say "evidence: $OUT"
