#!/usr/bin/env bash
# ==============================================================================
# ZTRE Monitoring Stack Deployment (OpenObserve + OTel Collector)
# Replaces the legacy Prometheus + Grafana stack with OpenObserve unified
# observability (real-time JSON logs, PromQL metrics, and SOC dashboards).
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKER_SSH="${WORKER_SSH:-node2@10.91.128.11}"
ZO_EMAIL="${ZO_EMAIL:-admin@ztre.local}"
ZO_PASSWORD="${ZO_PASSWORD:-ZtreAdmin123!}"
ZO_NODE_PORT="${ZO_NODE_PORT:-30580}"
REPLACE_LEGACY="${REPLACE_LEGACY:-true}"

COLOR_GREEN="\033[0;32m"
COLOR_BLUE="\033[0;34m"
COLOR_YELLOW="\033[0;33m"
COLOR_RESET="\033[0m"
log_info() { echo -e "${COLOR_BLUE}[INFO]${COLOR_RESET} $*"; }
log_warn() { echo -e "${COLOR_YELLOW}[WARN]${COLOR_RESET} $*"; }
log_pass() { echo -e "${COLOR_GREEN}[DONE]${COLOR_RESET} $*"; }

echo "======================================================================"
echo "    ZTRE Monitoring Stack: OpenObserve + OTel Collector               "
echo "======================================================================"

# 1. Pre-stage images onto worker node when running in air-gapped testbed
if command -v docker >/dev/null 2>&1; then
    for img in public.ecr.aws/zinclabs/openobserve:v0.14.6 otel/opentelemetry-collector-contrib:0.114.0; do
        if ! ssh -o BatchMode=yes -o ConnectTimeout=5 "$WORKER_SSH" \
              "sudo -n ctr -n k8s.io images ls -q | grep -q '${img}'" 2>/dev/null; then
            log_info "Pre-staging image onto worker: $img"
            docker pull "$img" >/dev/null 2>&1 || true
            docker save "$img" | ssh -o BatchMode=yes -o StrictHostKeyChecking=no "$WORKER_SSH" \
              'sudo -n ctr -n k8s.io images import -' >/dev/null 2>&1 || true
        fi
    done
else
    log_info "docker not found locally; assuming images already staged or pullable."
fi

# 2. Optionally remove legacy Prometheus + Grafana deployments
if [ "$REPLACE_LEGACY" = "true" ]; then
    log_info "Removing legacy Prometheus + Grafana resources in monitoring namespace..."
    kubectl delete deployment grafana prometheus -n monitoring --ignore-not-found=true >/dev/null 2>&1 || true
    kubectl delete service grafana prometheus -n monitoring --ignore-not-found=true >/dev/null 2>&1 || true
    kubectl delete configmap prometheus-config prometheus-rules grafana-datasources grafana-dashboard-provider ztre-grafana-dashboard -n monitoring --ignore-not-found=true >/dev/null 2>&1 || true
    kubectl delete clusterrolebinding prometheus --ignore-not-found=true >/dev/null 2>&1 || true
    kubectl delete clusterrole prometheus --ignore-not-found=true >/dev/null 2>&1 || true
    kubectl delete serviceaccount prometheus -n monitoring --ignore-not-found=true >/dev/null 2>&1 || true
fi

# 3. Deploy OpenObserve + OTel Collector
log_info "Deploying OpenObserve..."
kubectl apply -f "$SCRIPT_DIR/openobserve-deployment.yaml"

log_info "Deploying OpenTelemetry Collector DaemonSet..."
kubectl apply -f "$SCRIPT_DIR/otel-collector-daemonset.yaml"

log_info "Waiting for OpenObserve to become ready..."
kubectl rollout status deployment/openobserve -n monitoring --timeout=120s

log_info "Waiting for OTel Collector to become ready..."
kubectl rollout status daemonset/otel-collector -n monitoring --timeout=120s

# 4. Provision "ZTRE Security Operations" dashboard via OpenObserve API
WORKER_IP=$(kubectl get nodes -l '!node-role.kubernetes.io/control-plane' -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}')
ZO_URL="http://${WORKER_IP}:${ZO_NODE_PORT}"

log_info "Waiting for OpenObserve API at ${ZO_URL}/healthz..."
for _ in $(seq 1 20); do
    if curl -fsS "${ZO_URL}/healthz" >/dev/null 2>&1; then
        break
    fi
    sleep 1
done

log_info "Provisioning ZTRE Security Operations dashboard..."
python3 - "$ZO_URL" "$ZO_EMAIL" "$ZO_PASSWORD" "$SCRIPT_DIR/ztre-dashboard.json" <<'PY'
import base64
import json
import sys
import urllib.request
import urllib.error

zo_url, email, password, dash_path = sys.argv[1:5]
auth = "Basic " + base64.b64encode(f"{email}:{password}".encode()).decode()

def call(path, method="GET", body=None):
    req = urllib.request.Request(zo_url + path, method=method)
    req.add_header("Authorization", auth)
    if body is not None:
        req.add_header("Content-Type", "application/json")
        req.data = json.dumps(body).encode()
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode())

payload = json.load(open(dash_path))
existing = call("/api/default/dashboards").get("dashboards", [])
match = [d for d in existing if d.get("title") == payload["title"]]

if match:
    did = match[0].get("dashboard_id") or match[0].get("v1", {}).get("dashboardId")
    call(f"/api/default/dashboards/{did}", "PUT", payload)
    print(f"Updated existing dashboard: {did} ({payload['title']})")
else:
    created = call("/api/default/dashboards", "POST", payload)
    did = created.get("v1", {}).get("dashboardId", "unknown")
    print(f"Created dashboard: {did} ({payload['title']})")
PY

echo ""
echo "======================================================================"
log_pass "OpenObserve monitoring stack deployed successfully!"
echo ""
echo "  OpenObserve UI:   ${ZO_URL}"
echo "  Login:            ${ZO_EMAIL} / ${ZO_PASSWORD}"
echo "  Live Logs Stream: Logs -> Stream: ztre_logs (enable Live Tail)"
echo "  Dashboard:        Dashboards -> ZTRE Security Operations"
echo ""
echo "  Next step:"
echo "    Run threat simulation: ./tests/cluster/stage5_simulation.sh"
echo "======================================================================"
