# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Service endpoint detachment on quarantine (`pkg/containment/detach.go`): labels used by any Service selector that matches the Pod are removed in the same patch as `ztre/quarantine`, and recorded in the `ztre/original-labels` annotation. The Pod leaves the Service endpoints, the ReplicaSet releases it and starts a clean replacement, and the quarantined Pod keeps running for forensics. `Unquarantine` restores the recorded labels. Lookup failures fail open (quarantine label is still applied). Four unit tests in `pkg/containment/detach_test.go` cover detach, restore, fail-open and the no-selecting-Service case.
- Two-phase containment, phase 1 (`deploy/two-phase/tetragon-quarantine-freeze.yaml`): a cluster-wide Tetragon `TracingPolicy` whose `podSelector` is `ztre/quarantine: "true"`. It selects nothing until ZTRE labels a Pod; from then on BPF LSM hooks (`socket_connect`, `socket_sendmsg`, `socket_recvmsg`) return EPERM for every AF_INET/AF_INET6 socket in the Pod, whatever the binary, without killing processes. The Cilium quarantine (phase 2) follows as before, and removing the label lifts both phases. Netlink and unix sockets are left alone so `kubectl exec` (runc init uses netlink) into the quarantined Pod still works. No agent change is needed; the policy is applied once next to `deploy/cilium-quarantine-policy.yaml`.
- `tests/cluster/service_detach_test.sh`: end-to-end check that a quarantined Pod is removed from EndpointSlices, released by its ReplicaSet (ownerReferences gone), keeps running with zero restarts and the same UID, carries the original-labels annotation, and that the Service keeps answering through the replacement Pod.
- `tests/cluster/comparison_experiment.sh`: runs the same outsider RCE to reverse shell scenario against several response arms and writes `trials.jsonl` and `summary.json` under `evidence/comparison/<timestamp>/`. Arms: `control` (no enforcement), `sigkill` (Tetragon kprobe `tcp_connect` + Sigkill), `override` (Tetragon LSM `socket_connect` + Override), `ztre` (ZTRE quarantine) and `ztre2` (ZTRE two-phase). Per trial it records: attacker connected, how long the attacker could still run commands (the listener sends `echo R<n>` every 100 ms through the shell and records the last reply), time to quarantine label, time until egress to the database is blocked and how (dropped, denied, killed), time until the Cilium drop is in force (TCP handshake from a probe Pod fails), residual ingress, attacker session socket present, restarts, PID 1 unchanged, and Service HTTP status.
- `deploy/comparison/`: experiment fixtures. `workload.yaml` is a copy of vulnerable-web in namespace `ztre-cmp` (NodePort 30081), which must be listed in the agent's `exclude_namespaces`. `tetragon-sigkill.yaml` and `tetragon-override.yaml` are the Tetragon-only baselines. They match `/bin/busybox` because in-kernel `matchBinaries` sees the resolved busybox path, not the `/usr/bin/nc` symlink that events report.

### Changed
- Agent RBAC (`deploy/rbac.yaml`, Helm `ClusterRole`) gains `get`, `list` on `services`, needed for Service endpoint detachment.
- `tests/cluster/soak_test.sh` rewritten (usage `soak_test.sh [duration] [attack_interval]`): scrapes the agent `/metrics` directly through `kubectl port-forward` (Prometheus no longer required; CPU from `process_cpu_seconds_total` deltas, RSS from `process_resident_memory_bytes`), always attacks the newest Running, ready, non-quarantined Pod, polls up to 30 s for the label instead of a fixed 4 s, retires the attacked Pod, and records each attack (`attacks.jsonl`, agent log excerpt) plus a `summary.json` under `evidence/soak/<timestamp>/`.

### Fixed
- Soak test false misses: the old harness could attack a Pod that was already quarantined or terminating and gave the agent only 4 s, which reported 4 of 11 attacks as missed. With the rewritten harness every injected attack is contained (see Validation).

### Validation (lab cluster, k8s v1.30, Tetragon v1.7.1, Cilium)
Evidence is kept outside git under `evidence/`.
- Soak, 60 min, agent `0.5.1-dev`: 11/11 injected attacks contained, label 175–267 ms, agent CPU avg 30 m (peak 35 m), RSS 50.9–54.1 MiB with no upward trend, 279,539 events, 0 dropped events, 0 API errors, 0 agent restarts.
- Service detach: label 173 ms, Pod removed from EndpointSlices 248 ms after the attack, Service HTTP 200 before and after, all 8 checks pass. Before the fix (`v0.5.0`) Service HTTP through a single-replica Deployment failed in 10/10 trials while the Pod was quarantined; with the fix it succeeded in 10/10 (20/20 over two runs).
- Isolation time with and without Service detach is the same (Mann-Whitney U = 94 of 200): `v0.5.0` median 24.4 s (11.7–36.9 s), `0.5.1-dev` median 25.3 s (9.4–39.0 s, 20 trials). The delay is Cilium identity and policy convergence after the label change, not the agent.
- Comparison, 10 trials per arm: Tetragon Sigkill and Override stop the reverse shell before it connects but leave the Pod reachable (ingress 100 %); SIGKILL on the attacker's child process caused no restart and PID 1 was unchanged. ZTRE (one phase) labels the Pod in about 73 ms and cuts ingress and egress for the whole Pod, but the attacker can still run commands for a median 21.8 s (6.5–33.9 s) until Cilium drops the traffic.
- Two-phase (`ztre2`), 10 trials: the attacker receives at most 1 reply (cut within 0.2 s of the attack), egress is denied with EPERM a median 184 ms after the attack (177–218 ms), the Cilium drop follows at a median 21.2 s, with 0 restarts, PID 1 unchanged and Service HTTP 200 in all trials. The phase 1 freeze lifts about 110 ms after the label is removed.

### Known limitations
- Phase 1 freezes network sockets only: local actions the attacker starts in the first ~0.2 s (file writes, encryption) are not stopped.
- In two-phase mode the attacker's shell exits on its own once its socket reads fail, so the live session process is no longer kept for forensics; the Pod, the application and the ZTRE/Tetragon event record are.

## [0.5.0] - 2026-12-06

### Added
- Single-source-of-truth versioning (`VERSION` file, `pkg/version`, `-version` CLI flag, `Dockerfile` `-ldflags` injection, `Makefile`, and `ztre_build_info` Prometheus metric).
- Containment lifecycle management in `pkg/containment`: Kubernetes Pod Informer watch (`StartWatch`) for startup hydration and stale cache eviction on Pod delete or external label removal, Pod-UID-aware deduplication, `Unquarantine` release workflow, per-call API timeout, forensic incident annotations (`ztre/quarantined-at`, `ztre/risk-score`, `ztre/classification`, `ztre/trigger-*`, `ztre/reason`, `ztre/released-*`), and `ztre_quarantined_pods` / `ztre_unquarantine_actions_total` metrics.
- Stream-aware `/readyz` readiness endpoint (`pkg/collector` + `pkg/observability`, `ztre_tetragon_stream_ready` metric) separated from `/healthz` liveness probe.
- Full configuration & policy hot-reloading (`SIGHUP` + SHA-256 content-polling `config.WatchFiles` for ConfigMap symlink swaps), covering `risk_scoring_policy.yaml` (`risk.Engine.Reload`), `exclude_namespaces`, thresholds, and whitelists.
- Automatic baseline report & `auto_whitelist.yaml` publication when `BaselineStore` transitions to `STABLE` (plus live whitelist refresh and shutdown persistence in `shadow` mode).
- GitHub Actions CI workflow (`.github/workflows/ci.yml`) for `go test -race`, `helm lint`, and Docker build verification.

### Changed
- Expanded agent RBAC (`deploy/rbac.yaml` and Helm `ClusterRole`) to `get`, `list`, `watch`, `patch` on `pods` for informer synchronization.
- Unified agent binary, `deploy/ztre-agent-daemonset.yaml`, Helm chart (`charts/ztre`), `README.md`, and `workshop/` manifests/scripts to `v0.5.0`, synced `excludeNamespaces` into Helm `values.yaml` / `configmap.yaml`, and pointed DaemonSet `readinessProbe` to `/readyz`.
- Updated cluster test helpers (`lib/common.sh`, `tests/lib/common.sh`, `tests/cluster/stage5_simulation.sh`) to rely on `v0.5.0` Pod Informer cache eviction by default instead of restarting `ztre-agent`.

## [1.0.0] - 2024-09-27

### Added
- Helm chart packaging (`charts/ztre`) for automated deployment on Kubernetes.
- Configurable Helm values for agent runtime mode (`discovery`, `shadow`, `enforcement`), worker threads, resource limits, and Tetragon socket paths.
- Helm templates for `Namespace`, `ServiceAccount`, `ClusterRole`, `ClusterRoleBinding`, `ConfigMap`, `DaemonSet`, and `CiliumClusterwideNetworkPolicy`.
- Dynamic ConfigMap generation supporting process lineage whitelist, risk scoring policy, and agent configuration.
- Conditional deployment of Cilium quarantine network policy.
- Standard labels and helper templates conforming to Helm best practices.
- Post-install instruction notes (`NOTES.txt`).
- Automated container quarantine via pod labeling and Cilium network policy enforcement.
- Tetragon eBPF event streaming ingestion and real-time risk assessment engine.
