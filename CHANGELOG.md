# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.2] - 2026-12-14

v0.5.1 was never released; its changes are included here.

### Added
- Two-phase containment (`deploy/tetragon-quarantine-freeze.yaml`, `scripts/install-quarantine-freeze.sh`, Helm `tetragon.quarantineFreeze`, off by default): a Tetragon BPF LSM policy blocks a quarantined Pod's IPv4/IPv6 sockets as soon as the label is applied, without killing processes. Kubelet probe traffic is exempt.
- `tests/cluster/comparison_experiment.sh`: `ztre2` arm, attacker interactive-time and Cilium convergence measurements; results in `docs/experiments/2026-12-11/`.
- Service endpoint detachment on quarantine (`pkg/containment/detach.go`): labels used by any Service selector that matches the Pod are removed in the same patch as `ztre/quarantine`, and recorded in the `ztre/original-labels` annotation. The Pod leaves the Service endpoints, the ReplicaSet releases it and starts a clean replacement, and the quarantined Pod keeps running for forensics. `Unquarantine` restores the recorded labels. Lookup failures fail open (quarantine label is still applied).
- `tests/cluster/service_detach_test.sh`: verifies endpoint removal, ReplicaSet release, replacement serving traffic, and zero restarts.
- Detection of raw network tools (`nc`, `ncat`, `netcat`, `socat`, `telnet`) without an exec flag, as new severity key `network_tool` (85). `nc <host> <port> < /etc/passwd` previously scored as a default process.
- Reverse-shell detection for interpreter one-liners (`python -c`, `perl -e`, `ruby -e/-rsocket`, `php -r`, `node -e`) using sockets, `fsockopen`, `pty.spawn`, `child_process` or `/dev/tcp`; `socat ... exec:`/`system:`; and `nc --exec/--sh-exec/--lua-exec` and combined short flags such as `-nve`.
- `ash`, `tcsh`, `mksh` and `busybox sh`/`busybox ash` count as shells for `bash_spawn`.
- TracingPolicy `sys-file-open-write-legacy` hooks `sys_open`, which musl libc (Alpine, busybox) uses on x86_64. `/etc` writes from Alpine-based containers were not reported before.
- Online Boutique v0.10.7 testbed in tiered namespaces (`deploy/boutique/`) and `tests/cluster/lateral_movement_matrix.sh` with `scripts/analyze_lateral.py`, measuring which lateral paths stay reachable from a quarantined pod.

### Changed
- Context score for `SUSPICIOUS` (parent with no learned children) raised from 50 to 100, equal to `ANOMALOUS`. A web server spawning `sh` was previously trusted more than a known parent spawning an unexpected child.
- Agent RBAC (`deploy/rbac.yaml`, Helm `ClusterRole`) gains `get`, `list` on `services`.
- `tests/cluster/soak_test.sh` rewritten: scrapes the agent `/metrics` directly (Prometheus no longer required), always attacks a fresh Running non-quarantined Pod, waits up to 30 s for the label instead of a fixed 4 s, and records each attack (`attacks.jsonl`, agent log excerpt) plus a `summary.json` in a timestamped evidence directory.

### Fixed
- The quarantine `CiliumClusterwideNetworkPolicy` denied ingress from the local node, so kubelet liveness probes failed and quarantined containers were restarted, losing the forensic state. The local node is now allowed.
- False containment of healthy Pods: `file_write_etc` fired on any `/etc/` open, including reads, so a container start (`/etc/localtime`, `runc init` reading `/etc/ld.so.cache`) or a `kubectl exec` scored 70 in default-criticality namespaces. The TracingPolicy now filters on write flags in the kernel (`Mask` O_WRONLY|O_RDWR|O_CREAT|O_TRUNC), and the agent re-checks the flags and matches the opened path (`SecurityEvent.FilePath`, `FileWrite`) instead of the process command line.
- Alert flood: the unfiltered `sys_close` kprobe was removed. It emitted one event per `close(2)` of every Pod process (about 3.9k alerts per day from one idle web Pod).
- Kprobe events are no longer scored with process rules, so a shell's file activity is not counted as a new shell spawn.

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
