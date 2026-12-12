# Cluster experiments, 2026-12-11

Testbed: two-node K8s 1.30 (Rocky 9, kernel 5.14), Cilium 1.20.1, Tetragon 1.7.1, agent on `akmal-vm-node2`.

## Response mechanisms (10 trials per arm)

Reverse shell through `vulnerable-web`. "Interactive" is how long the attacker could still run commands.

| Arm | Attacker interactive (median) | Egress blocked (median) | Ingress afterwards | Source |
|---|---|---|---|---|
| control | 60.9 s (end of trial) | never | open | `two-phase-*` |
| ZTRE, Cilium only | 21.8 s (6.5-33.9 s) | 24.0 s | blocked | `two-phase-*` |
| ZTRE two-phase | 1 ms (0-1 ms) | 184 ms | blocked | `two-phase-*` |
| Tetragon Sigkill | never connected | connect killed | open | `comparison-4arms-*` |
| Tetragon LSM Override | never connected | connect denied | open | `comparison-4arms-*` |

The quarantine label appears about 70 ms after the attack; Cilium enforcement takes far longer.

## Service detach

Service answered HTTP 200 after quarantine in 0/10 trials on v0.5.0 and 10/10 on v0.5.1-dev.

## Soak

9/9 (10 min, v0.5.0) and 11/11 (60 min, v0.5.1-dev) attacks labelled, no dropped events.
"Contained" in the soak results means the label appeared, not that traffic was already cut.

## Caveats

- v0.5.1-dev was built from an uncommitted tree (`bd122b6-svcdetach`). The `git_commit` field in the soak summaries is the HEAD of the test checkout, not of the image.
- The 2026-12-11 workloads had no `livenessProbe`. Both the Cilium policy and the first freeze policy restarted
  containers that had one. Fixed on 2026-12-12; `two-phase-probe-exempt-2026-12-12-*` (3 trials) re-checks the fixed version:
  interactive 1 ms, egress denied after 181-197 ms.
- All workloads ran in `ztre-test`, rated low criticality. See the open issue below.

## Open issue: quarantine of normal pods

In a namespace with the default asset score (50), a non-whitelisted lineage that opens any file under `/etc/`
scores exactly 70 and is quarantined. Seen on 2026-12-12 for an ordinary container start
(`containerd-shim-runc-v2 -> vulnerable-web`, `/etc/localtime`) and for `kubectl exec`
(`runc -> runc init`, `/etc/ld.so.cache`). Not fixed here.

Raw evidence (logs, per-trial listener output) is under `evidence/` on the bastion and is not tracked in git.
