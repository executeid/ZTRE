# Online Boutique testbed

Google's [Online Boutique](https://github.com/GoogleCloudPlatform/microservices-demo)
(v0.10.7, pinned by SHA-256) split into namespaces by tier, so ZTRE's asset
criticality (scored per namespace) varies across the app:

| Namespace | Services | Asset tier (score) | Role in the experiments |
|---|---|---|---|
| `boutique-web` | frontend (NodePort 30090) | low (25) | Benign traffic, lateral target |
| `boutique-app` | ad, cart, checkout, currency, email, payment, productcatalog, recommendation, shipping | high (75) | Benign traffic, lateral targets |
| `boutique-data` | redis-cart | critical (100) | Crown jewel for lateral movement |
| `boutique-load` | loadgenerator (Locust, 10 users) | excluded | Test equipment, not under test |

The tiers are in `config/risk_scoring_policy.yaml`, `deploy/configmap.yaml` and
`charts/ztre/values.yaml`; `boutique-load` is in `exclude_namespaces`.

Boutique has no RCE and most images have no shell, so it is **not** the
foothold. The foothold stays `vulnerable-web` (`ztre-test`, or `ztre-cmp` for the
non-ZTRE arms). Boutique supplies realistic benign behaviour and the internal
services an attacker would move to.

## Files

- `render.py` downloads the pinned upstream manifest, checks its hash, assigns
  namespaces, rewrites service addresses to `svc.ns.svc.cluster.local`, and turns
  `frontend-external` into a NodePort. Standard library only.
- `online-boutique.yaml` is its output. Do not edit it by hand:
  `deploy/boutique/render.py > deploy/boutique/online-boutique.yaml`

## Protocol

The order matters. If the agent is in `enforcement` when Boutique starts, the
startup execs (for example the redis entrypoint spawning a shell) are scored
against a whitelist that has never seen them, and Boutique pods may be
quarantined. That is data, not an accident, so capture it in shadow mode first:

1. **Static-whitelist baseline (shadow).** Set the agent to `shadow`, apply the
   new asset tiers, then `kubectl apply -f deploy/boutique/online-boutique.yaml`.
   Leave the load generator running and record `would_have_action` decisions per
   hour (E5, static arm).
2. **Learning (discovery).** Switch to `discovery`, keep the load running for the
   learning window, and save the generated `auto_whitelist.yaml` with the run.
3. **Learned-whitelist baseline (shadow).** Back to `shadow` with the learned
   whitelist; record decisions per hour again (E5, learned arm). Steps 1-3 also
   give E1 its benign data.
4. **Enforcement.** Switch to `enforcement`, confirm no Boutique pod carries
   `ztre/quarantine=true`, then run the lateral-movement matrix:

   ```bash
   tests/cluster/lateral_movement_matrix.sh 10 control ztre ztre2   # 10 trials per arm
   scripts/analyze_lateral.py evidence/lateral/<run>                # re-run the analysis
   ```

   The harness refuses to start while a Boutique pod is quarantined, and drops a
   trial's Boutique paths if one becomes quarantined during that trial.

Do all runs for one thesis table on a single tagged agent build. `meta.json` in
each run records the agent image digest, the harness commit and whether the
checkout was dirty.

## Resources

Requests total 1.57 CPU and 1.34 GiB (load generator included); it fits on the
8 vCPU / 16 GB worker next to the existing workloads.
