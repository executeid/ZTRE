#!/usr/bin/env bash
# Installs deploy/tetragon-quarantine-freeze.yaml (phase 1 of two-phase containment),
# exempting each node's CiliumInternalIP so kubelet probes keep working.
# Usage: install-quarantine-freeze.sh [--render]   (--render prints, does not apply)
set -euo pipefail

TEMPLATE="$(dirname "$0")/../deploy/tetragon-quarantine-freeze.yaml"

ips=$(kubectl get ciliumnodes -o jsonpath='{range .items[*]}{.spec.addresses[?(@.type=="CiliumInternalIP")].ip}{"\n"}{end}' \
    | tr ' ' '\n' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' || true)
nodes=$(kubectl get nodes -o name | wc -l)
if [ "$(printf '%s\n' "$ips" | grep -c .)" -lt "$nodes" ]; then
    echo "error: found no IPv4 CiliumInternalIP for some of the ${nodes} nodes; refusing to install" >&2
    exit 1
fi

cidrs=""
for ip in $ips; do
    cidrs+="${cidrs:+, }\"${ip}/32\", \"::ffff:${ip}/128\""
done
rendered=$(sed "s#\[__PROBE_SOURCE_CIDRS__\]#[${cidrs}]#" "$TEMPLATE")

if [ "${1:-}" = "--render" ]; then
    printf '%s\n' "$rendered"
else
    printf '%s\n' "$rendered" | kubectl apply -f -
fi
