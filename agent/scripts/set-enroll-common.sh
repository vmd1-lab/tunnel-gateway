#!/usr/bin/env bash
# Store what every enrolling agent gets besides its own credentials: the Tailscale auth key and the CANARY health-check address
# (Secret tunnel-enroll-common in tunnel-gateway; created by hand, never committed). Use an ephemeral, reusable, pre-authorized
# key tagged tag:agent.
#
#   TS_AUTHKEY=tskey-... tunnel-agent/scripts/set-enroll-common.sh      (or TS_ENV_FILE=<file with a TS_AUTHKEY= line>)
set -euo pipefail
ns=${TUNNEL_NS:-tunnel-gateway}
if [ -z "${TS_AUTHKEY:-}" ] && [ -n "${TS_ENV_FILE:-}" ]; then
  TS_AUTHKEY=$(sed -n 's/^TS_AUTHKEY=//p' "$TS_ENV_FILE" | head -n1)
fi
[ -n "${TS_AUTHKEY:-}" ] || { echo "set TS_AUTHKEY, or TS_ENV_FILE with a TS_AUTHKEY= line" >&2; exit 1; }
kubectl -n "$ns" create secret generic tunnel-enroll-common --from-literal=TS_AUTHKEY="$TS_AUTHKEY" \
  --from-literal=CANARY="${CANARY:-100.64.0.10:443}" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
echo "tunnel-enroll-common updated"
