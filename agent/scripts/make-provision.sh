#!/usr/bin/env bash
# Mint a 3-use enrollment key for a TunnelAgent and print the one-liner that provisions a server with it:
#
#   tunnel-agent/scripts/make-provision.sh <agent-name> [tailnet-hostname]
#   -> curl -fsSL https://coordination.vmd1.dev/setup/<agent-name>.<key>[?host=<hostname>] | sudo sh
#
# The TunnelAgent <agent-name> must exist (agents.yaml). Needs kubectl: only the key's SHA-256 is stored, in Secret enroll-<name>
# (3 uses, expires after TOKEN_TTL_DAYS, default 7); running this again issues a fresh key. The coordination server renders the script
# from its template and the shared settings in Secret tunnel-enroll-common (see set-enroll-common.sh). The key is in the URL, so it
# lands in access logs of anything on the path: that is what the 3 uses and the expiry are for.
set -euo pipefail
name=${1:?usage: make-provision.sh <agent-name> [tailnet-hostname]}
host=${2:-}
ns=${TUNNEL_NS:-tunnel-gateway}
base=${SETUP_BASE:-https://coordination.vmd1.dev}

kubectl -n "$ns" get tunnelagent "$name" >/dev/null   # fail early if there is no such agent

key="$name.$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
hash=$(printf '%s' "$key" | python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')
expires=$(python3 -c "import datetime as d,sys; print((d.datetime.now(d.timezone.utc)+d.timedelta(days=int(sys.argv[1]))).strftime('%Y-%m-%dT%H:%M:%SZ'))" "${TOKEN_TTL_DAYS:-7}")
kubectl -n "$ns" create secret generic "enroll-$name" --from-literal=hash="$hash" --from-literal=uses=3 \
  --from-literal=expires="$expires" --dry-run=client -o yaml |
  kubectl label --local -f - app.kubernetes.io/name=tunnel-gateway "tunnel.vmd1.dev/agent=$name" -o yaml |
  kubectl apply -f - >/dev/null

echo "valid for 3 uses until $expires:" >&2
echo "curl -fsSL $base/setup/$key${host:+?host=$host} | sudo sh"
