#!/usr/bin/env bash
# Store what every enrolling server gets besides its own credentials (Secret tunnel-enroll-common in tunnel-gateway; created by hand,
# never committed). Only the settings you give are changed; the rest are kept.
#
#   TS_AUTHKEY=tskey-...        Tailscale key (ephemeral, reusable, pre-authorized, tag:agent); or TS_ENV_FILE=<file with TS_AUTHKEY=>
#   CANARY=<host:port>          health-check address (required the first time, then kept)
#   SSH_PUBKEY_FILE=...         the admin user's public key (default ~/.ssh/vmd1_servers_ed25519.pub on the first run)
#   ADMIN_USER=vivaan           the admin user (key-only, sudo)
#   REGISTRY_USER / REGISTRY_PASSWORD   the shared pull account for registry.example.com (REGISTRY_HOST, REGISTRY_IMAGE, AGENT_IMAGE optional)
set -euo pipefail
ns=${TUNNEL_NS:-tunnel-gateway}
if [ -z "${TS_AUTHKEY:-}" ] && [ -n "${TS_ENV_FILE:-}" ]; then
  TS_AUTHKEY=$(sed -n 's/^TS_AUTHKEY=//p' "$TS_ENV_FILE" | head -n1)
fi
existing=$(kubectl -n "$ns" get secret tunnel-enroll-common -o json 2>/dev/null || echo '{}')
SSH_PUBKEY_FILE=${SSH_PUBKEY_FILE:-}
if [ -z "$SSH_PUBKEY_FILE" ] && ! printf '%s' "$existing" | grep -q '"SSH_PUBKEY"'; then SSH_PUBKEY_FILE=$HOME/.ssh/vmd1_servers_ed25519.pub; fi
[ -z "$SSH_PUBKEY_FILE" ] || SSH_PUBKEY=$(head -n1 "$SSH_PUBKEY_FILE")
export SSH_PUBKEY="${SSH_PUBKEY:-}" TS_AUTHKEY="${TS_AUTHKEY:-}"
printf '%s' "$existing" | python3 -c '
import base64, json, os, subprocess, sys
cur = json.load(sys.stdin).get("data", {})
data = {k: base64.b64decode(v).decode() for k, v in cur.items()}
for k in ("TS_AUTHKEY", "CANARY", "SSH_PUBKEY", "ADMIN_USER", "REGISTRY_USER", "REGISTRY_PASSWORD", "REGISTRY_HOST", "REGISTRY_IMAGE", "AGENT_IMAGE"):
    if os.environ.get(k):
        data[k] = os.environ[k]
assert data.get("CANARY"), "no CANARY yet: set CANARY=<tailnet host:port>"
assert data.get("TS_AUTHKEY"), "no TS_AUTHKEY yet: set TS_AUTHKEY or TS_ENV_FILE"
assert data.get("SSH_PUBKEY"), "no SSH_PUBKEY"
obj = {"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "metadata": {"name": "tunnel-enroll-common"},
       "stringData": data}
ns = os.environ.get("TUNNEL_NS", "tunnel-gateway")
subprocess.run(["kubectl", "-n", ns, "apply", "-f", "-"], input=json.dumps(obj).encode(), check=True, stdout=subprocess.DEVNULL)
print("tunnel-enroll-common keys: " + ", ".join(sorted(data)))
'
