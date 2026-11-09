#!/usr/bin/env bash
# Build a provisioning script for one server. The script carries a 3-use ENROLLMENT TOKEN, not the agent's credentials: on the
# server it trades the token for them at https://coordination.<domain>/enroll, then deletes itself.
#
#   tunnel-agent/scripts/make-provision.sh <agent-name> [tailnet-hostname]
#
# - The TunnelAgent <agent-name> must exist (agents.yaml). Needs kubectl: this mints the token and stores only its hash in
#   Secret enroll-<name> (3 uses, expires after TOKEN_TTL_DAYS, default 7). Running it again issues a fresh token.
# - The Tailscale key and CANARY every agent gets live in Secret tunnel-enroll-common: see set-enroll-common.sh.
# - Registry fallback (pulling the image from registry.example.com when ghcr.io is blocked): the shared pull account in
#   REGISTRY_USER / REGISTRY_PASSWORD, or a file REGISTRY_ENV_FILE holding those two lines. Without them the fallback is off.
#   REGISTRY_HOST (default registry.example.com), REGISTRY_IMAGE (default registry.example.com/tunnel-agent:latest).
# - Admin user: ADMIN_USER (default vivaan) is created with sudo and SSH_PUBKEY_FILE (default ~/.ssh/vmd1_servers_ed25519.pub).
# Output: tunnel-agent/out/provision-<name>.sh (mode 700, git-ignored). Copy it to the server and run it with sudo.
set -euo pipefail
name=${1:?usage: make-provision.sh <agent-name> [tailnet-hostname]}
host=${2:-$name}
here=$(cd "$(dirname "$0")" && pwd)
out_dir="$here/../out"
ns=${TUNNEL_NS:-tunnel-gateway}

key_file=${SSH_PUBKEY_FILE:-$HOME/.ssh/vmd1_servers_ed25519.pub}
[ -r "$key_file" ] || { echo "no public key at $key_file (set SSH_PUBKEY_FILE)" >&2; exit 1; }
ssh_pubkey=$(head -n1 "$key_file")
admin=${ADMIN_USER:-vivaan}

if [ -n "${REGISTRY_ENV_FILE:-}" ]; then
  REGISTRY_USER=${REGISTRY_USER:-$(sed -n 's/^REGISTRY_USER=//p' "$REGISTRY_ENV_FILE" | head -n1)}
  REGISTRY_PASSWORD=${REGISTRY_PASSWORD:-$(sed -n 's/^REGISTRY_PASSWORD=//p' "$REGISTRY_ENV_FILE" | head -n1)}
fi
export REGISTRY_USER=${REGISTRY_USER:-} REGISTRY_PASSWORD=${REGISTRY_PASSWORD:-}
[ -n "$REGISTRY_USER" ] || echo "note: no REGISTRY_USER/REGISTRY_PASSWORD: the registry.example.com fallback will be off" >&2

kubectl -n "$ns" get tunnelagent "$name" >/dev/null   # fail early if there is no such agent

token="tok-$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
hash=$(printf '%s' "$token" | python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')
expires=$(python3 -c "import datetime as d,sys; print((d.datetime.now(d.timezone.utc)+d.timedelta(days=int(sys.argv[1]))).strftime('%Y-%m-%dT%H:%M:%SZ'))" "${TOKEN_TTL_DAYS:-7}")
kubectl -n "$ns" create secret generic "enroll-$name" --from-literal=hash="$hash" --from-literal=uses=3 \
  --from-literal=expires="$expires" --dry-run=client -o yaml |
  kubectl label --local -f - app.kubernetes.io/name=tunnel-gateway "tunnel.vmd1.dev/agent=$name" -o yaml |
  kubectl apply -f - >/dev/null

umask 077
mkdir -p "$out_dir"
out="$out_dir/provision-$name.sh"
python3 - "$here/provision.template.sh" "$out" <<PY
import os, sys
tpl, out = sys.argv[1:]
vals = {
    "TS_HOSTNAME": "$host", "ADMIN_USER": "$admin", "SSH_PUBKEY": """$ssh_pubkey""",
    "ENROLL_NAME": "$name", "ENROLL_TOKEN": "$token",
    "ENROLL_URLS": "https://coordination.vmd1.dev https://coordination.example.org https://coordination.example.net https://cf-coordination.vmd1.dev",
    "AGENT_IMAGE": os.environ.get("AGENT_IMAGE", "ghcr.io/vmd1/tunnel-agent:latest"),
    "REGISTRY_HOST": os.environ.get("REGISTRY_HOST", "registry.example.com"),
    "REGISTRY_IMAGE": os.environ.get("REGISTRY_IMAGE", "registry.example.com/tunnel-agent:latest"),
    "REGISTRY_USER": os.environ.get("REGISTRY_USER", ""), "REGISTRY_PASSWORD": os.environ.get("REGISTRY_PASSWORD", ""),
}
s = open(tpl).read()
for k, v in vals.items():
    assert "'" not in v and "\n" not in v, k + " must not contain a quote or newline"
    s = s.replace("@@" + k + "@@", v)
assert "@@" not in s
open(out, "w").write(s)
PY
chmod 700 "$out"
bash -n "$out"
echo "wrote $out (carries a 3-use token expiring $expires; git-ignored)"
