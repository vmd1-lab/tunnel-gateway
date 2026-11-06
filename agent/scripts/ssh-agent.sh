#!/usr/bin/env bash
# ssh into a server running tunnel-agent through the gateway's private reverse tunnel (the fallback for when Tailscale is blocked
# on both ends). Needs kubectl (for the agent's status and client secret), wstunnel and ssh on this machine.
#
#   ssh-agent.sh <agent-name> <user> [ssh options or a command...]      e.g.  ssh-agent.sh test ubuntu -i ~/.ssh/id_ed25519
#
# The agent's reverse tunnel lives in exactly one gateway replica: the one it is connected to. This tries each replica
# the agent knows (its preferred one first), keeps the one that answers with an SSH banner, and runs ssh through it.
# The client secret goes to wstunnel in the environment, not on its command line.
set -euo pipefail
name=${1:?usage: ssh-agent.sh <agent-name> <user> [ssh options or a command...]}
user=${2:?usage: ssh-agent.sh <agent-name> <user> [ssh options or a command...]}
shift 2
for tool in kubectl wstunnel ssh; do
  command -v "$tool" >/dev/null || { echo "$tool not found in PATH (wstunnel: https://github.com/erebe/wstunnel/releases)" >&2; exit 1; }
done
ns=${TUNNEL_NS:-tunnel-gateway}
local_port=${LOCAL_PORT:-2222}
url_fmt=${TUNNEL_CLIENT_URL_FMT:-wss://%s:443}   # %s = gateway host
verify=(--tls-verify-certificate)
[ "${TUNNEL_CLIENT_INSECURE:-}" = 1 ] && verify=()   # lab only

secret=$(kubectl -n "$ns" get secret "agent-$name" -o 'jsonpath={.data.CLIENT_SECRET}' | base64 -d)
port=$(kubectl -n "$ns" get tunnelagent "$name" -o 'jsonpath={.status.ports.ssh}')
read -r -a hosts <<<"$(kubectl -n "$ns" get tunnelagent "$name" -o 'jsonpath={.status.gateways[*]}')"
[ -n "$secret" ] && [ -n "$port" ] && [ "${#hosts[@]}" -gt 0 ] || { echo "agent $name has no credentials or ssh port yet: kubectl -n $ns get ta $name" >&2; exit 1; }

pid=
cleanup() { [ -n "$pid" ] && kill "$pid" 2>/dev/null || true; }
trap cleanup EXIT

for host in "${hosts[@]}"; do
  # shellcheck disable=SC2059
  url=$(printf "$url_fmt" "$host")
  WSTUNNEL_HTTP_UPGRADE_PATH_PREFIX=$secret wstunnel client "${verify[@]}" \
    -L "tcp://127.0.0.1:$local_port:127.0.0.1:$port" "$url" >/dev/null 2>&1 &
  pid=$!
  # The gateway opens the agent's port only while the agent's request is pending, so a first try can land in a gap: retry briefly.
  banner=
  for _ in 1 2 3 4; do
    sleep 1
    if { exec 3<>"/dev/tcp/127.0.0.1/$local_port"; } 2>/dev/null; then
      read -r -t 4 banner <&3 || true
      exec 3<&- 3>&-
    fi
    [[ $banner == SSH-* ]] && break
  done
  if [[ $banner == SSH-* ]]; then
    echo "connected through $host (agent $name, port $port)" >&2
    exec_cmd=(ssh -p "$local_port" -o HostKeyAlias="tunnel-agent-$name" "$@")
    "${exec_cmd[@]}" "$user@127.0.0.1" || exit $?
    exit 0
  fi
  echo "no ssh banner via $host, trying the next gateway" >&2
  cleanup
  pid=
done
echo "agent $name is not connected to any gateway replica (is it running? check: curl -s localhost:9099 on the server)" >&2
exit 1
