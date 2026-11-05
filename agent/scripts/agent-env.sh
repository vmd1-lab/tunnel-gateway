#!/usr/bin/env bash
# Print the environment for a TunnelAgent, ready for `docker compose` (env_file) or `docker run --env-file`.
# The controller wrote it into Secret agent-<name> (kubernetes/resources/projects/tunnel-gateway). Add CANARY and
# TS_AUTHKEY yourself. Usage: agent-env.sh <name>
set -euo pipefail
name=${1:?usage: agent-env.sh <agent-name>}
ns=${TUNNEL_NS:-tunnel-gateway}
kubectl -n "$ns" get secret "agent-$name" -o 'jsonpath={.data.agent\.env}' | base64 -d
