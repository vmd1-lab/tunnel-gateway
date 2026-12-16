# Gateway (server side of the wstunnel pathways)

The gateway is deployed from the deployment manifests in the private homelab repo (`kubernetes/resources/projects/tunnel-gateway`):
two wstunnel replicas behind Traefik, driven by `TunnelAgent` objects (one per server) that a controller turns into per-agent credentials
and the gateway's restrictions. See the README next to them for how it works and how to add, revoke and rotate an agent.

`restrictions.yaml` here is an annotated **example of what the controller renders** for one agent (it is not applied anywhere); it is
handy for understanding what each secret can do, or for running a gateway by hand outside the cluster:
`wstunnel server --restrict-config restrictions.yaml wss://0.0.0.0:443`.

- Inbound ssh through the gateway is **private**: an agent's reverse port is bound to the gateway pod's loopback, and only that agent's
  client secret can forward to it.
- Never `ws://` for the privileged secrets: the agent refuses it, and every `wss://` client uses `--tls-verify-certificate` (wstunnel does
  not verify the server certificate by default).
- The `via` pathways need no tailnet exposure of the gateway at all: the agent is a real tailnet device there.
