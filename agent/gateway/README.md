# Gateway (server side of the wstunnel pathways)

One wstunnel server inside the cluster, reachable from the agent only:

- **From the agent:** Traefik IngressRoute for `tunnel.vmd1.dev` (entrypoints `websecure` and `web`) forwards to the
   wstunnel Service on plain `ws://:8080`. Traefik terminates TLS with the normal certificate, so on the wire it is
   an ordinary HTTPS WebSocket on 443 of any of the ingress nodes. wstunnel's own docs warn that HTTP/2 through a
   reverse proxy gets downgraded and buffered; the default `wss://` transport here is HTTP/1.1 WebSocket, which is fine.

Inbound ssh through the gateway is **private**: the agent's reverse port (20000..20099) is bound to the gateway pod's
loopback, so nothing is published to the internet or even the cluster network. The only way in is a `wstunnel client` that
holds a client secret allowed to forward to those loopback ports (`restrictions.yaml`, block `client-mac`).
Never `ws://` for the privileged secrets: the agent refuses it, and every `wss://` client uses `--tls-verify-certificate`
(wstunnel does not verify the server certificate by default).

**Deployed** from `kubernetes/resources/projects/tunnel-gateway` (this directory only keeps the annotated example
`restrictions.yaml` and these notes). The encrypted production restrictions live there, as a SOPS Secret.

- The `tag:agent` Tailscale ACL is not part of that change (policy changes are the operator's): see the agent README.
- Give each agent its own secrets. There are two per agent: the *via* secret (can only reach `*.tailscale.com:443`, so a
  leak lets someone proxy to Tailscale's hosts and nothing else) and the *agent* secret (homelab SOCKS plus that agent's
  loopback slice), plus one client secret per person/device that connects in.
- The `via` pathways need no tailnet exposure of the gateway at all: the agent is a real tailnet device there.
