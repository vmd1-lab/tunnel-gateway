# tunnel-bridge

The **lab bridge**: one pod per `TunnelAgent` with `bridge: true`, created and pruned by the tunnel-gateway controller
([kubernetes/resources/projects/tunnel-gateway](../kubernetes/resources/projects/tunnel-gateway/README.md)). It is a Tailscale device in the
homelab (`<agent>-bridge`, tagged `tag:agent` by its auth key) that stands in for an agent's server, in both directions and on every port:

```
tailnet client ──► <agent>-bridge (tailnet IP, any port) ──DNAT──► agent's WireGuard address (same port)
tailnet service ◄── MASQUERADE out tailscale0 ◄── wg0 ◄════ WireGuard ════► agent (wg0, 10.99.<slot>.2)
```

The agent reaches the bridge over **direct UDP** (a NodePort, `31820 + slot`, opened by `oci/firewall/tunnel-bridge.yaml`) or the **same UDP inside the
wss tunnel** (the gateway pod dials the bridge's Service). So it works when Tailscale itself is blocked, with no DERP or control plane on the agent's
network at all. Not when the network blocks UDP *and* websockets.

## Files

| File | Description |
| :--- | :--- |
| [Dockerfile](Dockerfile) | Debian slim, wireguard-tools, iptables, iproute2, tailscale (checksummed). Built by `.github/workflows/tunnel-bridge-image.yaml` into `ghcr.io/vmd1-lab/tunnel-bridge`. |
| [entrypoint.sh](entrypoint.sh) | Brings up `wg0` (one peer), `tailscaled` in TUN mode, the DNAT/MASQUERADE/FORWARD rules, then waits on tailscaled. |

## Configuration (written by the controller into Secret `bridge-<agent>`)

`WG_PRIVATE_KEY`, `WG_PEER_PUBKEY` (the agent's), `WG_ADDRESS` (`10.99.<slot>.1/30`), `WG_PEER_IP` (`10.99.<slot>.2`), `WG_LISTEN_PORT` (51820),
`TS_HOSTNAME`; `TS_AUTHKEY` comes from the shared Secret `bridge-authkey` in the `tunnel-bridge` namespace.

## Throughput notes (measured against the live cluster)

- **WireGuard MTU 1100 on both ends (the default).** Pods have a 1230-byte MTU (flannel over Tailscale), so a WireGuard packet carrying a 1200+ byte inner packet does not
  fit: those packets vanish silently, small ones (a TCP connect) still pass, and a bulk transfer moves 0 bytes. From an external vantage: MTU 1280 and 1200 transferred nothing, 1100 gave
  several MB/s. `BRIDGE_MTU` (controller) sets both ends; do not raise it above ~1170.
- **Where the traffic enters.** `coordination.vmd1.dev` resolves to the uk-home WAN IP (the health-checked `uk-home.ingress.vmd1.dev`), so the wss tunnel enters at the lab; `coordination.example.org` and
  `.example.net` enter at the edge nodes and cross to a lab node over Tailscale: the fallback. From an external vantage, UDP-in-wss through home measured ~20% faster than through an edge node.
- **Direct UDP goes straight to home.** The router forwards UDP 31820-31835 to a lab node (hades-02; NodePorts answer on every node), so `BRIDGE_ENDPOINT_HOSTS` lists `coordination.vmd1.dev` (the home WAN IP)
  first and the edge domains after it. From an external vantage direct UDP to home measured 3.5-6.7 MB/s against 1.6-4.2 MB/s through an edge node. If home is unreachable the agent spends one 5 s handshake wait
  on it and moves to the edge endpoints.

## Requirements

- Privileged pod (TUN device, `NET_ADMIN`) and the kernel's wireguard module on the node: the `tunnel-bridge` namespace is the one place that allows it.
- A **reusable, ephemeral, pre-approved auth key tagged `tag:agent`** in `bridge-authkey` (see `bridge-rbac.yaml`). Tailscale ACL grants for `tag:agent`
  decide which ports tailnet users may reach: today `group:admin` gets tcp 22, 80, 443 and 5000 on it (`tailscale/policy.hujson`), so widen that grant for "all ports".
- State is an `emptyDir`: a restarted bridge registers as a new (ephemeral) device and may get a `-1` suffix while the old one lingers.

## Security notes

- The agent is untrusted, and only the bridge's WireGuard peer for that one agent exists: it can send traffic to the tailnet as the bridge device
  (`tag:agent`), so what it may reach is what `tag:agent` is granted (`tag:k3s` DNS and https for its health check), nothing more.
- The bridge has a single peer, one address. Inbound forwarding is `PREROUTING -i tailscale0 -d <its tailnet IP>`, so only traffic addressed to the bridge itself is forwarded.
