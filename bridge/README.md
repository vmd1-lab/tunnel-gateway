# tunnel-bridge

The **lab bridge**: one pod per `TunnelAgent` with `bridge: true`, created and pruned by the tunnel-gateway controller
([controller](../controller)). It is a Tailscale device in the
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
| [Dockerfile](Dockerfile) | Debian slim, wireguard-tools, iptables, iproute2, tailscale (checksummed). Built by `.github/workflows/bridge-image.yaml` into `ghcr.io/vmd1-lab/tunnel-bridge`. |
| [entrypoint.sh](entrypoint.sh) | Brings up `wg0` (one peer), `tailscaled` in TUN mode, the DNAT/MASQUERADE/FORWARD rules, then waits on tailscaled. |

## Requirements

- Privileged pod (TUN device, `NET_ADMIN`) and the kernel's wireguard module on the node: the `tunnel-bridge` namespace is the one place that allows it.
- A **reusable, ephemeral, pre-approved auth key tagged `tag:agent`** in `bridge-authkey` (see `bridge-rbac.yaml`). Tailscale ACL grants for `tag:agent`
  decide which ports tailnet users may reach: today `group:admin` gets tcp 22, 80, 443 and 5000 on it (`tailscale/policy.hujson`), so widen that grant for "all ports".
- State is an `emptyDir`: a restarted bridge registers as a new (ephemeral) device and may get a `-1` suffix while the old one lingers.
