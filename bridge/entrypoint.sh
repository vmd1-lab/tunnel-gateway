#!/bin/sh
# Bring up WireGuard (server side, one peer: the agent) and a Tailscale device, and join them:
#   tailnet -> this device's tailnet address, any port  --DNAT-->  the agent's WireGuard address (same port)
#   agent   -> the tailnet (100.64.0.0/10 over WireGuard) --MASQUERADE out tailscale0-->  the tailnet, as this device
# Needs privileges (CAP_NET_ADMIN, /dev/net/tun) and the kernel's wireguard module. Exits when tailscaled does, so Kubernetes restarts it.
set -eu

: "${WG_PRIVATE_KEY:?}" "${WG_PEER_PUBKEY:?}" "${WG_ADDRESS:?}" "${WG_PEER_IP:?}" "${TS_AUTHKEY:?}" "${TS_HOSTNAME:?}"
PORT="${WG_LISTEN_PORT:-51820}"
MTU="${WG_MTU:-1100}"   # pods have a 1230-byte MTU (flannel over Tailscale): a larger WireGuard MTU makes every full-size packet vanish

echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null || sysctl -w net.ipv4.ip_forward=1 >/dev/null

ip link add wg0 type wireguard
printf '%s\n' "$WG_PRIVATE_KEY" | wg set wg0 listen-port "$PORT" private-key /dev/stdin peer "$WG_PEER_PUBKEY" allowed-ips "$WG_PEER_IP/32"
ip address add "$WG_ADDRESS" dev wg0
ip link set wg0 mtu "$MTU" up

tailscaled --tun=tailscale0 --statedir=/var/lib/tailscale --socket=/tmp/tailscaled.sock --port=0 &
TSD=$!
trap 'kill "$TSD" 2>/dev/null || true' TERM INT

i=0
while [ ! -S /tmp/tailscaled.sock ]; do
  i=$((i + 1)); [ "$i" -gt 50 ] && { echo "tailscaled did not start" >&2; exit 1; }
  kill -0 "$TSD" 2>/dev/null || { echo "tailscaled exited" >&2; exit 1; }
  sleep 0.2
done
tailscale --socket=/tmp/tailscaled.sock up --authkey="$TS_AUTHKEY" --hostname="$TS_HOSTNAME" --accept-dns=false --timeout=60s
TSIP="$(tailscale --socket=/tmp/tailscaled.sock ip -4)"

iptables -t nat -A PREROUTING -i tailscale0 -d "$TSIP" -j DNAT --to-destination "$WG_PEER_IP"
iptables -t nat -A POSTROUTING -o tailscale0 -j MASQUERADE
iptables -A FORWARD -i tailscale0 -o wg0 -j ACCEPT
iptables -A FORWARD -i wg0 -o tailscale0 -j ACCEPT

echo "bridge up: $TS_HOSTNAME ($TSIP) <-> WireGuard $WG_ADDRESS, agent $WG_PEER_IP"
wait "$TSD"
