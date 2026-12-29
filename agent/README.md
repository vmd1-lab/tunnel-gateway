# tunnel-agent

A small container you run on any server, anywhere, that joins it to the homelab by whichever route the local network
allows, in both directions:

- **Outbound** (server -> homelab): a stable local SOCKS5 proxy and fixed port forwards.
- **Inbound** (homelab -> ports on the server): over Tailscale only. With `tun: true` every host port, otherwise the `expose:` list.

## Run

No config file needed: everything is environment variables (see `docker-compose.yml`, and `config_from_env` in `agent.py` for
the full list). An optional YAML file (`config.example.yaml`, mounted at `/etc/tunnel-agent/config.yaml`) is used instead when
it exists, for anything the variables do not cover.

```bash
cd agent && cp docker-compose.yml compose.yml   # edit CANARY, TS_AUTHKEY, TUNNEL_*
docker compose up -d
curl -s localhost:9099                                 # which pathway won, tunnel URL, tls mode, DNS stats
```

Use an **ephemeral, pre-authorized, tagged** Tailscale key (`tag:agent`) so dead agents disappear from the tailnet.
`TUN` defaults to `auto`: a real `tailscale0` when `/dev/net/tun` and `NET_ADMIN` are present, userspace otherwise.
