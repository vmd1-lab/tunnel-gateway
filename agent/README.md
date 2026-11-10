# tunnel-agent

A small container you run on any server, anywhere, that joins it to the homelab by whichever route the local network
allows, in both directions:

- **Outbound** (server -> homelab): a stable local SOCKS5 proxy and fixed port forwards.
- **Inbound** (homelab -> ports on the server): over Tailscale only. With `tun: true` every host port, otherwise the `expose:` list.

## Pathways (tried in this order)

Pathways 1-4 are **one tailnet device** (same hostname, same state volume). Only the way `tailscaled` reaches Tailscale
changes, so the agent keeps its name, its tailnet IP and its `expose` ports whichever one is active.

| # | Pathway | Needs from the network | Inbound address |
| :- | :--- | :--- | :--- |
| 1 | **Tailscale**, userspace mode | Tailscale control plane + direct UDP, or DERP over 443 | `<hostname>:<tailnet_port>` |
| 2 | **Tailscale through a wstunnel `wss://` 443 tunnel**: control plane and DERP ride the tunnel as an HTTP proxy | outbound HTTPS to the gateway | same |
| 3 | as 2, to a **different ingress node IP** (SNI/Host unchanged) | outbound 443 to any one of six IPs | same |
| 4 | as 2, over **plain `ws://` 80**, optionally via an HTTP proxy | outbound 80 or a proxy | same |
| 5 | **wstunnel only**, no Tailscale: SOCKS5 into the homelab, and ssh on the gateway's loopback. `wss://` only, certificate verified | outbound 443 | gateway-loopback `:<gateway_port>`, **private**; see "SSH into the server" |

Through the tunnel (2-4) traffic between the agent and the rest of the tailnet is relayed by DERP, so it is slower than
a direct connection, and the gateway only ever carries Tailscale's own HTTPS. That is why its secret is unprivileged.
Pathway 5 exists for when Tailscale itself cannot work (e.g. the control plane is unreachable); they use a separate,
privileged secret.

Not built: DNS tunnelling over 53 (iodine-style) as a last resort. It is slow, so it is only worth adding if you meet a
network that blocks 443 and 80 both.

How it behaves:

- One pathway is active. A pathway is healthy only if a SOCKS5 `CONNECT` to the `canary` (a homelab address) succeeds
  through it, so "tailscaled is running but the network drops its packets" counts as down.
- After `fail_threshold` failed probes it fails over to the next pathway. Failed pathways back off 10s, 20s, ... 300s.
- A working Tailscale pathway (1-4) is **kept** until it fails: the agent never swaps it for a "better" one. Only while on
  the wstunnel fallback (5) does it retry better pathways every `upgrade_interval` and move back.
- Pathways 1-4 share one node identity, so two of them cannot run at once: moving between them restarts `tailscaled`
  (a short gap). To avoid dropping a working tunnel for nothing, the agent first checks the better pathway is
  reachable (a TLS handshake to Tailscale's control host, or to the tunnel) and skips the switch if not.
- The local SOCKS5 and forwards are owned by the agent, not by a pathway, so applications keep one address. Only
  connections open at the moment of a switch are dropped.
- `GET http://127.0.0.1:9099/` shows the active pathway, each pathway's last error and **where each exposed port is
  reachable right now**. That address differs by pathway (tailnet name), so read it from there.

## Run

No config file needed: everything is environment variables (see `docker-compose.yml`, and `config_from_env` in `agent.py` for
the full list). An optional YAML file (`config.example.yaml`, mounted at `/etc/tunnel-agent/config.yaml`) is used instead when
it exists, for anything the variables do not cover.

```bash
cd tunnel-agent && cp docker-compose.yml compose.yml   # edit CANARY, TS_AUTHKEY, TUNNEL_*
docker compose up -d
curl -s localhost:9099                                 # which pathway won, tunnel URL, tls mode, DNS stats
```

Use an **ephemeral, pre-authorized, tagged** Tailscale key (`tag:agent`) so dead agents disappear from the tailnet.
`TUN` defaults to `auto`: a real `tailscale0` when `/dev/net/tun` and `NET_ADMIN` are present, userspace otherwise.

## The `vmd1` CLI (on the host)

`vmd1 agent path list | path pick <name|default> | exit-node ... | routes ... | down | up` (source: github.com/vmd1/cli, a modular CLI that `nodectl` will join). `path` uses the loopback
status API above; `down` / `up` are `docker compose down` / `up -d` on `/opt/tunnel-agent/compose.yml`. The provisioning script pulls the scratch image `registry.example.com/vmd1` (published by that repo's Release workflow) with the shared pull account and copies
the binary to `/usr/local/bin/vmd1`; without registry credentials, or if the pull fails, it is skipped.

## Provisioning a server (Debian / Ubuntu)

```bash
tunnel-agent/scripts/make-provision.sh <agent-name> [tailnet-hostname]
# valid for 3 uses until 2026-11-16T...:
# curl -fsSL https://coordination.vmd1.dev/setup/<agent-name>.<key>?host=<hostname> | sudo sh
```

Run the printed line on the server. `make-provision.sh` needs the `TunnelAgent` to exist (`agents.yaml`); it mints a **3-use key** (`<name>.<random>`, expires after 7 days)
and stores only its hash in `Secret enroll-<name>`. The coordination server answers `GET /setup/<key>` with the provisioning script (rendered from
`kubernetes/resources/projects/tunnel-gateway/controller/provision.template.sh` and the shared settings in `Secret tunnel-enroll-common`, set with
`scripts/set-enroll-common.sh`: Tailscale key, admin user and SSH key, registry pull account), only for a currently valid key. The script then `POST`s
`{name, token}` to `https://coordination.<domain>/enroll` (each domain in turn, including the Cloudflare-proxied one), gets the whole `agent.env` back (the
agent's own secrets, the shared Tailscale key and `CANARY`), and writes it to `/opt/tunnel-agent/agent.env` (mode 600). Fetching the script does not use a use;
enrolling does, and the server refuses the key afterwards, after it expires, or when the agent is suspended. The script deletes itself when the agent is up;
if something fails earlier a re-run of the same line works, and it does not spend another use once `agent.env` exists.

It also creates the admin user (key-only, passwordless sudo), installs Docker, and pulls the image from `ghcr.io`; if that fails it logs in to
`registry.example.com` with the shared pull account and pulls `registry.example.com/tunnel-agent` (CI mirrors the image there when the repository secrets
`REGISTRY_USERNAME` / `REGISTRY_PASSWORD` are set), and it installs the `vmd1` CLI from `registry.example.com/vmd1`. The output ends with the active
pathway(s) and `Done`. The key is in the URL, so it lands in logs along the path; the 3 uses and the expiry are what limit that.

## Exit node and subnet routes (`tailscale` / `tailscale-wss` only)

Two Tailscale settings you change at run time from the host, with the `vmd1` CLI:

```
vmd1 agent exit-node set <node|ip>   # this host's internet traffic leaves through that tailnet node
vmd1 agent exit-node show | clear
vmd1 agent routes set|add|remove <cidr>...   # subnets this host advertises to the tailnet
vmd1 agent routes list | clear
```

They are saved in the state dir (`tailscale-prefs.json`), so a restart keeps them; `EXIT_NODE` and `ADVERTISE_ROUTES` only seed the first
start. The WireGuard and wstunnel pathways ignore both. The agent reports them under `tailscale` in its status, and `GET /tailscale`
adds what tailscaled says (is the exit node in use and online, which routes the tailnet approved).

- **Exit node** needs TUN mode (`NET_ADMIN` and `/dev/net/tun`, the default compose file). The agent keeps its own connections off the exit
  node: its sockets and wstunnel carry Tailscale's bypass mark (`netmark.py`, `--socket-so-mark`), and the local network stays reachable
  (`--exit-node-allow-lan-access`). The node must offer itself as an exit node and your ACL must let this device use it. All of this traffic
  rides the wss relay under `tailscale-wss`, so expect it to be slow. A saved exit node that no longer exists is reported as a warning and
  does not stop the pathway. `up` cannot resolve an exit node before tailscaled has its peers, so the agent applies it with `tailscale set`
  once they are there.
- **Subnet routes** work in both modes. In TUN mode the host must forward packets and masquerade the tailnet's source addresses (tailscaled
  runs with `--netfilter-mode=off`): `vmd1 agent routes ...` switches on IP forwarding on the host (needs root; saved in
  `/etc/sysctl.d/99-vmd1-agent.conf`) and the agent keeps a `TA-SNAT` chain in the nat table (`iptables` is in the image). Routes still have to
  be approved in the admin console or by ACL `autoApprovers`.

## State

The only thing persisted is `tailscaled`'s state dir, `/var/lib/tailscale` (`TS_STATE_DIR`): the node key, i.e. the device's
identity. **A volume is optional.** Without one, each container start registers a new device; with an ephemeral key the old one
vanishes from the tailnet on its own, and the hostname stays the same (Tailscale suffixes `-1` only if the old one lingers).
Mount a volume if you want the same tailnet IP and device across restarts, or a non-ephemeral key. Pathways 1-4 share one
identity and one state dir. Nothing else is written, apart from `/etc/resolv.conf` (restored on exit) and `/run/tunnel-agent`.

## Server side

Pathway 1 needs only the tailnet. Pathways 2-5 need the gateway: two wstunnel replicas deployed from
[`kubernetes/resources/projects/tunnel-gateway`](../kubernetes/resources/projects/tunnel-gateway/README.md) (Flux; `coordination[-0|-1].<domain>` on vmd1.dev,
example.org and example.net, DNS-only records). Nothing is configured by hand there: **one `TunnelAgent` object per
server** (`kubernetes/resources/projects/tunnel-gateway/agents.yaml`) makes the controller issue that agent's own secrets and allow
them on the gateway. `TUNNEL_VIA_URL` and `TUNNEL_URL` take comma lists (one entry per domain): the agent tries them in order, as `tailscale-wss`, `tailscale-wss-2`, ... and `wss-tunnel`, `wss-tunnel-2`, ... Get the agent's environment with `scripts/agent-env.sh <name>` (add `CANARY` and `TS_AUTHKEY`), revoke it with
`suspended: true` or by deleting the object, rotate with `rotationToken` (automatic rotation is off unless you set `rotateAfter`, because a running agent reads its credentials once; the old secrets keep
working for 24 h). The image is built by `.github/workflows/tunnel-agent-image.yaml` (amd64 and arm64 on native runners) and published to
`ghcr.io/vmd1/tunnel-agent` on pushes to `main`.

**The Tailscale ACL** is in `tailscale/policy.hujson` (the PR's `Tailscale ACL Preview` check runs its tests against the real tailnet; merging to main applies it):
`tag:agent` is owned by `group:admin`, who can reach an agent on tcp 22, 80, 443 and 5000 (and Tailscale SSH, nonroot). An agent
can reach only `tag:k3s` on 53 and tcp 443, which is what the `CANARY` health check uses (an ingress node, e.g. `100.64.0.10:443`):
no ssh, no Kubernetes API, no other agents. Mint the auth key as ephemeral, pre-authorized, tag `tag:agent`. Until the policy is
merged only the wstunnel-only pathway (5) works.

**`CANARY` vs `TUNNEL_CANARY`.** `CANARY` is checked through the Tailscale pathways, so it is a tailnet address. Pathway 5 is checked
by connecting *from the gateway pod*, which is not on the tailnet, so it takes `TUNNEL_CANARY`: a cluster address. Use
`10.43.0.10:53`, the `kube-dns` service over TCP: always up, inside the cidr the agent secret allows (`10.43.0.0/16`), and not tied
to any one node. (`10.43.0.1:443`, the Kubernetes API, also works.)

## SSH into the server

By default (no `expose:` in the config) the agent publishes **only the host's sshd** (`127.0.0.1:22`), nothing else.
`expose: []` publishes nothing; a list publishes exactly what it names.

- **Tailscale pathways (1-4):** the server is a tailnet device: `ssh user@<hostname>` from a Mac on the tailnet. `tun: true`
  (needs `network_mode: host`, `NET_ADMIN`, `/dev/net/tun`; already in `docker-compose.yml`) makes every host port reachable
  without a list, and services bound to loopback only are not.
- **Fallback (pathway 5), Tailscale blocked on both ends:** the agent opens a reverse tunnel to the gateway. The gateway's
  listener is bound to the **gateway pod's loopback**: not on the internet, not on the cluster network. The only way in is a
  `wstunnel client` holding that agent's own client secret, which may only forward to that agent's reverse port on the pod's loopback.
  The reverse tunnel lives in whichever gateway replica the agent is connected to, so use the helper, which fetches the secret and port
  with `kubectl`, tries each replica and keeps the one that answers with an SSH banner:

```bash
tunnel-agent/scripts/ssh-agent.sh <agent-name> <user> [ssh options or a command]
```

(Needs `kubectl`, `wstunnel` and `ssh` on the Mac. The port is allocated by the controller: `kubectl -n tunnel-gateway get ta`.)

Security notes: wstunnel does **not** verify the server certificate unless `--tls-verify-certificate` is passed. `verify_tls: false` (the
default, `VERIFY_TLS=false`) trusts any certificate, so a network that re-signs TLS does not block the tunnel; `auto` verifies when the
certificate checks out and otherwise carries on unverified with a warning, and `true` refuses instead. Status shows `tls: verified|unverified` per pathway.
Unverified means a middlebox can read that pathway's secret and traffic: tolerable for the `via` pathways (Tailscale encrypts its
own traffic end to end and the secret only reaches tailscale.com), but pathway 5's secret opens the homelab LAN and its SOCKS traffic
is not otherwise encrypted, so set `verify_tls: true` on it if you would rather it fail. A privileged (non-`via`) pathway over plain `ws://` is refused at
startup, because it would put its secret and the homelab traffic on the wire in the clear; the unprivileged `via` pathway may use
`ws://` since Tailscale's own traffic is end-to-end encrypted. There are two gateway replicas (one per `uk-home` node):
`TUNNEL_URL` lists them with the agent's own replica first, and pathway 5 fails over to the other one and returns when the first is
back. A restart of one replica drops only the tunnels on it, and those agents are back on the other within a few probe intervals (an
open ssh session still breaks). The ingress nodes in front are interchangeable entry points. `curl -s localhost:9099` shows each pathway's `tunnel` URL.

## DNS

All DNS in the container goes through a stub on `127.0.0.153:53` (`/etc/resolv.conf` is repointed, so `tailscaled` and
`wstunnel` use it too). Order: `dns.google`, `dns.vmd1.dev`, `dns.example.org`, `cloudflare-dns.com` over DoH (RFC 8484,
TLS **not** verified: a network that re-signs HTTPS tampers with plain DNS too, so verifying would only push every lookup onto the plain path; `DNS_VERIFY_TLS=true` requires a trusted certificate), then plain `1.1.1.1`, `8.8.8.8`, then the network's own resolver. A failing upstream is skipped for 30s, so a
dead first choice costs one timeout (3s), not one per lookup. SERVFAIL/REFUSED count as failures; NXDOMAIN is an answer.
DoH hosts without fixed IPs are looked up through the others first. Names without a dot and local suffixes (`.local`,
`.internal`, `.lan`, `.cluster.local`, the network's `search` domains) skip DoH and go to the network resolver, since public
resolvers cannot answer them. With `network_mode: host` the container's resolv.conf is its own copy, so the host's is untouched.
Per-upstream counters are in the status endpoint under `dns`. Configure it with the `dns:` block in `config.example.yaml`.

DoH uses HTTP/2 (negotiated by ALPN), falling back to HTTP/1.1 for servers that do not offer it: `dns.vmd1.dev` (dnsdist behind
Traefik) answers HTTP/1.1 with 400 and serves only HTTP/2, which is what RFC 8484 requires of clients. `dns.example.org` is not served
yet (HTTP 404), so it is skipped until it is.

## Security: the ACL is mandatory

Userspace `tailscaled` forwards inbound tailnet connections to **localhost**, so any loopback port on the server is reachable
from tailnet peers the ACL allows, not just the `expose` ones (shown in the lab). Grant the agent's tag only the exposed ports.

## Status

Tested in a local Docker lab (Headscale as the control plane, two wstunnel gateways, an internet-less network where only the
agent sits), plus unit tests (`python -m pytest tunnel-agent kubernetes/resources/projects/tunnel-gateway/controller`).

| Piece | State |
| :--- | :--- |
| Supervisor, failover, backoff, upgrade-back, SOCKS5 front end, forwards, expose validation | Unit tested, and exercised in the lab |
| Plain wstunnel pathway (outbound, forward) | Verified in the lab (inbound reverse ports were removed: nothing is published on the gateway) |
| Direct Tailscale as a tailnet device, both directions | Verified (Headscale, not Tailscale's own control plane) |
| Tailscale through `HTTPS_PROXY` (pathways 2-4): control plane and DERP | **Verified** in the lab |
| Failover Tailscale -> via -> plain tunnel, and back (via -> direct) | Verified. Fail-over ~20s; fail-back at the next `upgrade_interval` |
| TLS verification (`verify_tls`) | Verified: an untrusted certificate is detected, wstunnel without the flag connects through it and with the flag refuses; a public certificate verifies. Not tested: a re-signing corporate proxy |
| Not run against a real `tailscaled` | `tun: true` (TUN mode) |
| Gateway restrictions (via secret limited to `*.tailscale.com:443`, privileged port range) | Verified for the allowed and refused cases |
| DNS stub | Unit tested (fake TLS DoH, plain and network fallbacks, cache, TC); real `dns.google` and Cloudflare verified; blackholed first upstream falls through |
| Dockerfile | Builds, pinned and checksummed binaries (amd64 and arm64 hashes; only the host arch was built) |
| Against Tailscale's real control plane / real blocked network | **Not tested**: the lab used Headscale. Test pathway 1 and 2 once with a real key |
| Gateway deployment | **Not deployed** (Flux applies it on merge). The controller, the rendered restrictions (real wstunnel: own port only, cross-agent denied, suspended denied, live revoke without restart) and the failover helper were tested in the lab; the manifests were only built with kustomize |

## Behind a TLS-inspecting proxy

`tailscaled` always verifies certificates, so trusting any certificate (the default above) is not enough for the direct and
`tailscale-wss` pathways. Mount the proxy's CA (PEM, `*.crt`) into the container and the agent adds it to the system store at start-up:

```yaml
    volumes: ["./corp-ca.crt:/usr/local/share/ca-certificates/corp.crt:ro"]
```

### Finding the CA automatically (`AUTO_TRUST_CA`, off by default)

Set `AUTO_TRUST_CA=true` and the agent probes a few well-known sites at start-up (default: facebook.com, nextdns.io, instagram.com,
x.com, youtube.com, github.com, bbc.co.uk, controlplane.tailscale.com; override with `CA_PROBE_SITES=a.com,b.com`). If at least
`CA_PROBE_MIN_SITES` (default 2) of them present certificates that do not chain to the system roots **and** one CA signed them, that
CA goes into a separate bundle (system roots + the CA) that **only tailscaled** reads (`SSL_CERT_FILE`). The system store, the DoH
stub and wstunnel are unchanged. The probe sends nothing but a TLS handshake. The enrolled CA's name and SHA-256 are logged and shown
under `auto_trust_ca` on the status endpoint.

The risk is real: it trusts whoever intercepts first, and a rogue CA could impersonate Tailscale's control plane for that process.
To enrol only a CA you know, pin it: `AUTO_TRUST_CA=sha256:<fingerprint>[,...]`. Limits: the proxy must send its CA (or an
intermediate) in the TLS chain; one that sends only the leaf certificate (mitmproxy's default) cannot be found, so mount its CA
instead (above). Interception of only some categories still works, since the CA only has to appear on `CA_PROBE_MIN_SITES` probes.

Tested against mitmproxy in TUN mode: with the CA the direct Tailscale pathway comes up in seconds; without it only the plain
wstunnel pathways do. The DNS stub's DoH upstreams still verify certificates, so under inspection it relies on the host's resolver.

## WireGuard to a lab bridge (two-way, every port)

With `bridge: true` on the agent's `TunnelAgent` (kubernetes/resources/projects/tunnel-gateway), the controller adds `WG_*` settings to its `agent.env` and runs a
**lab bridge** for it ([tunnel-bridge](../tunnel-bridge/README.md)): a Tailscale device in the homelab, `<agent>-bridge`, that forwards **every port** to the
agent over WireGuard, and through which the agent reaches the tailnet (the canary and anything `tag:agent` is granted). The agent does not join the tailnet itself.

Two more pathways, placed to prefer the cheapest route:

| Order | Pathway | Needs from the network |
| :--- | :--- | :--- |
| after `tailscale` | `wireguard`: direct UDP to `coordination.<domain>:<31820+slot>` (each domain tried in turn) | outbound UDP to one of the ingress IPs |
| after `tailscale-wss*` | `wireguard-wss[-2..]`: the same WireGuard UDP inside the `TUNNEL_VIA_URL` wss tunnel (one pathway per domain) | outbound HTTPS to the gateway |

**Order and stages.** Pathways are tried in stages: 1. `tailscale`; 2. `wireguard` **and** `tailscale-wss` together, where `tailscale-wss` is a
chain (`tailscale-wss` under the home domain, then `-alt*`, then the edge domains `-2`, `-3`, ...) and the first that works is kept, so an
unreachable home name falls back to an edge domain inside the same stage; 3. `wireguard-wss` (one per domain, in turn); then `wss-tunnel*`.
A stage starts all its members at the same time and **keeps every one that comes up**. When two are up, **one carries new connections** (the *selected* pathway; the other is a hot standby): by default
`tailscale-wss` (`PREFERRED_PATHWAY`; it also matches its variants such as `tailscale-wss-2`), and the host's `vmd1 agent path pick <name>` changes it (it survives a restart; `pick default` undoes it).
If the selected pathway cannot connect, or drops, the next active one takes over, and a lost pathway is retried (10 s backoff, growing to 5 min).
Status has `active_all`, `selected`, `preferred` and `rtt_ms` per pathway, and merges the `reachable_at` entries; `vmd1 agent path list` shows it as a table.
The control API is `POST /path {"name": ...}` on the loopback status listener (`STATUS_LISTEN`). The two can run
together because `wireguard` dials from its own address and a policy rule (priority 5000, table 51820) sends that source through `wg0`, so
`tailscale0` (TUN mode) cannot capture its traffic and hide a dead link. `wireguard` and `wireguard-wss` share `wg0`, so they never run together. It needs
`NET_ADMIN` (not `/dev/net/tun`) and the kernel's wireguard module; without them the pathways are skipped. Use `network_mode: host` to mean the host: the bridge forwards to the agent's
WireGuard address, so every port the host listens on is reachable on the bridge's tailnet address. Inbound reachability is whatever the Tailscale ACL grants `tag:agent`.

`docker run` / compose: add `cap_add: [NET_ADMIN]`, nothing else for this pathway. Variables are in `config_from_env`'s docstring (`WG_PRIVATE_KEY`, `WG_PEER_PUBKEY`,
`WG_ADDRESS`, `WG_PEER_IP`, `WG_ENDPOINTS`, `WG_TUNNEL_TARGET`, `WG_BRIDGE_NAME`, `WG_IFACE`, `WG_MTU`); the controller writes all of them.
Limits: WireGuard inside wss is UDP over TCP (lower throughput, stalls under loss), the MTU is 1100 (anything above ~1170 does not fit the cluster's 1230-byte pod MTU and stalls the link), and a blocked network that drops both UDP and websockets still beats it.

## Choosing a pathway: parallel checks and a remembered winner

On every (re)connect the agent runs every pathway's pre-check at the same time (a slow or black-holed endpoint no longer delays the others), then tries the pathways in their configured order. The pathway that worked last is tried first, so a network where only the third domain works connects fast on every restart. The memory lives in `last-pathway.json` in the state directory and expires after `PATHWAY_MEMORY_TTL` seconds (default 21600, 6h; 0 forgets immediately). A remembered pathway whose pre-check now fails is skipped like any other.

## Cloudflare fallback (`cf-coordination.vmd1.dev`)

The last `TUNNEL_VIA_URL` entry, `wss://cf-coordination.vmd1.dev`, is proxied by Cloudflare. It helps on networks that block the cluster's IPs but allow Cloudflare. It only carries the unprivileged `tailscale-wss` pathways: a reverse-tunnel request sends no response headers until something connects, which Cloudflare cuts after ~100s, so the per-replica names are never proxied. Untested against a real blocking network.
