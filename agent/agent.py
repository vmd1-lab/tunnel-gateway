#!/usr/bin/env python3
"""tunnel-agent: reach the homelab from anywhere, over whichever pathway works.

The agent runs a list of *pathways* in priority order (native Tailscale first, then WebSocket-over-TLS
tunnels that look like ordinary HTTPS). Exactly one is active at a time. Every pathway exposes a local
SOCKS5 proxy; the agent's own stable front end (SOCKS5 + TCP port forwards) relays to whichever is active, so
whatever uses the agent never sees a failover except for connections that were open at that moment.

A pathway is "healthy" only if a SOCKS5 CONNECT to the canary (a homelab address) succeeds through it, so
"tailscaled is up but the network eats its packets" counts as down. Failed pathways back off exponentially;
while running on a lower-priority pathway the agent periodically retries the better ones and switches back.
"""
import asyncio
import ipaddress
import json
import logging
import os
import re
import signal
import ssl
import struct
import subprocess
import sys
import socket
import time
import zlib
from urllib.parse import urlparse

import yaml

import autotrust
import dnsproxy
import netmark

TRUST = {"enabled": False}  # result of autotrust.run(): which CA (if any) tailscaled additionally trusts
log = logging.getLogger("tunnel-agent")

TAILNET_V4, TAILNET_V6 = "100.64.0.0/10", "fd7a:115c:a1e0::/48"
EXIT_NODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$")


def parse_routes(value):
    """Subnet routes to advertise: a list or a comma/space separated string of CIDRs -> normalised, sorted, unique."""
    items = value.replace(",", " ").split() if isinstance(value, str) else list(value or [])
    out = set()
    for it in items:
        try:
            net = ipaddress.ip_network(str(it).strip(), strict=False)
        except ValueError:
            raise ValueError(f"{it!r} is not a network (use CIDR, e.g. 192.168.1.0/24)") from None
        if net.prefixlen == 0:
            raise ValueError(f"{it} is a default route: use the exit node setting for that")
        out.add(str(net))
    return sorted(out, key=lambda n: (":" in n, ipaddress.ip_network(n)))


class TsPrefs:
    """Tailscale settings the host CLI controls at run time (`vmd1 agent exit-node ...`, `routes ...`): which node is the exit
    node and which subnet routes this node advertises. Only the tailscale / tailscale-wss pathways use them. They are saved in the
    state dir, so a restart keeps them; the first start takes EXIT_NODE and ADVERTISE_ROUTES from the environment."""

    def __init__(self, path=None, exit_node="", routes=()):
        self.path, self.exit_node, self.routes = path, exit_node or "", list(routes)
        self.warnings = []
        if path:
            try:
                with open(path) as f:
                    d = json.load(f)
                self.exit_node = str(d.get("exit_node") or "")
                self.routes = parse_routes(d.get("advertise_routes") or [])
            except (OSError, ValueError, TypeError, AttributeError):
                pass

    def save(self):
        if not self.path:
            return
        try:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            with open(self.path, "w") as f:
                json.dump({"exit_node": self.exit_node, "advertise_routes": self.routes}, f)
        except OSError as e:
            log.warning("could not remember the Tailscale settings: %s", e)

    def snapshot(self):
        return {"exit_node": self.exit_node, "advertise_routes": list(self.routes)}

    def restore(self, snap):
        self.exit_node, self.routes = snap["exit_node"], list(snap["advertise_routes"])

    def flags(self, tun, up=False):
        """`tailscale up|set` flags for these settings. Always complete, because `up` refuses to change a saved setting it is
        not told about. An exit node needs a real tailscale0 (TUN); in userspace mode it is left out. `up` runs before tailscaled
        has a netmap, so it cannot resolve any exit node (name or IP): it clears it, and apply_prefs sets it with `tailscale set`
        as soon as tailscaled is up."""
        exit_node = self.exit_node if tun and not up else ""
        return [f"--exit-node={exit_node}", f"--exit-node-allow-lan-access={'true' if exit_node else 'false'}",
                f"--advertise-routes={','.join(self.routes)}"]


TS_PREFS = TsPrefs()


def forwarding_warnings(routes):
    """Subnet routing in TUN mode relies on the host forwarding packets; the container cannot switch that on itself."""
    out = []
    for fam, f in (("4", "/proc/sys/net/ipv4/ip_forward"), ("6", "/proc/sys/net/ipv6/conf/all/forwarding")):
        if any((":" in r) == (fam == "6") for r in routes):
            try:
                if open(f).read().strip() != "1":
                    out.append(f"IPv{fam} forwarding is off on the host: run `sudo vmd1 agent routes set ...` or sysctl it on")
            except OSError:
                pass
    return out


async def apply_snat(routes):
    """TUN mode runs tailscaled with --netfilter-mode=off, so it never masquerades. Packets from the tailnet to an advertised
    subnet would reach the LAN hosts with a 100.x source they cannot answer. Masquerade exactly those, in our own chain."""
    warn = []
    for tool, src, fam in (("iptables", TAILNET_V4, "4"), ("ip6tables", TAILNET_V6, "6")):
        mine = [r for r in routes if (":" in r) == (fam == "6")]

        async def ipt(*a):
            p = await asyncio.create_subprocess_exec(tool, "-w", "5", "-t", "nat", *a, stdout=asyncio.subprocess.PIPE,
                                                     stderr=asyncio.subprocess.STDOUT)
            out, _ = await p.communicate()
            return p.returncode, out.decode(errors="replace").strip()
        try:
            await ipt("-N", "TA-SNAT")
            rc, _ = await ipt("-C", "POSTROUTING", "-j", "TA-SNAT")
            if rc != 0 and mine:
                rc, out = await ipt("-I", "POSTROUTING", "1", "-j", "TA-SNAT")
                if rc != 0:
                    warn.append(f"{tool}: could not hook the masquerade chain: {out[-120:]}")
                    continue
            await ipt("-F", "TA-SNAT")
            for r in mine:
                rc, out = await ipt("-A", "TA-SNAT", "-s", src, "-d", r, "-j", "MASQUERADE")
                if rc != 0:
                    warn.append(f"{tool}: masquerade for {r} failed: {out[-120:]}")
        except OSError as e:
            if mine:
                warn.append(f"{tool} is not available, so LAN hosts may not answer the tailnet: {e}")
    return warn


class SocksError(Exception):
    pass


# ---------------------------------------------------------------- SOCKS5 (CONNECT only)

def encode_addr(host: str) -> bytes:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raw = host.encode()
        if len(raw) > 255:
            raise SocksError("hostname too long")
        return b"\x03" + bytes([len(raw)]) + raw
    return (b"\x01" if ip.version == 4 else b"\x04") + ip.packed


async def read_addr(r: asyncio.StreamReader, atyp: int) -> str:
    if atyp == 1:
        return str(ipaddress.IPv4Address(await r.readexactly(4)))
    if atyp == 4:
        return str(ipaddress.IPv6Address(await r.readexactly(16)))
    if atyp == 3:
        n = (await r.readexactly(1))[0]
        return (await r.readexactly(n)).decode()
    raise SocksError(f"unsupported address type {atyp}")


async def socks5_connect(host, port, proxy, timeout=8.0):
    """Open a TCP connection to host:port through the SOCKS5 proxy at (addr, port). Returns (reader, writer)."""
    async def go():
        r, w = await asyncio.open_connection(*proxy)
        try:
            w.write(b"\x05\x01\x00")
            await w.drain()
            if await r.readexactly(2) != b"\x05\x00":
                raise SocksError("proxy refused no-auth")
            w.write(b"\x05\x01\x00" + encode_addr(host) + struct.pack("!H", port))
            await w.drain()
            _, rep, _, atyp = await r.readexactly(4)
            if rep != 0:
                raise SocksError(f"connect {host}:{port} failed (reply {rep})")
            await read_addr(r, atyp)
            await r.readexactly(2)
            return r, w
        except BaseException:
            w.close()
            raise
    try:
        return await asyncio.wait_for(go(), timeout)
    except asyncio.TimeoutError:
        raise SocksError(f"connect {host}:{port} timed out") from None


async def pipe(r, w):
    try:
        while data := await r.read(65536):
            w.write(data)
            await w.drain()
    except (ConnectionError, asyncio.CancelledError, OSError):
        pass
    finally:
        try:
            w.close()
        except Exception:
            pass


async def relay(r1, w1, r2, w2):
    await asyncio.gather(pipe(r1, w2), pipe(r2, w1))


# ---------------------------------------------------------------- pathways

async def url_reachable(url, sni=None, timeout=6.0) -> bool:
    u = urlparse(url)
    tls = u.scheme in ("wss", "https")
    return await reachable(u.hostname, u.port or (443 if tls else 80), tls=tls, sni=sni, timeout=timeout)


async def reachable(host, port, tls=False, sni=None, timeout=6.0) -> bool:
    """TCP connect (and TLS handshake when `tls`) to host:port. Certificates are not checked: this only asks
    whether the network lets the connection through, which is what DPI/SNI blocking interferes with."""
    ctx = None
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    try:
        r, w = await asyncio.wait_for(
            netmark.open_connection(host, port, ssl=ctx, server_hostname=(sni or host) if tls else None), timeout)
        w.close()
        return True
    except (OSError, ssl.SSLError, asyncio.TimeoutError):
        return False


def tls_args(url, cfg, verified=None):
    """wstunnel does NOT verify the server certificate unless told to. `verified` is the decision from
    decide_verify(); None means "strict unless verify_tls is false" (used where no decision was made)."""
    if not url.startswith("wss://"):
        return []
    on = (cfg.get("verify_tls", True) is not False) if verified is None else verified
    return ["--tls-verify-certificate"] if on else []


async def tls_verifies(url, sni=None, timeout=6.0) -> bool:
    """Does the server's certificate verify against the system roots? False only when TLS itself works but the
    certificate is untrusted (self-signed, or a middlebox re-signing it). Unreachable counts as True: the
    reachability precheck handles that, and a blocked network should not flip us to the weaker mode."""
    u = urlparse(url)
    try:
        _, w = await asyncio.wait_for(
            netmark.open_connection(u.hostname, u.port or 443, ssl=ssl.create_default_context(),
                                    server_hostname=sni or u.hostname), timeout)
        w.close()
        return True
    except ssl.SSLCertVerificationError:
        return False
    except (OSError, asyncio.TimeoutError, ssl.SSLError):
        return True


async def decide_verify(url, cfg, who):
    """verify_tls: true = always verify (fail if untrusted); false (default) = trust any certificate; auto = verify when the
    certificate checks out, otherwise carry on unverified with a warning. Returns (verify?, label)."""
    if not url.startswith("wss://"):
        return False, None
    mode = cfg.get("verify_tls", "false")
    if mode is True or mode == "true":
        return True, "verified"
    if mode is False or mode == "false":
        return False, "unverified"
    if await tls_verifies(url, cfg.get("sni")):
        return True, "verified"
    log.warning("%s: the tunnel's TLS certificate is not trusted here (self-signed, or a proxy re-signing it). "
                "Continuing UNVERIFIED: whoever is in the middle can read this pathway's secret and traffic. "
                "Set verify_tls: true to refuse instead.", who)
    return False, "unverified"


class Pathway:
    """One way of reaching the homelab. start() brings up a SOCKS5 proxy on 127.0.0.1:self.port."""

    def __init__(self, name: str):
        self.name = name
        self.port = 0
        self.expose: list[dict] = []  # ports on THIS machine to publish to the homelab side (see parse_expose)
        self.canary = None  # (host, port) override of the global canary: tailnet IPs mean nothing to the gateway
        self.group = None  # pathways in one group share a node identity (or interface) and cannot run at the same time
        self.stage = None  # pathways of one stage are started together and all kept if they come up (None: a stage of its own)
        self.sticky = None  # a working pathway that is never swapped for a "better" one (None: yes if it has a group)

    async def precheck(self) -> bool:
        """Cheap test that this pathway has a chance, run before it displaces a working pathway of its group."""
        return True

    async def start(self):
        raise NotImplementedError

    def endpoints(self) -> dict:
        """Where each exposed port can be reached from the homelab side while this pathway is active."""
        return {}

    async def stop(self):
        pass

    def alive(self) -> bool:
        return True


class ProcPathway(Pathway):
    def __init__(self, name):
        super().__init__(name)
        self.procs: list[asyncio.subprocess.Process] = []
        self._pumps: list[asyncio.Task] = []

    async def spawn(self, *argv, env=None):
        p = await asyncio.create_subprocess_exec(
            *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
            env={**os.environ, **(env or {})})
        self.procs.append(p)
        self._pumps.append(asyncio.create_task(self._pump(p, os.path.basename(argv[0]))))
        return p

    async def _pump(self, p, tag):
        async for line in p.stdout:
            log.info("[%s/%s] %s", self.name, tag, line.decode(errors="replace").rstrip())

    def alive(self):
        return bool(self.procs) and all(p.returncode is None for p in self.procs)

    async def stop(self):
        for p in reversed(self.procs):
            if p.returncode is None:
                p.terminate()
                try:
                    await asyncio.wait_for(p.wait(), 5)
                except asyncio.TimeoutError:
                    p.kill()
                    await p.wait()
        for t in self._pumps:
            t.cancel()
        self.procs, self._pumps = [], []


class TailscalePath(ProcPathway):
    """Native Tailscale in userspace mode (no TUN or capabilities needed). Direct UDP, or DERP over 443."""

    def __init__(self, name, cfg):
        super().__init__(name)
        self.cfg = cfg
        self.group = "tailscale"
        self.aux_port = 0  # local HTTP proxy port of the helper tunnel when cfg["via"] is set
        self.sock = None   # tailscaled's control socket, once started

    def via_argv(self, verify=None):
        """The wstunnel helper for `via:` pathways: a local HTTP proxy whose traffic leaves through the tunnel."""
        v = self.cfg["via"]
        argv = ["wstunnel", "client", "--no-color", "--log-lvl", v.get("log_level", "WARN"),
                "-L", f"http://127.0.0.1:{self.aux_port}", "--http-upgrade-path-prefix", v["secret"],
                *netmark.wstunnel_args(), *tls_args(v["url"], v, verify)]
        if v.get("sni"):
            argv += ["--tls-sni-override", v["sni"]]
        if v.get("host_header"):
            argv += ["-H", f"Host: {v['host_header']}"]
        if v.get("proxy"):
            argv += ["--http-proxy", v["proxy"]]
        return argv + [v["url"]]

    def tailscaled_env(self):
        env = {}
        if TRUST.get("bundle"):  # AUTO_TRUST_CA: system roots + the interception CA, for tailscaled only (Go honours SSL_CERT_FILE)
            env["SSL_CERT_FILE"] = TRUST["bundle"]
        if self.cfg.get("via"):
            proxy = f"http://127.0.0.1:{self.aux_port}"
            # tailscaled sends its control-plane and DERP connections through HTTPS_PROXY. UDP/STUN simply fails
            # (harmless). Log upload is switched off so the only hosts the tunnel has to reach are control and DERP.
            env.update({"HTTPS_PROXY": proxy, "HTTP_PROXY": proxy, "TS_NO_LOGS_NO_SUPPORT": "true"})
        return env or None

    async def precheck(self):
        v = self.cfg.get("via")
        if not v:
            ls = self.cfg.get("login_server")
            u = urlparse(ls) if ls else None
            host = u.hostname if u else "controlplane.tailscale.com"
            tls = (u.scheme == "https") if u else True
            return await reachable(host, (u.port if u and u.port else (443 if tls else 80)), tls=tls)
        if v.get("proxy"):
            return True
        return await url_reachable(v["url"], v.get("sni"))

    async def start(self):
        c = self.cfg
        state = c.get("state_dir", "/var/lib/tailscale")
        sock = self.sock = f"/tmp/tailscaled-{self.name}.sock"
        os.makedirs(state, exist_ok=True)
        if c.get("via"):
            verify, self.tls = await decide_verify(c["via"]["url"], c["via"], self.name)
            await self.spawn(*self.via_argv(verify))
            await asyncio.sleep(0.5)
            if not self.alive():
                raise RuntimeError("wstunnel helper exited")
        # tun: a real tailscale0 interface (needs NET_ADMIN + /dev/net/tun, and host networking to mean the host).
        # Then every port the host listens on is reachable on the tailnet with no `expose` list. Userspace mode
        # (default) needs no privileges but only publishes the `expose` ports.
        await self.spawn("tailscaled", "--tun=tailscale0" if self.tun else "--tun=userspace-networking",
                         f"--socks5-server=127.0.0.1:{self.port}",
                         f"--socket={sock}", f"--statedir={state}", "--port=0", env=self.tailscaled_env())
        for _ in range(50):
            if os.path.exists(sock):
                break
            if not self.alive():
                raise RuntimeError("tailscaled exited")
            await asyncio.sleep(0.2)
        up = ["tailscale", f"--socket={sock}", "up", "--timeout=25s", "--accept-dns=false",
              f"--hostname={c['hostname']}"]
        if c.get("authkey"):
            up.append(f"--authkey={c['authkey']}")
        if c.get("login_server"):
            up.append(f"--login-server={c['login_server']}")
        if self.tun:
            # TUN mode: tailscaled's iptables chain drops packets from 100.64.0.0/10 that arrive on any interface but tailscale0.
            # That kills the replies of the `wireguard` pathway (wg0 carries tailnet addresses too) when both run side by side. This
            # is an end device, not a router, so it needs none of tailscaled's netfilter rules.
            up.append("--netfilter-mode=off")
        if c.get("accept_routes"):
            up.append("--accept-routes")
        up += TS_PREFS.flags(self.tun, up=True)
        p = await asyncio.create_subprocess_exec(*up, stdout=asyncio.subprocess.PIPE,
                                                 stderr=asyncio.subprocess.STDOUT)
        try:
            out, _ = await asyncio.wait_for(p.communicate(), 35)
        except asyncio.TimeoutError:
            p.kill()
            raise RuntimeError("tailscale up timed out (control plane unreachable?)") from None
        if p.returncode != 0:
            raise RuntimeError("tailscale up failed: " + out.decode(errors="replace").strip()[-200:])
        try:
            if TS_PREFS.exit_node and self.tun:
                await self.wait_netmap()  # an exit node can only be resolved once tailscaled has its peers
            await self.apply_prefs()
        except RuntimeError as e:  # a stale exit node name must not cost us the pathway
            TS_PREFS.warnings.append(f"could not apply the saved exit node / routes: {e}")
            log.warning("%s: %s", self.name, TS_PREFS.warnings[-1])
        if self.expose and not self.tun:
            # Userspace mode has no kernel route to local ports, so inbound tailnet connections are only
            # delivered where `tailscale serve` says. Reset first so removed ports do not linger in the state dir.
            await self._ts(sock, "serve", "reset")
            for e in self.expose:
                await self._ts(sock, "serve", "--bg", f"--tcp={e['tailnet_port']}", f"tcp://{e['target']}")

    async def _ts(self, sock, *args):
        p = await asyncio.create_subprocess_exec("tailscale", f"--socket={sock}", *args,
                                                 stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        try:
            out, _ = await asyncio.wait_for(p.communicate(), 20)
        except asyncio.TimeoutError:
            p.kill()
            raise RuntimeError(f"tailscale {args[0]} timed out") from None
        if p.returncode != 0:
            raise RuntimeError(f"tailscale {' '.join(args)} failed: " + out.decode(errors="replace").strip()[-200:])
        return out.decode(errors="replace")

    async def after_prefs(self):
        """Host-side work that goes with the exit node / subnet route settings (TUN mode only)."""
        TS_PREFS.warnings = []
        if self.cfg.get("tun") and TS_PREFS.routes:
            TS_PREFS.warnings += forwarding_warnings(TS_PREFS.routes)
        if self.tun:
            TS_PREFS.warnings += await apply_snat(TS_PREFS.routes)
        if TS_PREFS.exit_node and not self.tun:
            TS_PREFS.warnings.append("the exit node is not used: it needs TUN mode (NET_ADMIN and /dev/net/tun)")


    async def wait_netmap(self, timeout=30.0):
        """Wait until tailscaled is Running and knows its peers (`tailscale set --exit-node=<name>` needs them)."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                d = json.loads(await self._ts(self.sock, "status", "--json"))
                if d.get("BackendState") == "Running" and d.get("Peer"):
                    return
            except (RuntimeError, ValueError, OSError):
                pass
            await asyncio.sleep(1)

    async def apply_prefs(self):
        """Switch the running tailscaled to the current TS_PREFS (`tailscale set`; no re-login)."""
        await self._ts(self.sock, "set", *TS_PREFS.flags(self.tun))
        await self.after_prefs()

    async def live(self):
        """What tailscaled reports right now: the exit node in use and whether the control plane approved the routes."""
        try:
            d = json.loads(await self._ts(self.sock, "status", "--json"))
        except (RuntimeError, ValueError, OSError):
            return None
        ex = d.get("ExitNodeStatus") or {}
        me = d.get("Self") or {}
        return {"exit_node_in_use": bool(ex), "exit_node_online": ex.get("Online") if ex else None,
                "exit_node_ips": ex.get("TailscaleIPs") or [], "routes_approved": me.get("PrimaryRoutes") or [],
                "tailscale_ips": me.get("TailscaleIPs") or []}

    @property
    def tun(self):
        return bool(self.cfg.get("tun"))

    def endpoints(self):
        if self.tun:
            return {"all-ports": f"{self.cfg['hostname']}:<any port the host listens on>"}
        return {e["name"]: f"{self.cfg['hostname']}:{e['tailnet_port']}" for e in self.expose}


class WireGuardPath(ProcPathway):
    """WireGuard to this agent's bridge in the lab, a Tailscale device that forwards every port to us (kubernetes/resources/
    projects/tunnel-gateway). Two ways to reach the bridge: direct UDP (cfg["endpoints"]), or the same UDP inside a wstunnel
    wss:// tunnel (cfg["via"]) for networks that only allow HTTPS. Traffic is bidirectional: the bridge forwards its tailnet
    address's ports to us, and we reach the tailnet through it. Needs CAP_NET_ADMIN and the kernel's wireguard module,
    not /dev/net/tun. There is no SOCKS server in a WireGuard link, so a tiny one here dials through the interface."""

    def __init__(self, name, cfg):
        super().__init__(name)
        self.cfg = cfg
        self.aux_port = 0  # local UDP port of the wstunnel helper when cfg["via"] is set
        self.group = "wireguard"  # one interface (wg0), one peer: wireguard and wireguard-wss cannot run side by side...
        self.sticky = False  # ...but unlike Tailscale a working one may be swapped for a better one
        self._srv = None
        self._iface = cfg.get("iface", "wg0")
        self._src = cfg["address"].split("/")[0]
        self._table = str(cfg.get("route_table", 51820))

    async def precheck(self):
        if not have_net_admin():
            return False
        v = self.cfg.get("via")
        if v:
            return True if v.get("proxy") else await url_reachable(v["url"], v.get("sni"))
        return True  # UDP cannot be probed; the handshake in start() decides

    async def _run(self, *argv, stdin=None):
        p = await asyncio.create_subprocess_exec(*argv, stdin=asyncio.subprocess.PIPE if stdin else None,
                                                 stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        out, _ = await asyncio.wait_for(p.communicate(stdin.encode() if stdin else None), 20)
        if p.returncode != 0:
            raise RuntimeError(f"{' '.join(argv[:3])} failed: " + out.decode(errors="replace").strip()[-200:])
        return out.decode(errors="replace")

    async def _handshake(self, timeout):
        loop = asyncio.get_running_loop()
        end = loop.time() + timeout
        while loop.time() < end:
            out = await self._run("wg", "show", self._iface, "latest-handshakes")
            if any(int(ln.split()[1]) > 0 for ln in out.splitlines() if len(ln.split()) == 2):
                return True
            await asyncio.sleep(0.5)
        return False

    async def start(self):
        c, ifc = self.cfg, self._iface
        await self._teardown_iface()
        if c.get("via"):
            v = c["via"]
            verify, self.tls = await decide_verify(v["url"], v, self.name)
            argv = ["wstunnel", "client", "--no-color", "--log-lvl", v.get("log_level", "WARN"),
                    "-L", f"udp://127.0.0.1:{self.aux_port}:{c['target']}?timeout_sec=0",
                    "--http-upgrade-path-prefix", v["secret"], *netmark.wstunnel_args(), *tls_args(v["url"], v, verify)]
            if v.get("sni"):
                argv += ["--tls-sni-override", v["sni"]]
            if v.get("host_header"):
                argv += ["-H", f"Host: {v['host_header']}"]
            if v.get("proxy"):
                argv += ["--http-proxy", v["proxy"]]
            await self.spawn(*argv, v["url"])
            await asyncio.sleep(0.5)
            if not self.alive_procs():
                raise RuntimeError("wstunnel helper exited")
            endpoints, wait = [f"127.0.0.1:{self.aux_port}"], c.get("handshake_wait_via", 12)
        else:
            endpoints, wait = list(c["endpoints"]), c.get("handshake_wait", 5)
        await self._run("ip", "link", "add", ifc, "type", "wireguard")
        await self._run("wg", "set", ifc, "private-key", "/dev/stdin", stdin=c["private_key"] + "\n")
        await self._run("ip", "address", "add", c["address"], "dev", ifc)
        await self._run("ip", "link", "set", ifc, "mtu", str(c.get("mtu", 1100)), "up")
        await self._run("ip", "route", "replace", c.get("tailnet_range", "100.64.0.0/10"), "dev", ifc)
        if c.get("source_route", True):
            # Our own SOCKS server dials from the WireGuard address, and a policy rule sends that source through wg0 alone.
            # Without it a second tailnet device on this host (tailscale0, from tailscale-wss) wins the route to
            # 100.64.0.0/10 and this pathway would "work" through the other one, hiding a dead WireGuard link.
            await self._run("ip", "route", "replace", c.get("tailnet_range", "100.64.0.0/10"), "dev", ifc, "table", self._table)
            await self._run("ip", "rule", "add", "from", self._src + "/32", "lookup", self._table, "priority", "5000")
        for ep in endpoints:
            await self._run("wg", "set", ifc, "peer", c["peer_pubkey"], "endpoint", ep, "persistent-keepalive", "25",
                            "allowed-ips", ",".join([c["peer_ip"] + "/32", c.get("tailnet_range", "100.64.0.0/10")]))
            if await self._handshake(wait):
                log.info("%s: WireGuard handshake with %s", self.name, ep)
                break
            log.warning("%s: no WireGuard handshake with %s", self.name, ep)
        else:
            raise RuntimeError("no WireGuard handshake (UDP blocked, or the bridge is down)")
        self._srv = await asyncio.start_server(self._socks, "127.0.0.1", self.port)

    def alive_procs(self):
        return all(p.returncode is None for p in self.procs)

    def alive(self):
        return self._srv is not None and self.alive_procs()

    async def _socks(self, r, w):
        """Minimal no-auth SOCKS5 CONNECT that dials through the system route (wg0 for the tailnet range)."""
        try:
            n = (await r.readexactly(2))[1]
            await r.readexactly(n)
            w.write(b"\x05\x00")
            _, cmd, _, atyp = await r.readexactly(4)
            host = await read_addr(r, atyp)
            port = struct.unpack("!H", await r.readexactly(2))[0]
            if cmd != 1:
                w.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                w.close()
                return
            local = (self._src, 0) if self.cfg.get("source_route", True) else None
            ur, uw = await asyncio.wait_for(asyncio.open_connection(host, port, local_addr=local), 10)
        except (asyncio.IncompleteReadError, SocksError, OSError, asyncio.TimeoutError):
            try:
                w.write(b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00")
                await w.drain()
            except OSError:
                pass
            w.close()
            return
        w.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        await w.drain()
        await relay(r, w, ur, uw)

    async def _teardown_iface(self):
        for _ in range(3):  # a rule left behind by an earlier run or crash would send our source nowhere
            try:
                await self._run("ip", "rule", "del", "from", self._src + "/32", "lookup", self._table, "priority", "5000")
            except (RuntimeError, OSError, asyncio.TimeoutError):
                break
        try:
            await self._run("ip", "link", "del", self._iface)
        except (RuntimeError, OSError, asyncio.TimeoutError):
            pass  # not there

    async def stop(self):
        if self._srv:
            self._srv.close()
            self._srv = None
        await super().stop()
        await self._teardown_iface()

    def endpoints(self):
        return {"all-ports": f"{self.cfg.get('bridge_name', '<agent>-bridge')}:<any port the host listens on> (the lab bridge forwards them)"}


class WstunnelPath(ProcPathway):
    """SOCKS5 over a WebSocket tunnel (wstunnel). Over wss:// on 443 it is indistinguishable from HTTPS to
    anything that is not terminating TLS; the secret path prefix is the credential."""

    def __init__(self, name, cfg):
        super().__init__(name)
        self.cfg = cfg

    async def start(self):
        c = self.cfg
        argv = ["wstunnel", "client", "--no-color", "--log-lvl", c.get("log_level", "WARN"),
                "-L", f"socks5://127.0.0.1:{self.port}", "--http-upgrade-path-prefix", c["secret"]]
        for e in self.expose:
            # Reverse tunnel bound to the gateway pod's LOOPBACK, never public: reach it with a `wstunnel client`
            # holding the separate client secret. The port must be in this agent's slice on the gateway.
            argv += ["-R", f"tcp://127.0.0.1:{e['gateway_port']}:{e['target']}"]
        verify, self.tls = await decide_verify(c["url"], c, self.name)
        argv += netmark.wstunnel_args() + tls_args(c["url"], c, verify)
        if c.get("sni"):
            argv += ["--tls-sni-override", c["sni"]]
        if c.get("host_header"):
            argv += ["-H", f"Host: {c['host_header']}"]
        if c.get("proxy"):
            argv += ["--http-proxy", c["proxy"]]
        argv.append(c["url"])
        await self.spawn(*argv)
        await asyncio.sleep(0.5)
        if not self.alive():
            raise RuntimeError("wstunnel exited")

    async def precheck(self):
        if self.cfg.get("proxy"):
            return True
        return await url_reachable(self.cfg["url"], self.cfg.get("sni"))

    def endpoints(self):
        gw = self.cfg.get("gateway_host", "<gateway>")
        return {e["name"]: f"{gw} loopback :{e['gateway_port']} (private: wstunnel client + client secret)"
                for e in self.expose}


# ---------------------------------------------------------------- supervisor

class Supervisor:
    def __init__(self, pathways, canary, probe_interval=15, fail_threshold=2, upgrade_interval=300,
                 start_timeout=30, probe_timeout=6, backoff_base=10, backoff_max=300, start_poll=1.0,
                 clock=time.monotonic, memory_path=None, memory_ttl=21600, wall=time.time,
                 preferred="tailscale-wss", preferred_path=None):
        self.start_poll = start_poll
        self.memory_path, self.memory_ttl, self.wall = memory_path, memory_ttl, wall
        self.remembered = self._load_memory()
        # Which active pathway carries new connections when several are up: `vmd1 agent path pick` changes it (and it survives a
        # restart); "default" goes back to the configured one. If it is not up, the best pathway that is carries them.
        self.default_preferred, self.preferred_path = preferred, preferred_path
        self.preferred = self._load_preferred() or preferred
        self.pathways = pathways
        self.canary = canary
        self.probe_interval = probe_interval
        self.fail_threshold = fail_threshold
        self.upgrade_interval = upgrade_interval
        self.start_timeout = start_timeout
        self.probe_timeout = probe_timeout
        self.backoff_base = backoff_base
        self.backoff_max = backoff_max
        self.clock = clock
        self.actives: list[Pathway] = []  # every pathway that is up, best first; traffic uses the first that connects
        self.counts: dict[str, int] = {}  # consecutive failed probes per active pathway
        self.rtt: dict[str, float] = {}  # smoothed seconds to reach the canary through each pathway (its speed, as measured)
        self.since = clock()
        self.last_upgrade_try = clock()
        self.info = {p.name: {"state": "idle", "error": None, "failures": 0, "retry_at": 0.0} for p in pathways}

    @property
    def active(self):
        """The preferred pathway that is up (status and `remember` report this one)."""
        return self.actives[0] if self.actives else None

    @property
    def fails(self):
        return self.counts.get(self.active.name, 0) if self.active else 0

    def _load_preferred(self):
        try:
            with open(self.preferred_path) as f:
                name = json.load(f)["name"]
            return name if isinstance(name, str) else None
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def pick(self, name):
        """Make `name` (an active pathway) carry new connections; "default" restores the configured choice."""
        if name in ("default", "auto"):
            self.preferred = self.default_preferred
            if self.preferred_path:
                try:
                    os.remove(self.preferred_path)
                except OSError:
                    pass
            return self.carrying().name if self.actives else None
        if not any(self._is(p, name) for p in self.pathways):
            raise ValueError(f"no pathway named {name!r}")
        if not any(self._is(p, name) for p in self.actives):
            raise ValueError(f"{name} is not up (up now: {', '.join(p.name for p in self.actives) or 'nothing'})")
        self.preferred = name
        if self.preferred_path:
            try:
                os.makedirs(os.path.dirname(self.preferred_path), exist_ok=True)
                with open(self.preferred_path, "w") as f:
                    json.dump({"name": name}, f)
            except OSError as e:
                log.warning("could not remember the choice of pathway: %s", e)
        return name

    @staticmethod
    def _is(p, name):
        """p is `name` or one of its variants under another domain / IP (tailscale-wss-2, tailscale-wss-alt1)."""
        return p.name == name or re.fullmatch(re.escape(name) + r"(-\d+|-alt\d+)", p.name) is not None

    def _order(self):
        """Active pathways in the order connections try them: the chosen one first, then by priority."""
        return sorted(self.actives, key=lambda p: not self._is(p, self.preferred))

    def carrying(self):
        return self._order()[0]

    def _load_memory(self):
        """The pathway that worked last time (and recently), so a restart does not rediscover it through slow failures."""
        if not self.memory_path or not self.memory_ttl:
            return None
        try:
            with open(self.memory_path) as f:
                m = json.load(f)
            if self.wall() - float(m["at"]) <= self.memory_ttl and isinstance(m["name"], str):
                return m["name"]
        except (OSError, ValueError, KeyError, TypeError):
            pass
        return None

    def _remember(self, name):
        self.remembered = name
        if not self.memory_path or not self.memory_ttl:
            return
        try:
            os.makedirs(os.path.dirname(self.memory_path), exist_ok=True)
            with open(self.memory_path, "w") as f:
                json.dump({"name": name, "at": self.wall()}, f)
        except OSError as e:
            log.debug("could not remember the pathway: %s", e)

    async def _candidates(self):
        """Pathways worth starting, best first. Every ready pathway is prechecked at the same time, so a network that blocks
        most of them costs one precheck timeout, not one per pathway. The remembered pathway goes first."""
        ready = [p for p in self.pathways if self._ready(p)]
        results = await asyncio.gather(*(p.precheck() for p in ready), return_exceptions=True)
        ok = []
        for p, r in zip(ready, results):
            if r is True:
                ok.append(p)
            else:
                self._fail(p, "precheck failed (network still blocks it)")
        if self.remembered:
            ok.sort(key=lambda p: p.name != self.remembered)  # stable: the rest keep their priority order
        return ok

    def active_port(self):
        return self.active.port if self.active else None

    async def connect(self, host, port, timeout=10.0):
        """Through the chosen pathway; if it cannot connect and another is up, through that one."""
        if not self.actives:
            raise SocksError("no pathway is up")
        err = None
        for p in self._order():
            try:
                return await socks5_connect(host, port, ("127.0.0.1", p.port), timeout)
            except (SocksError, OSError) as e:
                err = e
        raise err

    async def probe(self, p) -> bool:
        try:
            host, port = p.canary or self.canary
            t0 = time.monotonic()
            r, w = await socks5_connect(host, port, ("127.0.0.1", p.port), self.probe_timeout)
            took = time.monotonic() - t0
            w.close()
            self.rtt[p.name] = took if p.name not in self.rtt else 0.7 * self.rtt[p.name] + 0.3 * took
            self.info[p.name]["rtt_ms"] = round(self.rtt[p.name] * 1000, 1)
            return True
        except (SocksError, OSError) as e:
            self.info[p.name]["error"] = str(e)
            return False

    def _fail(self, p, why):
        i = self.info[p.name]
        i["failures"] += 1
        i["error"] = why
        i["state"] = "failed"
        wait = min(self.backoff_base * 2 ** (i["failures"] - 1), self.backoff_max)
        i["retry_at"] = self.clock() + wait
        log.warning("pathway %s failed (%s); retry in %ds", p.name, why, wait)

    def _ready(self, p):
        return self.clock() >= self.info[p.name]["retry_at"]

    async def try_start(self, p) -> bool:
        self.info[p.name]["state"] = "starting"
        try:
            await p.start()
        except Exception as e:
            await p.stop()
            self._fail(p, str(e))
            return False
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.start_timeout  # real time: the injected clock only drives backoff
        while loop.time() < deadline:
            if not p.alive():
                break
            if await self.probe(p):
                return True
            await asyncio.sleep(self.start_poll)
        why = self.info[p.name]["error"] or "canary unreachable"
        await p.stop()
        self._fail(p, why)
        return False

    def _activate(self, p):
        i = self.info[p.name]
        i.update(state="active", error=None, failures=0, retry_at=0.0)
        before = self.active
        if p not in self.actives:
            self.actives.append(p)
            self.actives.sort(key=self.pathways.index)
        self.counts[p.name] = 0
        if self.active is not before:
            self.since = self.clock()
        log.info("active pathway: %s", p.name)
        self._remember(self.active.name)

    def _stage(self, p):
        return p.stage if p.stage is not None else self.pathways.index(p)

    @staticmethod
    def _sticky(p):
        return p.sticky if p.sticky is not None else p.group is not None

    def _by_stage(self, pathways):
        """Group pathways by stage, in the order the stages first appear."""
        out = {}
        for p in pathways:
            out.setdefault(self._stage(p), []).append(p)
        return list(out.values())

    async def _start_stage(self, members):
        """Start a stage's pathways at the same time and keep every one that comes up. Pathways that share a group (one node
        identity, one interface) cannot run together, so each group is a chain: its members are tried in order (for example
        tailscale-wss under the home domain, then under an edge domain) and the first that comes up is the one kept."""
        chains = {}
        for p in members:
            chains.setdefault(p.group if p.group is not None else id(p), []).append(p)

        async def chain(ps):
            for p in ps:
                try:
                    if await self.try_start(p):
                        return p
                except Exception as e:  # noqa: BLE001 - one broken pathway must not stop the others
                    await p.stop()
                    self._fail(p, f"start crashed: {e!r}")
            return None
        results = await asyncio.gather(*(chain(ps) for ps in chains.values()))
        up = [p for p in results if p is not None]
        for p in up:
            self._activate(p)
        return up

    async def _check_actives(self):
        before = self.active
        oks = await asyncio.gather(*(self._healthy(p) for p in self.actives))
        for p, ok in zip(list(self.actives), oks):
            if ok:
                self.counts[p.name] = 0
                continue
            self.counts[p.name] = self.counts.get(p.name, 0) + 1
            if not p.alive() or self.counts[p.name] >= self.fail_threshold:
                self.actives.remove(p)
                self.counts.pop(p.name, None)
                await p.stop()
                self._fail(p, self.info[p.name]["error"] or "lost")
        if self.active is not before and self.active:
            self.since = self.clock()

    async def _healthy(self, p):
        return p.alive() and await self.probe(p)

    async def _prechecked(self, pathways):
        results = await asyncio.gather(*(p.precheck() for p in pathways), return_exceptions=True)
        ok = []
        for p, r in zip(pathways, results):
            if r is True:
                ok.append(p)
            else:
                self._fail(p, "precheck failed (network still blocks it)")
        return ok

    async def _fill(self):
        """A stage keeps all its pathways: bring back one that dropped or never came up, once its backoff is over."""
        stages = {self._stage(p) for p in self.actives}
        held = {p.group for p in self.actives if p.group}
        missing = [p for p in self.pathways
                   if p not in self.actives and self._stage(p) in stages and self._ready(p) and p.group not in held]
        if missing:
            await self._start_stage(await self._prechecked(missing))

    async def _upgrade(self):
        """Only pathways that are not sticky (not Tailscale) go looking for something better, every upgrade_interval.
        A working Tailscale pathway is kept until it actually fails: switching restarts tailscaled and drops connections."""
        if any(self._sticky(p) for p in self.actives) or self.clock() - self.last_upgrade_try < self.upgrade_interval:
            return
        self.last_upgrade_try = self.clock()
        best = min(self._stage(p) for p in self.actives)
        better = [p for p in self.pathways if self._stage(p) < best and self._ready(p)]
        for members in self._by_stage(await self._prechecked(better)):
            groups = {m.group for m in members if m.group}
            # Same node identity or interface: two cannot run side by side, so the working one is stopped first (the
            # precheck above is what makes that worth it).
            for a in [a for a in self.actives if a.group in groups]:
                self.actives.remove(a)
                await a.stop()
                self.info[a.name]["state"] = "idle"
            old = list(self.actives)
            if await self._start_stage(members):
                for a in old:
                    self.actives.remove(a)
                    await a.stop()
                    self.info[a.name]["state"] = "idle"
                return

    async def tick(self):
        await self._check_actives()
        if not self.actives:
            for members in self._by_stage(await self._candidates()):
                if await self._start_stage(members):
                    return
            return
        await self._fill()
        await self._upgrade()

    async def run(self):
        while True:
            try:
                await self.tick()
            except Exception:
                log.exception("supervisor tick failed")
            await asyncio.sleep(self.probe_interval if self.active else 2)

    def status(self):
        now = self.clock()
        return {"active": self.active.name if self.active else None,
                "active_for_s": int(now - self.since) if self.active else None,
                "active_all": [p.name for p in self.actives],
                "selected": self.carrying().name if self.actives else None, "preferred": self.preferred,
                "reachable_at": {k: v for p in reversed(self.actives) for k, v in p.endpoints().items()},
                "auto_trust_ca": TRUST, "tailscale": {**TS_PREFS.snapshot(), "warnings": TS_PREFS.warnings},
                "pathways": {n: {**i, "retry_in_s": max(0, int(i["retry_at"] - now)), "tunnel": self._tunnel(n), "tls": self._tls(n)}
                             for n, i in self.info.items()}}

    def _ts_paths(self):
        return [p for p in self.pathways if isinstance(p, TailscalePath)]

    async def tailscale_set(self, exit_node=None, routes=None):
        """Change the exit node and/or the advertised subnet routes of every running tailscale pathway (`vmd1 agent exit-node`,
        `vmd1 agent routes`). None leaves a setting alone; "" or [] clears it. All or nothing: a refusal by tailscaled puts the
        old settings back. With no tailscale pathway up the new settings are saved and used when one starts."""
        new = TS_PREFS.snapshot()
        if exit_node is not None:
            exit_node = str(exit_node).strip()
            if exit_node and not EXIT_NODE_RE.match(exit_node):
                raise ValueError(f"{exit_node!r} is not a node name or tailnet IP")
            new["exit_node"] = exit_node
        if routes is not None:
            new["advertise_routes"] = parse_routes(routes)
        configured = self._ts_paths()
        if not configured:
            raise ValueError("this agent has no tailscale pathway (the exit node and subnet routes are for tailscale and tailscale-wss)")
        if new["exit_node"] and not any(p.tun for p in configured):
            raise ValueError("an exit node needs TUN mode: run the agent with NET_ADMIN and /dev/net/tun (the default compose file does)")
        old = TS_PREFS.snapshot()
        TS_PREFS.restore(new)
        done = []
        try:
            for p in self.actives:
                if isinstance(p, TailscalePath):
                    await p.apply_prefs()
                    done.append(p)
        except RuntimeError as e:
            TS_PREFS.restore(old)
            for p in done:
                try:
                    await p.apply_prefs()
                except RuntimeError:
                    pass
            raise ValueError(str(e)) from None
        TS_PREFS.save()
        return {"ok": True, "applied_to": [p.name for p in done], **TS_PREFS.snapshot(), "warnings": TS_PREFS.warnings}

    async def tailscale_status(self):
        up = next((p for p in self.actives if isinstance(p, TailscalePath)), None)
        return {"ok": True, **TS_PREFS.snapshot(), "warnings": TS_PREFS.warnings, "pathway": up.name if up else None,
                "live": await up.live() if up else None}

    def _tls(self, name):
        return getattr(next(x for x in self.pathways if x.name == name), "tls", None)

    def _tunnel(self, name):
        """The gateway URL a pathway dials (None for plain Tailscale), so status shows which tunnel host is in use."""
        p = next(x for x in self.pathways if x.name == name)
        c = getattr(p, "cfg", {}) or {}
        return (c.get("via") or c).get("url")


# ---------------------------------------------------------------- front end

class FrontEnd:
    def __init__(self, sup: Supervisor, dns=None):
        self.sup, self.dns = sup, dns

    async def _bridge(self, host, port, r, w, socks):
        try:
            ur, uw = await self.sup.connect(host, port)
        except (SocksError, OSError) as e:
            log.info("connect %s:%s failed: %s", host, port, e)
            if socks:
                w.write(b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00")
                await w.drain()
            w.close()
            return
        if socks:
            w.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await w.drain()
        await relay(r, w, ur, uw)

    async def socks(self, r, w):
        try:
            n = (await r.readexactly(2))[1]
            await r.readexactly(n)
            w.write(b"\x05\x00")
            _, cmd, _, atyp = await r.readexactly(4)
            host = await read_addr(r, atyp)
            port = struct.unpack("!H", await r.readexactly(2))[0]
            if cmd != 1:
                w.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                w.close()
                return
        except (asyncio.IncompleteReadError, SocksError, OSError):
            w.close()
            return
        await self._bridge(host, port, r, w, True)

    def forward(self, host, port):
        async def handler(r, w):
            await self._bridge(host, port, r, w, False)
        return handler

    async def status(self, r, w):
        """GET: the status. POST /path {"name": ...}: choose which active pathway carries new connections (the `vmd1` CLI).
        Loopback only (STATUS_LISTEN), like the status itself."""
        try:
            head = await r.readuntil(b"\r\n\r\n")
            line = head.split(b"\r\n", 1)[0].decode("latin-1").split()
            method, path = (line + ["", ""])[:2]
            n = 0
            for h in head.decode("latin-1").split("\r\n")[1:]:
                if h.lower().startswith("content-length:"):
                    n = int(h.split(":", 1)[1])
            body = await r.readexactly(n) if 0 < n <= 4096 else b""
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, OSError, ValueError):
            w.close()
            return
        code, obj = 200, None
        if method == "POST" and path.rstrip("/") == "/path":
            try:
                chosen = self.sup.pick(json.loads(body)["name"])
                obj = {"ok": True, "selected": chosen}
            except (ValueError, KeyError, TypeError) as e:
                code, obj = 409, {"ok": False, "error": str(e)}
        elif path.rstrip("/") == "/tailscale" and method in ("GET", "POST"):
            # POST {"exit_node": "name|ip|" , "advertise_routes": ["cidr", ...]}: either key may be left out.
            try:
                if method == "POST":
                    req = json.loads(body)
                    if not isinstance(req, dict) or not ({"exit_node", "advertise_routes"} & req.keys()):
                        raise ValueError("send exit_node and/or advertise_routes")
                    obj = await self.sup.tailscale_set(req.get("exit_node"), req.get("advertise_routes"))
                else:
                    obj = await self.sup.tailscale_status()
            except (ValueError, KeyError, TypeError) as e:
                code, obj = 409, {"ok": False, "error": str(e)}
        else:
            obj = self.sup.status()
            if self.dns:
                obj["dns"] = self.dns.status()
        out = json.dumps(obj, indent=2).encode()
        w.write(f"HTTP/1.1 {code} {'OK' if code == 200 else 'Conflict'}\r\nContent-Type: application/json\r\nConnection: close\r\n"
                f"Content-Length: {len(out)}\r\n\r\n".encode() + out)
        await w.drain()
        w.close()


def split_hostport(s):
    host, _, port = s.rpartition(":")
    return host.strip("[]"), int(port)


def read_secret(d, key):
    """Secrets come from `<key>_file` (Docker/Kubernetes secrets) or the literal `<key>`; env vars expand."""
    if d.get(f"{key}_file"):
        return open(d[f"{key}_file"]).read().strip()
    v = d.get(key)
    return os.path.expandvars(v) if isinstance(v, str) else v


def parse_expose(items):
    """Validate the `expose:` list: each entry publishes one local TCP port to the homelab side."""
    seen_names, seen_tn, seen_gw, out = set(), set(), set(), []
    for e in items or []:
        for k in ("name", "target", "tailnet_port"):
            if k not in e:
                raise SystemExit(f"expose entry {e!r} is missing {k!r}")
        split_hostport(e["target"])  # raises on a malformed target
        for val, seen, label in ((e["name"], seen_names, "name"), (e["tailnet_port"], seen_tn, "tailnet_port"),
                                 (e.get("gateway_port"), seen_gw, "gateway_port")):
            if val is None:
                continue
            if val in seen:
                raise SystemExit(f"expose: duplicate {label} {val!r}")
            seen.add(val)
        out.append({**e, "tailnet_port": int(e["tailnet_port"]),
                    **({"gateway_port": int(e["gateway_port"])} if "gateway_port" in e else {})})
    return out


DEFAULT_EXPOSE = [{"name": "ssh", "target": "127.0.0.1:22", "tailnet_port": 22}]


def default_gateway_port(hostname):
    """A stable port in this agent's 20000..20099 slice, derived from its hostname (override with gateway_port)."""
    return 20000 + zlib.crc32(hostname.encode()) % 100


def build_pathways(cfg):
    out = []
    # No `expose:` key = just the host's sshd. `expose: []` publishes nothing. Otherwise exactly what is listed.
    expose = parse_expose(DEFAULT_EXPOSE if "expose" not in cfg else cfg["expose"])
    host = cfg.get("hostname") or next((p["hostname"] for p in cfg["pathways"] if p.get("hostname")), None) \
        or socket.gethostname()
    expose = [{**e, "gateway_port": e.get("gateway_port", default_gateway_port(host))} for e in expose]
    for p in cfg["pathways"]:
        kind, name = p["type"], p["name"]
        if kind == "tailscale":
            via = {**p["via"], "secret": read_secret(p["via"], "secret")} if p.get("via") else None
            out.append(TailscalePath(name, {"tun": cfg.get("tun", False), **p, "authkey": read_secret(p, "authkey"), "via": via}))
        elif kind == "wireguard":
            via = {**p["via"], "secret": read_secret(p["via"], "secret")} if p.get("via") else None
            out.append(WireGuardPath(name, {**p, "private_key": read_secret(p, "private_key"), "via": via}))
        elif kind == "wstunnel":
            if not p["url"].startswith("wss://"):
                raise SystemExit(f"pathway {name}: the privileged wstunnel pathway must be wss:// (a ws:// link "
                                 "exposes its secret and the homelab traffic to anyone on the path)")
            out.append(WstunnelPath(name, {**p, "secret": read_secret(p, "secret")}))
        else:
            raise SystemExit(f"unknown pathway type {kind!r}")
    base = int(cfg.get("backend_base_port", 1100))
    for i, p in enumerate(out):
        p.port = base + i
        p.expose = expose
        p.stage = cfg["pathways"][i].get("stage")
        if cfg["pathways"][i].get("canary"):
            p.canary = split_hostport(cfg["pathways"][i]["canary"])
        if isinstance(p, (TailscalePath, WireGuardPath)):
            p.aux_port = base + 50 + i
    return out


def have_net_admin():
    """WireGuard needs CAP_NET_ADMIN (bit 12) and the kernel module, not /dev/net/tun."""
    try:
        cap = next(int(ln.split()[1], 16) for ln in open("/proc/self/status") if ln.startswith("CapEff:"))
        return bool(cap >> 12 & 1)
    except (OSError, StopIteration, ValueError):
        return False


def can_tun():
    """TUN mode needs /dev/net/tun and CAP_NET_ADMIN (bit 12 of the effective capability set)."""
    try:
        cap = next(int(ln.split()[1], 16) for ln in open("/proc/self/status") if ln.startswith("CapEff:"))
        return os.path.exists("/dev/net/tun") and bool(cap >> 12 & 1)
    except (OSError, StopIteration, ValueError):
        return False


def truthy(v):
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def config_from_env(env):
    """The whole config from environment variables, for `docker compose` with no config file:

      CANARY            homelab host:port used as the health check (required)
      TS_AUTHKEY[_FILE] Tailscale auth key (use an ephemeral, tagged one)
      TS_HOSTNAME       tailnet device name (default: this machine's hostname)
      TS_LOGIN_SERVER   optional, for Headscale
      TUNNEL_URL        wss://gateway[:443][,wss://failover...]: enables pathways 2-4 (needs TUNNEL_VIA_SECRET) and 5
                        (TUNNEL_SECRET); with several, pathway 5 is tried on each in order and returns to the first
      TUNNEL_VIA_URL    gateway for pathways 2-4 (default: the first TUNNEL_URL); any replica works for them; a comma list
                        is tried in order (tailscale-wss, tailscale-wss-2, ...)
      TUNNEL_VIA_SECRET[_FILE], TUNNEL_SECRET[_FILE]
      TUNNEL_ALT_IPS    comma list of other gateway IPs: one extra pathway each, SNI/Host kept
      TUNNEL_WS_URL     plain ws:// URL for the via-ws pathway (off unless set: ingresses often redirect :80 to https)
      TUNNEL_CANARY     health-check address for the wstunnel-only pathway; must be reachable FROM THE GATEWAY (a LAN or
                        cluster address such as 10.43.0.1:443), unlike CANARY, which is dialled through Tailscale
      WG_PRIVATE_KEY[_FILE], WG_PEER_PUBKEY, WG_ADDRESS, WG_PEER_IP   WireGuard to this agent's lab bridge (written into agent.env
                        by the controller). WG_ENDPOINTS (host:port,...) adds the direct-UDP pathway `wireguard` (tried right after
                        native Tailscale); WG_TUNNEL_TARGET (host:port the gateway dials) adds `wireguard-wss`, the same UDP inside
                        the TUNNEL_VIA_URL tunnel. Needs NET_ADMIN and the wireguard kernel module, not /dev/net/tun.
                        WG_BRIDGE_NAME (the bridge's tailnet name, informational), WG_IFACE (wg0), WG_MTU (1100: full-size WireGuard packets do not
                        survive the cluster's 1230-byte pod MTU, see tunnel-bridge/README.md)
      TUN               auto (default: on when /dev/net/tun and NET_ADMIN exist) | true | false
      EXPOSE            default ssh only; "name=host:port:tailnet_port[:gateway_port],..."; "none" publishes nothing
      AUTO_TRUST_CA     false (default) | true | sha256:<fingerprint>[,...]: probe well-known sites at start-up and, if the network
                        re-signs TLS, make tailscaled (only) trust that CA. A pin enrols only a CA with that fingerprint.
                        CA_PROBE_SITES (comma list, default facebook.com, nextdns.io, ...), CA_PROBE_MIN_SITES (default 2:
                        sites one CA must have signed, unless pinned). See autotrust.py for the risks.
      VERIFY_TLS        false (default: trust any certificate) | auto (verify if possible) | true (refuse untrusted)
      DNS               true (default) | false;  DNS_DOH: comma list of DoH hosts replacing the defaults;
                        DNS_VERIFY_TLS: false (default, DoH accepts any certificate: see dnsproxy.DEFAULT_DNS) | true
      TS_STATE_DIR      default /var/lib/tailscale (a volume there is optional, see README)
      PREFERRED_PATHWAY which active pathway carries new connections when several are up (default tailscale-wss); change it
                        on the host with `vmd1 agent path pick <name>`
      EXIT_NODE         tailnet node (name or IP) that carries this host's internet traffic; ADVERTISE_ROUTES: comma list of subnets
                        this node routes for the tailnet. Both for the tailscale / tailscale-wss pathways only (the exit node
                        needs TUN mode), first start only: afterwards `vmd1 agent exit-node ...` / `vmd1 agent routes ...` rule
      PATHWAY_MEMORY_TTL  seconds a restart starts with the pathway that worked last (default 21600; 0 = always start from the top)
      SOCKS_LISTEN, STATUS_LISTEN, UPGRADE_INTERVAL, PROBE_INTERVAL, LOG_LEVEL
    """
    def get(k, default=None):
        if env.get(k + "_FILE"):
            return open(env[k + "_FILE"]).read().strip()
        return env.get(k, default) or default

    if not get("CANARY"):
        raise SystemExit("CANARY is required: a homelab host:port that must be reachable for a pathway to count as up")
    tun = get("TUN", "auto")
    tun = can_tun() if tun == "auto" else truthy(tun)
    verify = get("VERIFY_TLS", "false")
    verify = verify if verify == "auto" else truthy(verify)
    host = get("TS_HOSTNAME") or socket.gethostname()
    base = {"hostname": host, "state_dir": get("TS_STATE_DIR", "/var/lib/tailscale")}
    if get("TS_AUTHKEY"):
        base["authkey"] = get("TS_AUTHKEY")
    if get("TS_LOGIN_SERVER"):
        base["login_server"] = get("TS_LOGIN_SERVER")
    paths = []
    if base.get("authkey"):
        paths.append({"name": "tailscale", "type": "tailscale", **base})
    # WireGuard to this agent's lab bridge (the controller writes WG_* into agent.env when the TunnelAgent has bridge: true).
    wg = None
    if get("WG_PRIVATE_KEY") and get("WG_PEER_PUBKEY") and get("WG_ADDRESS") and get("WG_PEER_IP"):
        wg = {"type": "wireguard", "private_key": get("WG_PRIVATE_KEY"), "peer_pubkey": get("WG_PEER_PUBKEY"),
              "address": get("WG_ADDRESS"), "peer_ip": get("WG_PEER_IP"), "bridge_name": get("WG_BRIDGE_NAME") or f"{host}-bridge",
              "iface": get("WG_IFACE", "wg0"), "mtu": int(get("WG_MTU", 1100))}
        eps = [x.strip() for x in (get("WG_ENDPOINTS") or "").split(",") if x.strip()]
        if eps:  # direct UDP is preferred over everything but native Tailscale
            paths.append({"name": "wireguard", **wg, "endpoints": eps})
    # TUNNEL_URL may list several gateways (comma separated): the first is preferred, the rest are failovers for the
    # wstunnel-only pathway. The Tailscale-over-wstunnel pathways are stateless and use TUNNEL_VIA_URL (default: the first).
    urls = [x.strip() for x in (get("TUNNEL_URL") or "").split(",") if x.strip()]
    vias = [x.strip() for x in (get("TUNNEL_VIA_URL") or "").split(",") if x.strip()] or urls[:1]  # a list is tried in order
    url = vias[0] if vias else None
    via, priv = get("TUNNEL_VIA_SECRET"), get("TUNNEL_SECRET")
    if url:
        u = urlparse(url)
        gw = u.hostname
        if via and base.get("authkey"):
            paths.append({"name": "tailscale-wss", "type": "tailscale", **base,
                          "via": {"url": url, "secret": via, "verify_tls": verify}})
            for i, ip in enumerate(x.strip() for x in (get("TUNNEL_ALT_IPS") or "").split(",") if x.strip()):
                paths.append({"name": f"tailscale-wss-alt{i + 1}", "type": "tailscale", **base,
                              "via": {"url": f"wss://{ip}:{u.port or 443}", "sni": gw, "host_header": gw,
                                      "secret": via, "verify_tls": verify}})
            for i, extra in enumerate(vias[1:]):  # the same pathway under another domain, for networks that block the first
                paths.append({"name": f"tailscale-wss-{i + 2}", "type": "tailscale", **base,
                              "via": {"url": extra, "secret": via, "verify_tls": verify}})
            if get("TUNNEL_WS_URL"):  # opt-in: many ingresses redirect port 80 to https, which breaks ws://
                paths.append({"name": "tailscale-ws-80", "type": "tailscale", **base,
                              "via": {"url": get("TUNNEL_WS_URL"), "secret": via}})
            if wg and get("WG_TUNNEL_TARGET"):
                for i, vurl in enumerate(vias):  # the same UDP inside wss://, one pathway per domain like tailscale-wss
                    paths.append({"name": "wireguard-wss" if i == 0 else f"wireguard-wss-{i + 1}", **wg,
                                  "target": get("WG_TUNNEL_TARGET"), "via": {"url": vurl, "secret": via, "verify_tls": verify}})
    if wg and get("WG_TUNNEL_TARGET") and via and not any(q["name"] == "wireguard-wss" for q in paths):
        for i, vurl in enumerate(vias):  # (no tailscale-wss to sit behind: no Tailscale key)
            paths.append({"name": "wireguard-wss" if i == 0 else f"wireguard-wss-{i + 1}", **wg,
                          "target": get("WG_TUNNEL_TARGET"), "via": {"url": vurl, "secret": via, "verify_tls": verify}})
    if priv:
        for i, gurl in enumerate(urls or ([url] if url else [])):
            wp = {"name": "wss-tunnel" if i == 0 else f"wss-tunnel-{i + 1}", "type": "wstunnel", "url": gurl,
                  "gateway_host": urlparse(gurl).hostname, "secret": priv, "verify_tls": verify}
            if get("TUNNEL_CANARY"):  # an address the GATEWAY can reach (LAN/cluster): it has no route to tailnet IPs
                wp["canary"] = get("TUNNEL_CANARY")
            paths.append(wp)
    # Stages: one pathway each, in order, except that `wireguard` and every `tailscale-wss*` form one stage. They are started together
    # and both kinds are kept if they come up (direct UDP to the bridge, and the tailnet device through the tunnel). The
    # tailscale-wss variants (home domain, edge domains, alternate IPs) are one chain: the first that works is the one kept, so a
    # dead home name falls back to an edge domain without waiting for a later stage.
    n, prev = 0, None
    for q in paths:
        via_ts = q["type"] == "tailscale" and bool(q.get("via"))
        if not (via_ts and prev and (prev["name"] == "wireguard" or (prev["type"] == "tailscale" and prev.get("via")))):
            n += 1
        q["stage"], prev = n, q
    if not paths:
        raise SystemExit("nothing to connect with: set TS_AUTHKEY, WG_* and/or TUNNEL_URL + TUNNEL_SECRET")
    cfg = {"canary": get("CANARY"), "tun": tun, "pathways": paths,
           "socks_listen": get("SOCKS_LISTEN", "127.0.0.1:1080"), "status_listen": get("STATUS_LISTEN", "127.0.0.1:9099"),
           "hostname": host}
    cfg["memory_path"] = os.path.join(base["state_dir"], "last-pathway.json")
    cfg["preferred"] = get("PREFERRED_PATHWAY", "tailscale-wss")
    cfg["preferred_path"] = os.path.join(base["state_dir"], "preferred-pathway.json")
    cfg["ts_prefs_path"] = os.path.join(base["state_dir"], "tailscale-prefs.json")
    cfg["exit_node"], cfg["advertise_routes"] = get("EXIT_NODE", ""), parse_routes(get("ADVERTISE_ROUTES", ""))
    cfg["memory_ttl"] = int(get("PATHWAY_MEMORY_TTL", 21600))
    for k, name in (("UPGRADE_INTERVAL", "upgrade_interval"), ("PROBE_INTERVAL", "probe_interval")):
        if get(k):
            cfg[name] = int(get(k))
    ex = get("EXPOSE")
    if ex:
        cfg["expose"] = [] if ex == "none" else [dict(zip(("name", "target", "tailnet_port", "gateway_port"),
                                                          (n, f"{h}:{p}", tp, *gp)))
                                                  for n, rest in (x.split("=", 1) for x in ex.split(","))
                                                  for h, p, tp, *gp in [rest.split(":")]]
    dns = {}
    if not truthy(get("DNS", "true")):
        dns["enabled"] = False
    if get("DNS_VERIFY_TLS"):
        dns["verify_tls"] = truthy(get("DNS_VERIFY_TLS"))
    if get("DNS_DOH"):
        dns["doh"] = [{"host": h.strip()} for h in get("DNS_DOH").split(",") if h.strip()]
    if dns:
        cfg["dns"] = dns
    return cfg


async def start_dns(cfg):
    """DoH-first resolver for everything in the container, including tailscaled and wstunnel."""
    dcfg = {**dnsproxy.DEFAULT_DNS, **(cfg.get("dns") or {})}
    if not dcfg.get("enabled", True):
        return None, False
    host, port = dnsproxy.parse_hostport(dcfg["listen"])
    network, search = [], []
    managed = bool(dcfg.get("manage_resolv_conf", True))
    if managed:
        try:
            network, search = dnsproxy.install_resolv(host)
        except OSError as e:
            log.warning("dns: cannot manage /etc/resolv.conf (%s); the stub runs but applications bypass it", e)
            managed = False
    if not managed:
        network, search, _ = dnsproxy.read_resolv(dnsproxy.RESOLV)
    stub = dnsproxy.DnsStub(dcfg, network_servers=network, local_suffixes_extra=search)
    try:
        await stub.start(host, port)
    except OSError as e:
        if managed:
            dnsproxy.restore_resolv()
        log.error("dns: cannot listen on %s:%s (%s); DNS left as it was", host, port, e)
        return None, False
    log.info("dns: stub on %s:%s, order %s", host, port, ", ".join(u.name for u in stub.upstreams))
    return stub, managed


async def amain(cfg):
    dns, dns_managed = await start_dns(cfg)
    pathways = build_pathways(cfg)
    sup = Supervisor(pathways, split_hostport(cfg["canary"]),
                     **{k: cfg[k] for k in ("probe_interval", "fail_threshold", "upgrade_interval", "start_timeout",
                                  "memory_path", "memory_ttl", "preferred", "preferred_path")
                        if k in cfg})
    fe = FrontEnd(sup, dns)
    servers = [await asyncio.start_server(fe.socks, *split_hostport(cfg.get("socks_listen", "127.0.0.1:1080"))),
               await asyncio.start_server(fe.status, *split_hostport(cfg.get("status_listen", "127.0.0.1:9099")))]
    for f in cfg.get("forwards", []):
        servers.append(await asyncio.start_server(fe.forward(*split_hostport(f["target"])),
                                                  *split_hostport(f["listen"])))
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for s in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(s, stop.set)
    task = asyncio.create_task(sup.run())
    await stop.wait()
    task.cancel()
    for s in servers:
        s.close()
    for p in pathways:
        await p.stop()
    if dns:
        dns.stop()
        if dns_managed:
            dnsproxy.restore_resolv()


def install_extra_cas(directory="/usr/local/share/ca-certificates"):
    """A TLS-inspecting corporate proxy re-signs every certificate with its own CA. Mount that CA (PEM, *.crt) into
    this directory and it is added to the system store, which tailscaled, wstunnel and the DoH stub all read."""
    try:
        cas = [f for f in os.listdir(directory) if f.endswith(".crt")]
    except OSError:
        return
    if not cas:
        return
    r = subprocess.run(["update-ca-certificates"], capture_output=True, text=True)
    if r.returncode:
        logging.warning("update-ca-certificates failed: %s", (r.stderr or r.stdout).strip()[:200])
    else:
        logging.info("trusting %d extra CA certificate(s) from %s", len(cas), directory)


def main():
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s")
    install_extra_cas()
    path = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("AGENT_CONFIG", "/etc/tunnel-agent/config.yaml")
    if os.path.isfile(path):  # an optional YAML file wins; with none, everything comes from environment variables
        with open(path) as f:
            cfg = yaml.safe_load(f)
    else:
        cfg = config_from_env(os.environ)
    # Exit node + subnet routes: the saved settings (`vmd1 agent exit-node|routes`) win over the environment.
    TS_PREFS.__init__(cfg.get("ts_prefs_path"), cfg.get("exit_node"), parse_routes(cfg.get("advertise_routes")))
    # Opt-in: look for a TLS-inspecting network and let tailscaled (only) trust its CA. See autotrust.py.
    setting = cfg.get("auto_trust_ca", os.environ.get("AUTO_TRUST_CA", "false"))
    if autotrust.parse_setting(setting)[0]:
        sites = cfg.get("ca_probe_sites") or [x.strip() for x in os.environ.get("CA_PROBE_SITES", "").split(",") if x.strip()]
        TRUST.update(autotrust.run(setting, sites or None,
                                   int(cfg.get("ca_probe_min_sites") or os.environ.get("CA_PROBE_MIN_SITES") or 2)))
    asyncio.run(amain(cfg))


if __name__ == "__main__":
    main()
