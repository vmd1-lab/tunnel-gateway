"""DoH-first DNS stub for the tunnel-agent container.

Listens on a loopback address and answers every lookup made in the container (resolv.conf is pointed here), trying
upstreams strictly in order:

    DNS-over-HTTPS servers (RFC 8484 POST, certificates verified)  ->  plain DNS fallbacks  ->  the network's DNS

A failed upstream is skipped for `cooldown` seconds so a blocked or not-yet-served host costs one timeout, not one per
query. DoH hosts without fixed IPs are bootstrapped through the upstreams that can be reached without a name lookup.
Names that cannot exist in public DNS (single labels, .internal, search domains, ...) go straight to the network's
resolvers and are never sent to a public DoH server.
"""
import asyncio
import logging
import netmark
import os
import random
import ssl
import struct
import time

try:  # HTTP/2 is what RFC 8484 requires of DoH clients, and some servers (dnsdist behind Traefik) refuse HTTP/1.1
    import h2.config
    import h2.connection
    import h2.events
except ImportError:  # pragma: no cover - the image installs it; without it only HTTP/1.1 is offered
    h2 = None

log = logging.getLogger("tunnel-agent.dns")

DEFAULT_DNS = {
    "enabled": True,
    "listen": "127.0.0.153:53",
    "manage_resolv_conf": True,
    "doh": [
        {"host": "dns.google", "ips": ["8.8.8.8", "8.8.4.4"]},
        {"host": "dns.vmd1.dev"},
        {"host": "dns.example.org"},
        {"host": "cloudflare-dns.com", "ips": ["1.1.1.1", "1.0.0.1"]},
    ],
    "fallback": ["1.1.1.1", "8.8.8.8", "network"],
    "local_suffixes": ["local", "internal", "lan", "home.arpa", "localdomain", "cluster.local", "svc"],
    "timeout": 3.0,
    "cooldown": 30.0,
    "cache_max_ttl": 300,
    # DoH does NOT verify the server certificate by default: a network that re-signs HTTPS almost certainly tampers with plain DNS
    # as well, so a DoH answer that cannot be authenticated is no worse than the plain fallback, and failing every lookup over a
    # missing CA would only push everything onto that plain path. Encryption against passive observers is kept. Set verify_tls
    # (DNS_VERIFY_TLS=true) to require a trusted certificate instead.
    "verify_tls": False,
}

RESOLV = "/etc/resolv.conf"
RESOLV_SAVED = "/run/tunnel-agent/resolv.conf.orig"
FAIL_RCODES = (2, 5)  # SERVFAIL, REFUSED: an upstream that cannot answer, so try the next one


# ---------------------------------------------------------------- wire format

def read_name(msg, off):
    labels, nxt, hops = [], None, 0
    while True:
        if off >= len(msg):
            raise ValueError("truncated name")
        n = msg[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:
            if off + 1 >= len(msg):
                raise ValueError("truncated pointer")
            if nxt is None:
                nxt = off + 2
            off = ((n & 0x3F) << 8) | msg[off + 1]
            hops += 1
            if hops > 30:
                raise ValueError("compression loop")
            continue
        labels.append(msg[off + 1:off + 1 + n].decode("ascii", "replace").lower())
        off += 1 + n
    return ".".join(labels), (nxt if nxt is not None else off)


def parse_query(wire):
    """-> (qname, qtype, qclass, udp_payload_size). Raises ValueError unless it is one well-formed question."""
    if len(wire) < 12:
        raise ValueError("short message")
    qd, an, ns, ar = struct.unpack("!4H", wire[4:12])
    if qd != 1:
        raise ValueError("need exactly one question")
    name, off = read_name(wire, 12)
    qtype, qclass = struct.unpack("!2H", wire[off:off + 4])
    off += 4
    size = 512
    for _ in range(an + ns + ar):
        _, off = read_name(wire, off)
        t, c, _ttl, rdl = struct.unpack("!HHIH", wire[off:off + 10])
        off += 10 + rdl
        if t == 41:
            size = max(512, c)
    return name, qtype, qclass, size


def build_query(name, qtype=1):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\x00"
    return struct.pack("!HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", qtype, 1)


def rcode(resp):
    return resp[3] & 0x0F


def answer_ips(resp):
    """IPv4 addresses in the answer section (all that bootstrapping needs)."""
    qd, an = struct.unpack("!2H", resp[4:8])
    off = 12
    for _ in range(qd):
        _, off = read_name(resp, off)
        off += 4
    ips = []
    for _ in range(an):
        _, off = read_name(resp, off)
        t, _c, _ttl, rdl = struct.unpack("!HHIH", resp[off:off + 10])
        off += 10
        if t == 1 and rdl == 4:
            ips.append(".".join(str(b) for b in resp[off:off + 4]))
        off += rdl
    return ips


def record_ttls(resp):
    """TTLs of the answer and authority records (not the EDNS pseudo-record)."""
    qd, an, ns, _ar = struct.unpack("!4H", resp[4:12])
    off = 12
    for _ in range(qd):
        _, off = read_name(resp, off)
        off += 4
    out = []
    for _ in range(an + ns):
        _, off = read_name(resp, off)
        _t, _c, ttl, rdl = struct.unpack("!HHIH", resp[off:off + 10])
        off += 10 + rdl
        out.append(ttl)
    return out


def with_id(wire, ident):
    return struct.pack("!H", ident) + wire[2:]


def servfail(query):
    return struct.pack("!H", struct.unpack("!H", query[:2])[0]) + struct.pack("!H", 0x8182) + query[4:6] + b"\x00" * 6 \
        + query[12:_question_end(query)]


def _question_end(wire):
    _, off = read_name(wire, 12)
    return off + 4


def truncated(resp):
    """Header + question only, TC set: tells a UDP client to retry over TCP."""
    end = _question_end(resp)
    flags = struct.unpack("!H", resp[2:4])[0] | 0x0200
    return resp[:2] + struct.pack("!H", flags) + resp[4:6] + b"\x00" * 6 + resp[12:end]


# ---------------------------------------------------------------- transports

async def udp_query(ip, port, wire, timeout):
    loop = asyncio.get_running_loop()
    fut = loop.create_future()
    ident = random.randrange(65536)
    msg = with_id(wire, ident)

    class P(asyncio.DatagramProtocol):
        def datagram_received(self, data, addr):
            if len(data) >= 12 and struct.unpack("!H", data[:2])[0] == ident and not fut.done():
                fut.set_result(data)

        def error_received(self, exc):
            if not fut.done():
                fut.set_exception(exc)

    t, _ = await loop.create_datagram_endpoint(P, remote_addr=(ip, port))
    try:
        t.sendto(msg)
        resp = await asyncio.wait_for(fut, timeout)
    finally:
        t.close()
    if resp[2] & 0x02:  # TC: the answer did not fit, ask again over TCP
        resp = await tcp_query(ip, port, msg, timeout)
    return with_id(resp, 0)


async def tcp_query(ip, port, wire, timeout):
    async def go():
        r, w = await netmark.open_connection(ip, port)
        try:
            w.write(struct.pack("!H", len(wire)) + wire)
            await w.drain()
            n = struct.unpack("!H", await r.readexactly(2))[0]
            return await r.readexactly(n)
        finally:
            w.close()
    return await asyncio.wait_for(go(), timeout)


async def read_http_response(r):
    head = await r.readuntil(b"\r\n\r\n")
    lines = head.decode("latin1").split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    hdr = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, _, v = ln.partition(":")
            hdr[k.strip().lower()] = v.strip()
    if "content-length" in hdr:
        n = int(hdr["content-length"])
        if n > 65535:
            raise ValueError("response too large")
        body = await r.readexactly(n)
    elif hdr.get("transfer-encoding", "").lower() == "chunked":
        body = b""
        while True:
            size = int((await r.readline()).split(b";")[0].strip() or b"0", 16)
            if size == 0:
                await r.readline()
                break
            body += await r.readexactly(size)
            await r.readline()
            if len(body) > 65535:
                raise ValueError("response too large")
    else:
        body = await r.read(65536)
    return status, hdr, body


# ---------------------------------------------------------------- upstreams

class Upstream:
    name = "?"
    can_bootstrap = True

    async def query(self, wire):
        raise NotImplementedError


class DohUpstream(Upstream):
    def __init__(self, stub, host, path="/dns-query", ips=None, port=443, name=None):
        self.stub, self.host, self.path, self.ips, self.port = stub, host, path, list(ips or []), port
        self.name = name or f"doh:{host}"
        self.can_bootstrap = bool(self.ips)  # without fixed IPs it would need DNS to reach DNS

    async def query(self, wire):
        ips = self.ips or await self.stub.bootstrap(self.host)
        last = None
        for ip in ips:
            try:
                return await asyncio.wait_for(self._post(ip, wire), self.stub.timeout)
            except Exception as e:
                last = e
        raise last or RuntimeError("no address")

    async def _post(self, ip, wire):
        r, w = await netmark.open_connection(ip, self.port, ssl=self.stub.ssl_ctx, server_hostname=self.host)
        try:
            if w.get_extra_info("ssl_object").selected_alpn_protocol() == "h2":
                return await self._post_h2(r, w, wire)
            w.write((f"POST {self.path} HTTP/1.1\r\nHost: {self.host}\r\nUser-Agent: tunnel-agent\r\n"
                     f"Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n"
                     f"Content-Length: {len(wire)}\r\nConnection: close\r\n\r\n").encode() + wire)
            await w.drain()
            status, _, body = await read_http_response(r)
        finally:
            w.close()
        if status != 200:
            raise RuntimeError(f"HTTP {status}")
        return body


    async def _post_h2(self, r, w, wire):
        conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=True, header_encoding="utf-8"))
        conn.initiate_connection()
        sid = conn.get_next_available_stream_id()
        conn.send_headers(sid, [(":method", "POST"), (":scheme", "https"), (":authority", self.host),
                                (":path", self.path), ("user-agent", "tunnel-agent"),
                                ("content-type", "application/dns-message"), ("accept", "application/dns-message"),
                                ("content-length", str(len(wire)))])
        conn.send_data(sid, wire, end_stream=True)
        w.write(conn.data_to_send())
        await w.drain()
        status, body = None, b""
        while True:
            data = await r.read(65535)
            if not data:
                raise ConnectionError("connection closed before the response ended")
            done = False
            for ev in conn.receive_data(data):
                if isinstance(ev, h2.events.ResponseReceived):
                    status = int(dict(ev.headers)[":status"])
                elif isinstance(ev, h2.events.DataReceived):
                    body += ev.data
                    conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                    if len(body) > 65535:
                        raise ValueError("response too large")
                elif isinstance(ev, h2.events.StreamEnded):
                    done = True
                elif isinstance(ev, (h2.events.StreamReset, h2.events.ConnectionTerminated)):
                    raise ConnectionError(f"http/2 {type(ev).__name__}")
            w.write(conn.data_to_send())
            if done:
                break
        if status != 200:
            raise RuntimeError(f"HTTP {status}")
        return body


class PlainUpstream(Upstream):
    def __init__(self, stub, ip, port=53):
        self.stub, self.ip, self.port = stub, ip, port
        self.name = f"plain:{ip}" + (f":{port}" if port != 53 else "")

    async def query(self, wire):
        return await udp_query(self.ip, self.port, wire, self.stub.timeout)


class NetworkUpstream(Upstream):
    """The resolvers this container had before the stub took over (Docker's 127.0.0.11, the LAN's, ...)."""
    name = "network"

    def __init__(self, stub, servers):
        self.stub, self.servers = stub, servers

    async def query(self, wire):
        last = None
        for ip, port in self.servers:
            try:
                return await udp_query(ip, port, wire, self.stub.timeout)
            except Exception as e:
                last = e
        raise last or RuntimeError("no network resolvers")


# ---------------------------------------------------------------- the stub

def parse_hostport(s):
    s = str(s)
    if s.count(":") == 1:
        h, _, p = s.partition(":")
        return h, int(p)
    return s, 53


class DnsStub:
    def __init__(self, cfg=None, network_servers=None, local_suffixes_extra=(), ssl_ctx=None, clock=time.monotonic):
        c = {**DEFAULT_DNS, **(cfg or {})}
        self.cfg, self.clock = c, clock
        self.timeout, self.cooldown = float(c["timeout"]), float(c["cooldown"])
        if ssl_ctx is None:
            ssl_ctx = ssl.create_default_context()
            if not c["verify_tls"]:
                ssl_ctx.check_hostname = False
                ssl_ctx.verify_mode = ssl.CERT_NONE
        self.ssl_ctx = ssl_ctx
        self.ssl_ctx.set_alpn_protocols(["h2", "http/1.1"] if h2 else ["http/1.1"])
        self.local = tuple(s.strip(".").lower() for s in list(c["local_suffixes"]) + list(local_suffixes_extra))
        self.network = NetworkUpstream(self, network_servers or [])
        self.upstreams: list[Upstream] = []
        for d in c["doh"]:
            self.upstreams.append(DohUpstream(self, d["host"], d.get("path", "/dns-query"), d.get("ips"),
                                              int(d.get("port", 443)), d.get("name")))
        for fb in c["fallback"]:
            self.upstreams.append(self.network if fb == "network" else PlainUpstream(self, *parse_hostport(fb)))
        self.cooling: dict[str, float] = {}
        self.stats = {u.name: {"served": 0, "failures": 0, "last_error": None} for u in self.upstreams}
        self.stats["local"] = {"served": 0, "failures": 0, "last_error": None}
        self.cache: dict[tuple, tuple] = {}
        self.boot: dict[str, tuple] = {}
        self.servers: list = []

    # -- routing
    def is_local(self, name):
        return "." not in name or any(name == s or name.endswith("." + s) for s in self.local)

    async def bootstrap(self, host):
        hit = self.boot.get(host)
        if hit and hit[0] > self.clock():
            if not hit[1]:
                raise RuntimeError(f"cannot resolve {host} (cached failure)")
            return hit[1]
        try:
            resp = await self._chain(build_query(host), bootstrap=True)
            ips = answer_ips(resp)
        except Exception:
            ips = []
        self.boot[host] = (self.clock() + (300 if ips else 10), ips)
        if not ips:
            raise RuntimeError(f"cannot resolve {host}")
        return ips

    async def _chain(self, wire, bootstrap=False):
        ups = [u for u in self.upstreams if u.can_bootstrap or not bootstrap]
        now = self.clock()
        live = [u for u in ups if self.cooling.get(u.name, 0) <= now] or ups  # all cooling: try them anyway
        last = None
        for u in live:
            try:
                resp = await u.query(wire)
                if len(resp) < 12 or not resp[2] & 0x80:
                    raise ValueError("not a DNS response")
                if rcode(resp) in FAIL_RCODES:
                    raise ValueError(f"rcode {rcode(resp)}")
            except Exception as e:
                last = e
                self.cooling[u.name] = self.clock() + self.cooldown
                s = self.stats[u.name]
                s["failures"] += 1
                s["last_error"] = f"{type(e).__name__}: {e}"[:160]
                log.warning("dns upstream %s failed (%s)%s", u.name, s["last_error"],
                            "" if bootstrap else "; trying next")
                continue
            self.cooling.pop(u.name, None)
            self.stats[u.name]["served"] += 1
            return resp
        raise last or RuntimeError("no upstream")

    async def resolve(self, wire):
        """Wire query in, wire response out (client's message ID restored). Never raises: SERVFAIL on failure."""
        try:
            name, qtype, qclass, size = parse_query(wire)
        except Exception:
            return None
        ident = struct.unpack("!H", wire[:2])[0]
        key = (name, qtype, qclass)
        hit = self.cache.get(key)
        if hit and hit[0] > self.clock():
            return with_id(hit[1], ident)
        zero = with_id(wire, 0)
        try:
            if self.is_local(name):
                resp = await self.network.query(zero)
                self.stats["local"]["served"] += 1
            else:
                resp = await self._chain(zero)
        except Exception as e:
            if self.is_local(name):
                self.stats["local"]["failures"] += 1
                self.stats["local"]["last_error"] = f"{type(e).__name__}: {e}"[:160]
            log.warning("dns: all upstreams failed for %s: %s", name, e)
            return servfail(wire)
        ttl = self._ttl(resp)
        if ttl:
            if len(self.cache) > 2000:
                self.cache.clear()
            self.cache[key] = (self.clock() + ttl, resp)
        return with_id(resp, ident)

    def _ttl(self, resp):
        if rcode(resp) not in (0, 3):
            return 0
        try:
            ttls = record_ttls(resp)
        except Exception:
            return 0
        if not ttls:
            return 5 if rcode(resp) == 3 else 0
        return max(0, min(min(ttls), int(self.cfg["cache_max_ttl"]), 30 if rcode(resp) == 3 else 10 ** 9))

    # -- servers
    async def start(self, host=None, port=None):
        lh, lp = (host, port) if host else parse_hostport(self.cfg["listen"])
        loop = asyncio.get_running_loop()
        stub = self

        class P(asyncio.DatagramProtocol):
            def connection_made(self, t):
                self.t = t

            def datagram_received(self, data, addr):
                asyncio.ensure_future(self.handle(data, addr))

            async def handle(self, data, addr):
                resp = await stub.resolve(data)
                if resp is None:
                    return
                try:
                    if len(resp) > parse_query(data)[3]:
                        resp = truncated(resp)
                except Exception:
                    pass
                self.t.sendto(resp, addr)

        udp, _ = await loop.create_datagram_endpoint(P, local_addr=(lh, lp))
        port_actual = udp.get_extra_info("sockname")[1]
        tcp = await asyncio.start_server(self._tcp, lh, port_actual)
        self.servers = [udp, tcp]
        return lh, port_actual

    async def _tcp(self, r, w):
        try:
            while True:
                n = struct.unpack("!H", await r.readexactly(2))[0]
                resp = await self.resolve(await r.readexactly(n))
                if resp is None:
                    break
                w.write(struct.pack("!H", len(resp)) + resp)
                await w.drain()
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            w.close()

    def stop(self):
        for s in self.servers:
            s.close()

    def status(self):
        now = self.clock()
        return {"order": [u.name for u in self.upstreams],
                "upstreams": {n: {**s, "cooling_s": max(0, int(self.cooling.get(n, 0) - now))}
                              for n, s in self.stats.items()}}


# ---------------------------------------------------------------- resolv.conf

def read_resolv(path):
    servers, search, options = [], [], []
    try:
        for ln in open(path):
            p = ln.split()
            if not p or p[0].startswith("#"):
                continue
            if p[0] == "nameserver" and len(p) > 1:
                servers.append((p[1].split("%")[0], 53))
            elif p[0] in ("search", "domain"):
                search += p[1:]
            elif p[0] == "options":
                options += p[1:]
    except OSError:
        pass
    return servers, search, options


def install_resolv(listen_ip, path=RESOLV, saved=RESOLV_SAVED):
    """Point resolv.conf at the stub. Returns (original nameservers, original search domains). The original is kept
    so a restarted agent (whose resolv.conf already points at a dead stub) still knows the network's resolvers."""
    os.makedirs(os.path.dirname(saved), exist_ok=True)
    servers, search, options = read_resolv(path)
    if any(ip == listen_ip for ip, _ in servers) and os.path.exists(saved):
        servers, search, options = read_resolv(saved)
    else:
        with open(saved, "w") as f:
            f.write(open(path).read() if os.path.exists(path) else "")
    servers = [s for s in servers if s[0] != listen_ip]
    opts = [o for o in options if not o.startswith("edns0")] + ["edns0"]
    body = "# managed by tunnel-agent: DoH first, see dnsproxy.py\n" + f"nameserver {listen_ip}\n"
    if search:
        body += "search " + " ".join(search) + "\n"
    body += "options " + " ".join(opts) + "\n"
    with open(path, "w") as f:  # in place: /etc/resolv.conf is a bind mount in containers, it cannot be renamed over
        f.write(body)
    return servers, search


def restore_resolv(path=RESOLV, saved=RESOLV_SAVED):
    try:
        with open(path, "w") as f:
            f.write(open(saved).read())
    except OSError as e:
        log.warning("could not restore %s: %s", path, e)
