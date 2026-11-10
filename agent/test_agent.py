"""Tests for the pathway supervisor and relay. Run: python -m pytest tunnel-agent  (needs pytest, pytest-asyncio-free:
each test drives its own event loop)."""
import asyncio
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
import agent  # noqa: E402


def run(coro):
    return asyncio.run(coro)


async def echo_server():
    async def h(r, w):
        while d := await r.read(1024):
            w.write(d)
            await w.drain()
        w.close()
    s = await asyncio.start_server(h, "127.0.0.1", 0)
    return s, s.sockets[0].getsockname()[1]


async def fake_socks(reject=False):
    """A minimal SOCKS5 server that connects to the requested target (or refuses everything)."""
    async def h(r, w):
        try:
            n = (await r.readexactly(2))[1]
            await r.readexactly(n)
            w.write(b"\x05\x00")
            _, _, _, atyp = await r.readexactly(4)
            host = await agent.read_addr(r, atyp)
            port = struct.unpack("!H", await r.readexactly(2))[0]
            if reject:
                w.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                w.close()
                return
            ur, uw = await asyncio.open_connection(host, port)
            w.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await agent.relay(r, w, ur, uw)
        except Exception:
            w.close()
    s = await asyncio.start_server(h, "127.0.0.1", 0)
    return s, s.sockets[0].getsockname()[1]


class FakePath(agent.Pathway):
    """A pathway backed by an in-process SOCKS server; `broken` makes it refuse, `fail_start` makes start() raise."""

    def __init__(self, name, fail_start=False, broken=False):
        super().__init__(name)
        self.fail_start, self.broken, self.server, self.starts = fail_start, broken, None, 0

    async def start(self):
        self.starts += 1
        if self.fail_start:
            raise RuntimeError("cannot start")
        self.server, self.port = await fake_socks(self.broken)

    async def stop(self):
        if self.server:
            self.server.close()
            self.server = None


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def make_sup(paths, canary_port, clock, **kw):
    kw.setdefault("start_timeout", 0.2)
    kw.setdefault("start_poll", 0.05)
    kw.setdefault("probe_timeout", 1)
    return agent.Supervisor(paths, ("127.0.0.1", canary_port), clock=clock, **kw)


def test_socks_roundtrip_and_domain_encoding():
    async def go():
        echo, eport = await echo_server()
        proxy, pport = await fake_socks()
        r, w = await agent.socks5_connect("127.0.0.1", eport, ("127.0.0.1", pport))
        w.write(b"hello")
        assert await r.readexactly(5) == b"hello"
        w.close()
        assert agent.encode_addr("example.com") == b"\x03\x0bexample.com"
        assert agent.encode_addr("10.0.0.1") == b"\x01\x0a\x00\x00\x01"
        assert agent.encode_addr("::1")[0] == 4
    run(go())


def test_picks_first_healthy_and_skips_failed():
    async def go():
        echo, eport = await echo_server()
        a, b, c = FakePath("ts", fail_start=True), FakePath("wss", broken=True), FakePath("ws")
        sup = make_sup([a, b, c], eport, Clock())
        await sup.tick()
        assert sup.active is c
        assert sup.info["ts"]["state"] == "failed" and "cannot start" in sup.info["ts"]["error"]
        assert sup.info["wss"]["state"] == "failed"
        assert sup.info["ws"]["state"] == "active"
        r, w = await sup.connect("127.0.0.1", eport)
        w.write(b"x")
        assert await r.readexactly(1) == b"x"
        w.close()
        await c.stop()
    run(go())


def test_failover_when_active_dies_and_backoff_is_respected():
    async def go():
        echo, eport = await echo_server()
        clock = Clock()
        a, b = FakePath("ts"), FakePath("wss")
        sup = make_sup([a, b], eport, clock, fail_threshold=2)
        await sup.tick()
        assert sup.active is a
        a.server.close()  # the pathway's proxy vanishes: probes now fail
        await sup.tick()
        assert sup.active is a and sup.fails == 1  # one miss is tolerated
        await sup.tick()
        assert sup.active is b  # threshold reached, fell over in the same tick
        assert sup.info["ts"]["state"] == "failed" and sup.status()["pathways"]["ts"]["retry_in_s"] > 0
        starts = a.starts
        await sup.tick()
        assert a.starts == starts  # still backing off, not retried
        await b.stop()
    run(go())


def test_upgrade_back_to_preferred_pathway():
    async def go():
        echo, eport = await echo_server()
        clock = Clock()
        a, b = FakePath("ts", fail_start=True), FakePath("wss")
        sup = make_sup([a, b], eport, clock, upgrade_interval=300, backoff_base=10)
        await sup.tick()
        assert sup.active is b
        a.fail_start = False  # the network now lets Tailscale through
        clock.t += 100
        await sup.tick()
        assert sup.active is b  # too early to look again
        clock.t += 250
        await sup.tick()
        assert sup.active is a
        assert b.server is None  # old pathway was shut down after the switch
        assert sup.info["wss"]["state"] == "idle"
        await a.stop()
    run(go())


def test_no_pathway_gives_clean_socks_failure():
    async def go():
        echo, eport = await echo_server()
        sup = make_sup([FakePath("ts", fail_start=True)], eport, Clock())
        await sup.tick()
        assert sup.active is None
        fe = agent.FrontEnd(sup)
        server = await asyncio.start_server(fe.socks, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            await agent.socks5_connect("127.0.0.1", eport, ("127.0.0.1", port))
            assert False, "expected failure"
        except agent.SocksError:
            pass
    run(go())


def test_front_end_forward_and_status():
    async def go():
        echo, eport = await echo_server()
        p = FakePath("ts")
        sup = make_sup([p], eport, Clock())
        await sup.tick()
        fe = agent.FrontEnd(sup)
        fwd = await asyncio.start_server(fe.forward("127.0.0.1", eport), "127.0.0.1", 0)
        r, w = await asyncio.open_connection("127.0.0.1", fwd.sockets[0].getsockname()[1])
        w.write(b"ping")
        assert await asyncio.wait_for(r.readexactly(4), 3) == b"ping"
        w.close()
        st = sup.status()
        assert st["active"] == "ts" and st["pathways"]["ts"]["state"] == "active"
        await p.stop()
    run(go())


def test_split_hostport():
    assert agent.split_hostport("127.0.0.1:1080") == ("127.0.0.1", 1080)
    assert agent.split_hostport("[::1]:9") == ("::1", 9)


def test_parse_expose_validates():
    ok = agent.parse_expose([{"name": "ssh", "target": "127.0.0.1:22", "tailnet_port": "22"}])
    assert ok[0]["tailnet_port"] == 22
    import pytest
    with pytest.raises(SystemExit):
        agent.parse_expose([{"name": "ssh", "target": "127.0.0.1:22"}])  # no tailnet_port
    dup = {"name": "a", "target": "h:1", "tailnet_port": 1}
    with pytest.raises(SystemExit):
        agent.parse_expose([dup, {**dup, "name": "b"}])  # same ports twice


def test_wstunnel_argv_reverse_tunnel_is_loopback_and_tls_is_verified(monkeypatch):
    async def go():
        async def trusted(url, sni=None, timeout=6.0):
            return True
        monkeypatch.setattr(agent, "tls_verifies", trusted)
        p = agent.WstunnelPath("wss", {"url": "wss://t.example:443", "secret": "S3CRET", "sni": "t.example",
                                       "gateway_host": "gw.example"})
        p.port = 1101
        p.expose = agent.parse_expose([{"name": "ssh", "target": "127.0.0.1:22", "tailnet_port": 22,
                                        "gateway_port": 20022}])
        got = {}

        async def fake_spawn(*argv, env=None):
            got["argv"] = list(argv)

        p.spawn = fake_spawn
        p.alive = lambda: True
        await p.start()
        a = got["argv"]
        assert a[:2] == ["wstunnel", "client"] and a[-1] == "wss://t.example:443"
        assert a[a.index("-L") + 1] == "socks5://127.0.0.1:1101"
        assert a[a.index("-R") + 1] == "tcp://127.0.0.1:20022:127.0.0.1:22"  # loopback on the gateway, not public
        assert "--tls-verify-certificate" not in a  # default is to trust any certificate (VERIFY_TLS=true opts in)
        assert "--tls-verify-certificate" in agent.tls_args("wss://t.example", {"verify_tls": True})
        assert a[a.index("--http-upgrade-path-prefix") + 1] == "S3CRET"
        assert "loopback :20022" in p.endpoints()["ssh"]
    run(go())


def test_tailscale_publishes_with_serve_and_reports_tailnet_name():
    async def go():
        p = agent.TailscalePath("ts", {"hostname": "agent-fra", "authkey": None})
        p.expose = agent.parse_expose([{"name": "ssh", "target": "127.0.0.1:22", "tailnet_port": 2222}])
        assert p.endpoints() == {"ssh": "agent-fra:2222"}
    run(go())


def test_tun_mode_reports_all_ports_and_skips_serve():
    p = agent.TailscalePath("ts", {"hostname": "agent-fra", "authkey": None, "tun": True})
    p.expose = agent.parse_expose([{"name": "ssh", "target": "127.0.0.1:22", "tailnet_port": 22}])
    assert p.tun and list(p.endpoints()) == ["all-ports"] and p.endpoints()["all-ports"].startswith("agent-fra:")


class GroupPath(FakePath):
    """A FakePath in the shared-identity group; `allowed` is what its precheck reports."""

    def __init__(self, name, allowed=True, **kw):
        super().__init__(name, **kw)
        self.group, self.allowed, self.running = "ts", allowed, False

    async def precheck(self):
        return self.allowed

    async def start(self):
        assert not any_running(self), "two pathways of one group ran at once"
        await super().start()
        self.running = True

    async def stop(self):
        self.running = False
        await super().stop()


_ALL = []


def any_running(me):
    return any(p.running for p in _ALL if p is not me and p.group == me.group)


def test_working_tailscale_pathway_is_sticky_but_the_fallback_keeps_looking():
    async def go():
        echo, eport = await echo_server()
        clock = Clock()
        direct, via = GroupPath("direct", fail_start=True), GroupPath("via")
        plain = FakePath("plain")  # no group: the wstunnel-only fallback
        _ALL[:] = [direct, via, plain]
        sup = make_sup([direct, via, plain], eport, clock, upgrade_interval=300, backoff_base=10)
        await sup.tick()
        assert sup.active is via
        # the better pathway becomes available, but a working Tailscale pathway is left alone, however long it runs
        direct.fail_start = False
        starts = direct.starts
        for _ in range(3):
            clock.t += 1000
            await sup.tick()
        assert sup.active is via and via.running and direct.starts == starts
        # it only moves when the active one actually fails
        await via.stop()  # its tunnel dies: probes fail
        for _ in range(3):
            clock.t += 100
            await sup.tick()
        assert sup.active is not via
        await sup.active.stop()
        # on the wstunnel fallback it does keep looking for a better pathway
        via2, plain2 = GroupPath("via2", fail_start=True), FakePath("plain2")
        _ALL[:] = [via2, plain2]
        sup2 = make_sup([via2, plain2], eport, clock, upgrade_interval=300, backoff_base=10)
        await sup2.tick()
        assert sup2.active is plain2
        via2.fail_start = False
        clock.t += 400
        await sup2.tick()
        assert sup2.active is via2
        await via2.stop()
        await plain2.stop()
    run(go())


def test_tailscale_via_tunnel_uses_http_proxy_env_and_helper_argv():
    p = agent.TailscalePath("ts-wss", {"hostname": "agent-x", "authkey": None,
                                       "via": {"url": "wss://t.example:443", "secret": "S", "sni": "t.example"}})
    p.port, p.aux_port = 1101, 1151
    assert p.tailscaled_env()["HTTPS_PROXY"] == "http://127.0.0.1:1151"
    assert p.tailscaled_env()["TS_NO_LOGS_NO_SUPPORT"] == "true"
    a = p.via_argv()
    assert a[a.index("-L") + 1] == "http://127.0.0.1:1151" and a[-1] == "wss://t.example:443"
    assert a[a.index("--tls-sni-override") + 1] == "t.example"
    # a direct Tailscale pathway sets no proxy at all
    d = agent.TailscalePath("ts", {"hostname": "agent-x", "authkey": None, "via": None})
    assert d.tailscaled_env() is None


def test_reachable_reports_blocked_port():
    async def go():
        echo, eport = await echo_server()
        assert await agent.reachable("127.0.0.1", eport)
        echo.close()
        await echo.wait_closed()
        assert not await agent.reachable("127.0.0.1", eport, timeout=1)
    run(go())


def test_main_loop_skips_prechecked_blocked_pathways_without_starting_them():
    async def go():
        echo, eport = await echo_server()
        blocked, ok = GroupPath("direct", allowed=False), GroupPath("via")
        _ALL[:] = [blocked, ok]
        sup = make_sup([blocked, ok], eport, Clock())
        await sup.tick()
        assert sup.active is ok
        assert blocked.starts == 0  # never started: the precheck said no
        assert "precheck" in sup.info["direct"]["error"]
        await ok.stop()
    run(go())


def test_default_expose_is_ssh_only_with_a_stable_gateway_port():
    cfg = {"pathways": [{"name": "t", "type": "tailscale", "hostname": "box-1"},
                        {"name": "w", "type": "wstunnel", "url": "wss://g.example", "secret": "x"}]}
    ps = agent.build_pathways(cfg)
    e = ps[0].expose
    assert [(x["name"], x["target"], x["tailnet_port"]) for x in e] == [("ssh", "127.0.0.1:22", 22)]
    assert 20000 <= e[0]["gateway_port"] <= 20099
    assert agent.build_pathways(cfg)[1].expose[0]["gateway_port"] == e[0]["gateway_port"]  # stable
    assert agent.build_pathways({**cfg, "expose": []})[0].expose == []  # explicit empty list publishes nothing


def test_privileged_wstunnel_over_plain_ws_is_refused_and_via_ws_is_allowed():
    import pytest
    with pytest.raises(SystemExit):
        agent.build_pathways({"pathways": [{"name": "w", "type": "wstunnel", "url": "ws://g.example:80", "secret": "x"}]})
    ok = agent.build_pathways({"pathways": [{"name": "t", "type": "tailscale", "hostname": "h",
                                              "via": {"url": "ws://g.example:80", "secret": "x"}}]})
    assert "--tls-verify-certificate" not in ok[0].via_argv()  # nothing to verify on ws://
    ok[0].aux_port = 1150
    wss = agent.TailscalePath("t", {"hostname": "h", "via": {"url": "wss://g.example", "secret": "x"}})
    wss.aux_port = 1151
    assert "--tls-verify-certificate" in wss.via_argv()


def test_untrusted_certificate_falls_back_to_unverified_unless_verify_tls_is_true():
    async def go():
        async def untrusted(url, sni=None, timeout=6.0):
            return False
        real = agent.tls_verifies
        agent.tls_verifies = untrusted
        try:
            assert await agent.decide_verify("wss://g.example", {}, "p") == (False, "unverified")  # auto
            assert await agent.decide_verify("wss://g.example", {"verify_tls": True}, "p") == (True, "verified")
            assert await agent.decide_verify("wss://g.example", {"verify_tls": False}, "p") == (False, "unverified")
            assert await agent.decide_verify("ws://g.example", {}, "p") == (False, None)
            p = agent.WstunnelPath("w", {"url": "wss://g.example", "secret": "s"})
            p.port, p.expose = 1101, []
            got = {}

            async def fake_spawn(*argv, env=None):
                got["argv"] = list(argv)
            p.spawn, p.alive = fake_spawn, (lambda: True)
            await p.start()
            assert "--tls-verify-certificate" not in got["argv"] and p.tls == "unverified"
        finally:
            agent.tls_verifies = real
    run(go())


def test_tls_verifies_is_false_for_a_self_signed_server_and_true_when_unreachable():
    import ssl as _ssl
    import subprocess
    import tempfile

    async def go():
        d = tempfile.mkdtemp()
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=x",
                        "-keyout", d + "/k", "-out", d + "/c"], check=True, capture_output=True)
        ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(d + "/c", d + "/k")
        srv = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0, ssl=ctx)
        port = srv.sockets[0].getsockname()[1]
        assert await agent.tls_verifies(f"wss://127.0.0.1:{port}") is False
        srv.close()
        await srv.wait_closed()
        assert await agent.tls_verifies(f"wss://127.0.0.1:{port}", timeout=2) is True  # nothing there
    run(go())


def test_env_config_builds_all_pathways_with_defaults(monkeypatch):
    monkeypatch.setattr(agent, "can_tun", lambda: True)
    env = {"CANARY": "100.70.1.1:6443", "TS_AUTHKEY": "k", "TS_HOSTNAME": "box", "TUNNEL_URL": "wss://t.example",
           "TUNNEL_VIA_SECRET": "v", "TUNNEL_SECRET": "p", "TUNNEL_ALT_IPS": "203.0.113.1, 203.0.113.2"}
    cfg = agent.config_from_env(env)
    assert [p["name"] for p in cfg["pathways"]] == ["tailscale", "tailscale-wss", "tailscale-wss-alt1",
                                                     "tailscale-wss-alt2", "wss-tunnel"]  # no ws-80 unless TUNNEL_WS_URL
    assert cfg["tun"] is True and "expose" not in cfg  # default expose = ssh only
    alt = cfg["pathways"][2]["via"]
    assert alt["url"] == "wss://203.0.113.1:443" and alt["sni"] == "t.example"
    withws = agent.config_from_env({**env, "TUNNEL_WS_URL": "ws://t.example:80", "TUNNEL_CANARY": "10.43.0.1:443"})
    assert withws["pathways"][4]["name"] == "tailscale-ws-80" and withws["pathways"][5]["canary"] == "10.43.0.1:443"
    ps = agent.build_pathways(cfg)  # and it is a valid config end to end
    assert [x["name"] for x in ps[0].expose] == ["ssh"]


def test_via_url_list_adds_a_pathway_per_domain_in_order(monkeypatch):
    monkeypatch.setattr(agent, "can_tun", lambda: False)
    env = {"CANARY": "h:1", "TS_AUTHKEY": "k", "TUNNEL_URL": "wss://c-0.a.example,wss://c-0.b.example",
           "TUNNEL_VIA_URL": "wss://c.a.example, wss://c.b.example,wss://c.c.example",
           "TUNNEL_VIA_SECRET": "v", "TUNNEL_SECRET": "p"}
    cfg = agent.config_from_env(env)
    names = [p["name"] for p in cfg["pathways"]]
    assert names == ["tailscale", "tailscale-wss", "tailscale-wss-2", "tailscale-wss-3", "wss-tunnel", "wss-tunnel-2"]
    assert [p["via"]["url"] for p in cfg["pathways"] if p["name"].startswith("tailscale-wss")] == [
        "wss://c.a.example", "wss://c.b.example", "wss://c.c.example"]


def test_env_config_minimal_and_errors(monkeypatch):
    import pytest
    monkeypatch.setattr(agent, "can_tun", lambda: False)
    cfg = agent.config_from_env({"CANARY": "h:1", "TS_AUTHKEY": "k"})
    assert [p["name"] for p in cfg["pathways"]] == ["tailscale"] and cfg["tun"] is False
    with pytest.raises(SystemExit):
        agent.config_from_env({"TS_AUTHKEY": "k"})  # no canary
    with pytest.raises(SystemExit):
        agent.config_from_env({"CANARY": "h:1"})  # nothing to connect with
    x = agent.config_from_env({"CANARY": "h:1", "TS_AUTHKEY": "k", "EXPOSE": "ssh=127.0.0.1:22:22,web=127.0.0.1:8080:8080:20081",
                               "TUN": "false", "DNS": "false", "DNS_DOH": "dns.google, cloudflare-dns.com"})
    assert x["expose"][1] == {"name": "web", "target": "127.0.0.1:8080", "tailnet_port": "8080", "gateway_port": "20081"}
    assert x["dns"] == {"enabled": False, "doh": [{"host": "dns.google"}, {"host": "cloudflare-dns.com"}]}
    assert agent.config_from_env({"CANARY": "h:1", "TS_AUTHKEY": "k", "EXPOSE": "none"})["expose"] == []


def test_several_gateway_urls_make_ordered_wstunnel_pathways_and_via_uses_the_first_or_its_own(monkeypatch):
    monkeypatch.setattr(agent, "can_tun", lambda: False)
    env = {"CANARY": "h:1", "TS_AUTHKEY": "k", "TUNNEL_SECRET": "p", "TUNNEL_VIA_SECRET": "v",
           "TUNNEL_URL": "wss://tunnel-1.example, wss://tunnel-0.example", "TUNNEL_CANARY": "10.43.0.10:53"}
    cfg = agent.config_from_env(env)
    names = [p["name"] for p in cfg["pathways"]]
    assert names == ["tailscale", "tailscale-wss", "wss-tunnel", "wss-tunnel-2"]
    ws = [p for p in cfg["pathways"] if p["type"] == "wstunnel"]
    assert [p["url"] for p in ws] == ["wss://tunnel-1.example", "wss://tunnel-0.example"]
    assert [p["gateway_host"] for p in ws] == ["tunnel-1.example", "tunnel-0.example"]
    assert all(p["canary"] == "10.43.0.10:53" for p in ws)
    assert cfg["pathways"][1]["via"]["url"] == "wss://tunnel-1.example"
    cfg = agent.config_from_env({**env, "TUNNEL_VIA_URL": "wss://tunnel.example"})
    assert cfg["pathways"][1]["via"]["url"] == "wss://tunnel.example"
    agent.build_pathways(cfg)  # and the whole thing is a valid config


class SlowPrecheckPath(FakePath):
    """precheck() takes `delay` seconds and then says `ok`: a network that silently drops the connection."""

    def __init__(self, name, delay=0.0, ok=True, **kw):
        super().__init__(name, **kw)
        self.delay, self.ok = delay, ok

    async def precheck(self):
        await asyncio.sleep(self.delay)
        return self.ok


def test_prechecks_run_at_the_same_time_not_one_after_another():
    async def go():
        echo, eport = await echo_server()
        blocked = [SlowPrecheckPath(f"b{i}", delay=0.4, ok=False) for i in range(5)]
        good = SlowPrecheckPath("good", delay=0.1)
        sup = make_sup(blocked + [good], eport, Clock())
        t = time.monotonic()
        await sup.tick()
        took = time.monotonic() - t
        assert sup.active is good
        assert took < 1.2, took  # five 0.4s timeouts one by one would be 2s+
        assert all(sup.info[b.name]["state"] == "failed" for b in blocked)
        await good.stop()
    run(go())


def test_remembered_pathway_is_tried_first_and_expires(tmp_path):
    async def go():
        echo, eport = await echo_server()
        mem = str(tmp_path / "state" / "last-pathway.json")
        wall = [5000.0]
        a, b = FakePath("ts", fail_start=True), FakePath("wss")
        s1 = make_sup([a, b], eport, Clock(), memory_path=mem, wall=lambda: wall[0])
        await s1.tick()
        assert s1.active is b and a.starts == 1  # first run: top of the list fails slowly, then the fallback works
        await b.stop()
        a2, b2 = FakePath("ts", fail_start=True), FakePath("wss")
        s2 = make_sup([a2, b2], eport, Clock(), memory_path=mem, wall=lambda: wall[0] + 60)
        await s2.tick()
        assert s2.active is b2 and a2.starts == 0  # the restart goes straight to what worked
        await b2.stop()
        a3, b3 = FakePath("ts", fail_start=True), FakePath("wss")
        s3 = make_sup([a3, b3], eport, Clock(), memory_path=mem, wall=lambda: wall[0] + 99999)
        await s3.tick()
        assert a3.starts == 1  # too old: start from the top again
        await b3.stop()
        a4 = FakePath("ts", fail_start=True)
        s4 = make_sup([a4, FakePath("wss")], eport, Clock(), memory_path=mem, memory_ttl=0, wall=lambda: wall[0] + 60)
        await s4.tick()
        assert a4.starts == 1  # memory off
    run(go())


def test_a_remembered_pathway_that_no_longer_prechecks_is_skipped(tmp_path):
    async def go():
        echo, eport = await echo_server()
        mem = str(tmp_path / "m.json")
        (tmp_path / "m.json").write_text('{"name": "wss", "at": 1000.0}')
        a, b = FakePath("ts"), SlowPrecheckPath("wss", ok=False)  # the network changed: wss is blocked now, ts is fine
        sup = make_sup([a, b], eport, Clock(), memory_path=mem, wall=lambda: 1001.0)
        await sup.tick()
        assert sup.active is a
        await a.stop()
    run(go())


def test_env_config_sets_memory_path_and_ttl():
    cfg = agent.config_from_env({"CANARY": "h:1", "TS_AUTHKEY": "k", "TS_STATE_DIR": "/s", "PATHWAY_MEMORY_TTL": "60"})
    assert cfg["memory_path"] == "/s/last-pathway.json" and cfg["memory_ttl"] == 60


# ---------------------------------------------------------------- WireGuard to the lab bridge

WG_ENV = {"CANARY": "100.70.1.1:443", "TS_AUTHKEY": "k", "TS_HOSTNAME": "box", "TUNNEL_URL": "wss://c-0.a.example",
          "TUNNEL_VIA_URL": "wss://c.a.example,wss://c.b.example", "TUNNEL_VIA_SECRET": "v", "TUNNEL_SECRET": "p",
          "WG_PRIVATE_KEY": "PRIV", "WG_PEER_PUBKEY": "PUB", "WG_ADDRESS": "10.99.3.2/30", "WG_PEER_IP": "10.99.3.1",
          "WG_ENDPOINTS": "c.a.example:31823, c.b.example:31823", "WG_TUNNEL_TARGET": "bridge-box.tunnel-bridge.svc.cluster.local:51820"}


def test_pathway_order_and_stages(monkeypatch):
    monkeypatch.setattr(agent, "can_tun", lambda: False)
    cfg = agent.config_from_env(WG_ENV)
    assert [p["name"] for p in cfg["pathways"]] == [
        "tailscale", "wireguard", "tailscale-wss", "tailscale-wss-2", "wireguard-wss", "wireguard-wss-2", "wss-tunnel"]
    # wireguard and every tailscale-wss variant are one stage (started together; the tailscale-wss variants are a chain, one is
    # kept); everything else is a stage of its own
    assert [p["stage"] for p in cfg["pathways"]] == [1, 2, 2, 2, 3, 4, 5]
    direct = cfg["pathways"][1]
    assert direct["endpoints"] == ["c.a.example:31823", "c.b.example:31823"] and direct["bridge_name"] == "box-bridge"
    assert [p["via"]["url"] for p in cfg["pathways"] if p["name"].startswith("wireguard-wss")] == ["wss://c.a.example", "wss://c.b.example"]
    ps = agent.build_pathways(cfg)
    wg = [p for p in ps if isinstance(p, agent.WireGuardPath)]
    assert len(wg) == 3 and len({p.port for p in ps}) == len(ps) and len({p.aux_port for p in wg}) == 3


def test_wireguard_alone_is_enough_and_without_wg_nothing_changes(monkeypatch):
    monkeypatch.setattr(agent, "can_tun", lambda: False)
    only = {k: v for k, v in WG_ENV.items() if k not in ("TS_AUTHKEY", "TUNNEL_URL", "TUNNEL_VIA_URL", "TUNNEL_VIA_SECRET", "TUNNEL_SECRET", "WG_TUNNEL_TARGET")}
    assert [p["name"] for p in agent.config_from_env(only)["pathways"]] == ["wireguard"]
    plain = {k: v for k, v in WG_ENV.items() if not k.startswith("WG_")}
    assert "wireguard" not in [p["name"] for p in agent.config_from_env(plain)["pathways"]]


def wg_path(monkeypatch, handshakes, **over):
    """A WireGuardPath whose commands are recorded, and whose handshake succeeds only for the endpoints in `handshakes`."""
    cfg = {"name": "wireguard", "private_key": "PRIV", "peer_pubkey": "PUB", "address": "10.99.3.2/30", "peer_ip": "10.99.3.1",
           "endpoints": ["a:1", "b:2"], "handshake_wait": 0.1, "source_route": False, **over}
    p = agent.WireGuardPath("wireguard", cfg)
    p.port = 0
    calls, current = [], {}

    async def fake_run(*argv, stdin=None):
        calls.append(argv)
        if argv[:3] == ("wg", "set", "wg0") and "endpoint" in argv:
            current["ep"] = argv[argv.index("endpoint") + 1]
        if argv[:2] == ("ip", "link") and argv[2] == "del" and not p.__dict__.get("_up"):
            raise RuntimeError("not there")
        return ""

    async def fake_handshake(timeout):
        return current.get("ep") in handshakes

    monkeypatch.setattr(p, "_run", fake_run)
    monkeypatch.setattr(p, "_handshake", fake_handshake)
    return p, calls


def test_wireguard_start_configures_the_interface_and_fails_over_between_endpoints(monkeypatch):
    p, calls = wg_path(monkeypatch, {"b:2"})

    async def go():
        await p.start()
        try:
            assert p.alive()
        finally:
            await p.stop()
    run(go())
    flat = [" ".join(c) for c in calls]
    assert any(c.startswith("ip link add wg0 type wireguard") for c in flat)
    assert "ip address add 10.99.3.2/30 dev wg0" in flat and "ip route replace 100.64.0.0/10 dev wg0" in flat
    sets = [c for c in flat if "endpoint" in c]
    assert [s.split("endpoint ")[1].split()[0] for s in sets] == ["a:1", "b:2"]  # first had no handshake, second did
    assert "allowed-ips 10.99.3.1/32,100.64.0.0/10" in sets[0] and "persistent-keepalive 25" in sets[0]
    assert flat[-1] == "ip link del wg0"  # stop() removes the interface


def test_wireguard_without_any_handshake_fails_and_serves_nothing(monkeypatch):
    import pytest
    p, _ = wg_path(monkeypatch, set())

    async def go():
        with pytest.raises(RuntimeError, match="no WireGuard handshake"):
            await p.start()
        assert not p.alive()
    run(go())


def test_wireguard_socks_dials_through_the_system_route(monkeypatch):
    p, _ = wg_path(monkeypatch, {"a:1"})

    async def go():
        srv, port = await echo_server()
        await p.start()
        try:
            sport = p._srv.sockets[0].getsockname()[1]
            r, w = await agent.socks5_connect("127.0.0.1", port, ("127.0.0.1", sport), 5)
            w.write(b"hello")
            await w.drain()
            assert await asyncio.wait_for(r.readexactly(5), 5) == b"hello"
            w.close()
            with __import__("pytest").raises(agent.SocksError):
                await agent.socks5_connect("127.0.0.1", 1, ("127.0.0.1", sport), 5)  # refused: a SOCKS failure, not a hang
        finally:
            await p.stop()
            srv.close()
    run(go())


def test_wireguard_needs_net_admin_and_via_variant_needs_the_tunnel(monkeypatch):
    p, _ = wg_path(monkeypatch, set())
    monkeypatch.setattr(agent, "have_net_admin", lambda: False)
    assert run(p.precheck()) is False
    monkeypatch.setattr(agent, "have_net_admin", lambda: True)
    assert run(p.precheck()) is True  # direct UDP cannot be probed
    q, _ = wg_path(monkeypatch, set(), via={"url": "wss://x.example", "secret": "s"}, target="b:51820")

    async def unreachable(url, sni=None, timeout=6.0):
        return False
    monkeypatch.setattr(agent, "url_reachable", unreachable)
    assert run(q.precheck()) is False


def test_wireguard_mtu_defaults_to_1100_and_can_be_set(monkeypatch):
    monkeypatch.setattr(agent, "can_tun", lambda: False)
    cfg = agent.config_from_env({k: v for k, v in WG_ENV.items() if k != "WG_TUNNEL_TARGET"})
    assert cfg["pathways"][1]["mtu"] == 1100
    assert agent.config_from_env({**WG_ENV, "WG_MTU": "1000"})["pathways"][1]["mtu"] == 1000
    p, calls = wg_path(monkeypatch, {"a:1"})
    run(p.start())
    assert any(" ".join(c).startswith("ip link set wg0 mtu 1100 up") for c in calls)
    run(p.stop())


def test_wireguard_source_route_pins_our_dialer_to_wg0(monkeypatch):
    p, calls = wg_path(monkeypatch, {"a:1"}, source_route=True)
    run(p.start())
    run(p.stop())
    flat = [" ".join(c) for c in calls]
    assert "ip route replace 100.64.0.0/10 dev wg0 table 51820" in flat
    assert "ip rule add from 10.99.3.2/32 lookup 51820 priority 5000" in flat
    assert flat.index("ip rule add from 10.99.3.2/32 lookup 51820 priority 5000") < len(flat) - 1
    assert "ip rule del from 10.99.3.2/32 lookup 51820 priority 5000" in flat[-6:]  # removed again before the interface goes
    assert flat[-1] == "ip link del wg0"
    assert p.group == "wireguard" and p.sticky is False


class StagePath(FakePath):
    def __init__(self, name, stage, group=None, **kw):
        super().__init__(name, **kw)
        self.stage, self.group = stage, group


def test_a_stage_is_started_together_and_every_pathway_that_comes_up_is_kept():
    async def go():
        echo, eport = await echo_server()
        t = StagePath("ts", 0, group="tailscale", fail_start=True)
        wg, tw = StagePath("wireguard", 1, group="wireguard"), StagePath("tailscale-wss", 1, group="tailscale")
        wgw = StagePath("wireguard-wss", 2, group="wireguard")
        sup = make_sup([t, wg, tw, wgw], eport, Clock())
        await sup.tick()
        assert [p.name for p in sup.actives] == ["wireguard", "tailscale-wss"] and sup.active is wg
        assert wgw.starts == 0  # a later stage is not started once an earlier one is up
        st = sup.status()
        assert st["active"] == "wireguard" and st["active_all"] == ["wireguard", "tailscale-wss"]
        r, w = await sup.connect("127.0.0.1", eport)  # served by the best one
        w.close()
        for p in (wg, tw):
            await p.stop()
    run(go())


def test_one_member_of_a_stage_is_enough_and_the_other_is_retried_after_its_backoff():
    async def go():
        echo, eport = await echo_server()
        clock = Clock()
        wg, tw = StagePath("wireguard", 1, group="wireguard", fail_start=True), StagePath("tailscale-wss", 1, group="tailscale")
        sup = make_sup([wg, tw], eport, clock, backoff_base=10)
        await sup.tick()
        assert [p.name for p in sup.actives] == ["tailscale-wss"]
        wg.fail_start = False
        starts = wg.starts
        await sup.tick()
        assert wg.starts == starts  # still backing off
        clock.t += 30
        await sup.tick()
        assert [p.name for p in sup.actives] == ["wireguard", "tailscale-wss"] and sup.active is wg
        for p in (wg, tw):
            await p.stop()
    run(go())


def test_traffic_falls_back_to_the_other_active_pathway_and_a_lost_one_leaves_the_rest():
    async def go():
        echo, eport = await echo_server()
        clock = Clock()
        a, b = StagePath("wireguard", 1, group="wireguard"), StagePath("tailscale-wss", 1, group="tailscale")
        sup = make_sup([a, b], eport, clock, fail_threshold=1)
        await sup.tick()
        a.server.close()  # a's proxy refuses, but a has not been probed yet
        r, w = await sup.connect("127.0.0.1", eport)
        w.write(b"x")
        assert await r.readexactly(1) == b"x"  # went through b
        w.close()
        await sup.tick()
        assert [p.name for p in sup.actives] == ["tailscale-wss"] and sup.active is b
        assert sup.info["wireguard"]["state"] == "failed"
        await b.stop()
    run(go())


def test_wireguard_wss_upgrades_to_the_wireguard_stage_without_two_wg0s_at_once():
    async def go():
        echo, eport = await echo_server()
        clock = Clock()
        running = set()

        class Wg(StagePath):
            async def start(self):
                assert not running, "two WireGuard pathways at once"
                await super().start()
                running.add(self.name)

            async def stop(self):
                running.discard(self.name)
                await super().stop()
        wg, wgw = Wg("wireguard", 1, group="wireguard", fail_start=True), Wg("wireguard-wss", 2, group="wireguard")
        wg.sticky = wgw.sticky = False
        sup = make_sup([wg, wgw], eport, clock, upgrade_interval=300, backoff_base=10)
        await sup.tick()
        assert sup.active is wgw
        wg.fail_start = False
        clock.t += 400
        await sup.tick()
        assert sup.active is wg and [p.name for p in sup.actives] == ["wireguard"] and running == {"wireguard"}
        await wg.stop()
    run(go())


def two_up(tmp_path=None, **kw):
    async def build():
        echo, eport = await echo_server()
        a, b = StagePath("wireguard", 1, group="wireguard"), StagePath("tailscale-wss", 1, group="tailscale")
        sup = make_sup([a, b], eport, Clock(), preferred_path=str(tmp_path / "pref.json") if tmp_path else None, **kw)
        await sup.tick()
        return sup, a, b, eport
    return build


async def served_by(sup, eport, paths):
    """Which pathway's proxy took a new connection: count accepts by swapping in counting proxies."""
    seen = {}
    for p in paths:
        p.server.close()

        async def h(r, w, name=p.name):  # a SOCKS5 server that says yes to everything, and counts
            seen[name] = seen.get(name, 0) + 1
            n = (await r.readexactly(2))[1]
            await r.readexactly(n)
            w.write(b"\x05\x00")
            _, _, _, atyp = await r.readexactly(4)
            await agent.read_addr(r, atyp)
            await r.readexactly(2)
            w.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await asyncio.sleep(0.05)
            w.close()
        p.server = await asyncio.start_server(h, "127.0.0.1", 0)
        p.port = p.server.sockets[0].getsockname()[1]
    _, w = await sup.connect("127.0.0.1", eport)
    w.close()
    for p in paths:
        p.server.close()
    return seen


def test_new_connections_use_tailscale_wss_by_default_and_only_that_one(tmp_path):
    async def go():
        sup, a, b, eport = await two_up(tmp_path)()
        assert [p.name for p in sup.actives] == ["wireguard", "tailscale-wss"]  # both stay up
        assert sup.status()["selected"] == "tailscale-wss" and sup.status()["preferred"] == "tailscale-wss"
        assert await served_by(sup, eport, [a, b]) == {"tailscale-wss": 1}  # one pathway, not a race
    run(go())


def test_pick_switches_the_carrying_pathway_survives_a_restart_and_default_undoes_it(tmp_path):
    import pytest

    async def go():
        sup, a, b, eport = await two_up(tmp_path)()
        assert sup.pick("wireguard") == "wireguard" and sup.status()["selected"] == "wireguard"
        assert await served_by(sup, eport, [a, b]) == {"wireguard": 1}
        with pytest.raises(ValueError, match="no pathway named"):
            sup.pick("nope")
        sup2 = make_sup([a, b], eport, Clock(), preferred_path=str(tmp_path / "pref.json"))  # an agent restart
        assert sup2.preferred == "wireguard"
        assert sup.pick("default") == "tailscale-wss" and not (tmp_path / "pref.json").exists()
    run(go())


def test_pick_refuses_a_pathway_that_is_not_up_and_a_missing_choice_falls_back(tmp_path):
    import pytest

    async def go():
        echo, eport = await echo_server()
        a, b = StagePath("wireguard", 1, group="wireguard", fail_start=True), StagePath("tailscale-wss", 1, group="tailscale")
        sup = make_sup([a, b], eport, Clock(), preferred="wireguard")
        await sup.tick()
        assert [p.name for p in sup.actives] == ["tailscale-wss"]
        assert sup.status()["selected"] == "tailscale-wss"  # the preferred one is not up: the best that is carries
        with pytest.raises(ValueError, match="wireguard is not up"):
            sup.pick("wireguard")
        await b.stop()
    run(go())


def test_control_api_lists_and_picks_over_http(tmp_path):
    async def go():
        sup, a, b, eport = await two_up(tmp_path)()
        fe = agent.FrontEnd(sup)
        srv = await asyncio.start_server(fe.status, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]

        async def call(method, path, body=b""):
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(f"{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
            raw = await r.read()
            head, _, payload = raw.partition(b"\r\n\r\n")
            return int(head.split()[1]), __import__("json").loads(payload)
        assert (await call("GET", "/"))[1]["selected"] == "tailscale-wss"
        assert await call("POST", "/path", b'{"name":"wireguard"}') == (200, {"ok": True, "selected": "wireguard"})
        code, obj = await call("POST", "/path", b'{"name":"wss-tunnel"}')
        assert code == 409 and "no pathway named" in obj["error"]
        assert (await call("GET", "/"))[1]["selected"] == "wireguard"
        srv.close()
    run(go())


def test_probes_measure_each_pathway():
    async def go():
        echo, eport = await echo_server()
        a, b = StagePath("wireguard", 1, group="wireguard"), StagePath("tailscale-wss", 1, group="tailscale")
        sup = make_sup([a, b], eport, Clock())
        await sup.tick()
        assert set(sup.rtt) == {"wireguard", "tailscale-wss"} and sup.info["wireguard"]["rtt_ms"] >= 0
        for p in (a, b):
            await p.stop()
    run(go())


def test_a_stage_chain_falls_back_to_the_next_domain_and_keeps_wireguard_beside_it():
    async def go():
        echo, eport = await echo_server()
        wg = StagePath("wireguard", 1, group="wireguard")
        home = StagePath("tailscale-wss", 1, group="tailscale", fail_start=True)  # the home domain is unreachable
        edge = StagePath("tailscale-wss-2", 1, group="tailscale")
        edge2 = StagePath("tailscale-wss-3", 1, group="tailscale")
        sup = make_sup([wg, home, edge, edge2], eport, Clock())
        await sup.tick()
        assert [p.name for p in sup.actives] == ["wireguard", "tailscale-wss-2"]  # first working domain only, wireguard beside it
        assert edge2.starts == 0 and home.starts == 1
        assert sup.status()["selected"] == "tailscale-wss-2"  # the preferred kind, running under the edge domain
        assert sup.pick("tailscale-wss") == "tailscale-wss"  # picking the kind works while a variant runs
        for p in (wg, edge):
            await p.stop()
    run(go())


# ---- exit node and subnet routes (tailscale pathways only) -------------------------------------------------------

def test_parse_routes_normalises_and_refuses_junk_and_default_routes():
    import pytest
    assert agent.parse_routes("192.168.1.5/24, 10.0.0.0/8 192.168.1.0/24") == ["10.0.0.0/8", "192.168.1.0/24"]
    assert agent.parse_routes(["fd00::1/64", "10.1.0.0/16"]) == ["10.1.0.0/16", "fd00::/64"]
    assert agent.parse_routes("") == [] and agent.parse_routes(None) == []
    with pytest.raises(ValueError, match="not a network"):
        agent.parse_routes("nonsense")
    with pytest.raises(ValueError, match="default route"):
        agent.parse_routes("0.0.0.0/0")


def test_ts_prefs_persist_and_flags_are_complete(tmp_path):
    p = tmp_path / "ts.json"
    prefs = agent.TsPrefs(str(p), "exit-1", ["10.0.0.0/8"])
    assert prefs.flags(True) == ["--exit-node=exit-1", "--exit-node-allow-lan-access=true", "--advertise-routes=10.0.0.0/8"]
    assert prefs.flags(False)[0] == "--exit-node="  # userspace mode has no exit node, but routes still go
    prefs.exit_node, prefs.routes = "", ["10.0.0.0/8", "192.168.0.0/16"]
    prefs.save()
    again = agent.TsPrefs(str(p), "from-env", ["172.16.0.0/12"])  # the saved settings win over the environment
    assert again.exit_node == "" and again.routes == ["10.0.0.0/8", "192.168.0.0/16"]
    assert again.flags(True) == ["--exit-node=", "--exit-node-allow-lan-access=false", "--advertise-routes=10.0.0.0/8,192.168.0.0/16"]


class FakeTs(agent.TailscalePath):
    """A tailscale pathway whose tailscaled is replaced by a recorder (and an in-process SOCKS server)."""

    def __init__(self, name, tun=True, refuse=None):
        super().__init__(name, {"tun": tun, "hostname": "h"})
        self.applied, self.refuse, self.server = [], refuse, None

    async def start(self):
        self.server, self.port = await fake_socks(False)

    def alive(self):
        return self.server is not None

    async def stop(self):
        if self.server:
            self.server.close()
            self.server = None

    async def apply_prefs(self):
        if self.refuse and agent.TS_PREFS.exit_node == self.refuse:
            raise RuntimeError("invalid value: no node found in netmap")
        self.applied.append(agent.TS_PREFS.snapshot())

    async def live(self):
        return {"exit_node_in_use": bool(agent.TS_PREFS.exit_node)}


def test_tailscale_set_applies_saves_and_rolls_back_a_refusal(tmp_path):
    import pytest

    async def go():
        echo, eport = await echo_server()
        saved = agent.TS_PREFS
        agent.TS_PREFS = agent.TsPrefs(str(tmp_path / "ts.json"))
        try:
            ts = FakeTs("tailscale-wss", refuse="bad-node")
            sup = make_sup([ts], eport, Clock())
            await sup.tick()
            out = await sup.tailscale_set("exit-1", ["192.168.1.0/24"])
            assert out["exit_node"] == "exit-1" and out["advertise_routes"] == ["192.168.1.0/24"] and out["applied_to"] == ["tailscale-wss"]
            assert ts.applied[-1]["exit_node"] == "exit-1"
            assert agent.TsPrefs(str(tmp_path / "ts.json")).exit_node == "exit-1"  # saved for the next start
            with pytest.raises(ValueError, match="no node found"):
                await sup.tailscale_set("bad-node")
            assert agent.TS_PREFS.exit_node == "exit-1"  # the refusal changed nothing
            out = await sup.tailscale_set(exit_node="")  # clear one, leave the other
            assert out["exit_node"] == "" and out["advertise_routes"] == ["192.168.1.0/24"]
            with pytest.raises(ValueError, match="not a network"):
                await sup.tailscale_set(routes=["x"])
            assert (await sup.tailscale_status())["live"] == {"exit_node_in_use": False}
            await ts.stop()
        finally:
            agent.TS_PREFS = saved
    run(go())


def test_exit_node_needs_tun_and_a_tailscale_pathway_and_is_saved_when_none_is_up(tmp_path):
    import pytest

    async def go():
        echo, eport = await echo_server()
        saved = agent.TS_PREFS
        agent.TS_PREFS = agent.TsPrefs(str(tmp_path / "ts.json"))
        try:
            userspace = make_sup([FakeTs("tailscale", tun=False)], eport, Clock())
            with pytest.raises(ValueError, match="needs TUN"):
                await userspace.tailscale_set("exit-1")
            assert (await userspace.tailscale_set(routes="10.0.0.0/8"))["advertise_routes"] == ["10.0.0.0/8"]  # routes need no TUN
            nothing = make_sup([FakePath("wireguard")], eport, Clock())
            with pytest.raises(ValueError, match="no tailscale pathway"):
                await nothing.tailscale_set("exit-1")
            down = make_sup([FakeTs("tailscale")], eport, Clock())  # configured but not up: saved, used at the next start
            out = await down.tailscale_set("exit-1")
            assert out["exit_node"] == "exit-1" and out["applied_to"] == []
        finally:
            agent.TS_PREFS = saved
    run(go())


def test_control_api_tailscale_endpoint(tmp_path):
    async def go():
        echo, eport = await echo_server()
        saved = agent.TS_PREFS
        agent.TS_PREFS = agent.TsPrefs(str(tmp_path / "ts.json"))
        try:
            ts = FakeTs("tailscale")
            sup = make_sup([ts], eport, Clock())
            await sup.tick()
            srv = await asyncio.start_server(agent.FrontEnd(sup).status, "127.0.0.1", 0)
            port = srv.sockets[0].getsockname()[1]

            async def call(method, path, body=b""):
                r, w = await asyncio.open_connection("127.0.0.1", port)
                w.write(f"{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
                raw = await r.read()
                head, _, payload = raw.partition(b"\r\n\r\n")
                return int(head.split()[1]), __import__("json").loads(payload)
            code, obj = await call("POST", "/tailscale", b'{"exit_node":"exit-1","advertise_routes":["10.0.0.0/8"]}')
            assert code == 200 and obj["exit_node"] == "exit-1"
            code, obj = await call("GET", "/tailscale")
            assert code == 200 and obj["advertise_routes"] == ["10.0.0.0/8"] and obj["pathway"] == "tailscale"
            assert (await call("GET", "/"))[1]["tailscale"]["exit_node"] == "exit-1"
            assert (await call("POST", "/tailscale", b"{}"))[0] == 409
            assert (await call("POST", "/tailscale", b'{"advertise_routes":["0.0.0.0/0"]}'))[0] == 409
            srv.close()
            await ts.stop()
        finally:
            agent.TS_PREFS = saved
    run(go())


def test_netmark_marks_sockets_when_allowed(monkeypatch):
    import netmark
    monkeypatch.setattr(netmark, "_can", True)
    assert netmark.wstunnel_args() == ["--socket-so-mark", str(0x80000)]
    monkeypatch.setattr(netmark, "_can", False)
    assert netmark.wstunnel_args() == []

    async def go():
        srv = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        r, w = await netmark.open_connection("127.0.0.1", port)  # unmarked path still connects
        w.close()
        calls = []
        real = netmark.socket.socket.setsockopt

        def spy(self, level, opt, val, *a):
            if opt == netmark.SO_MARK:
                calls.append(val)
                return None  # pretend the kernel took it (no NET_ADMIN needed in the test)
            return real(self, level, opt, val, *a)
        monkeypatch.setattr(netmark, "_can", True)
        monkeypatch.setattr(netmark.socket.socket, "setsockopt", spy)
        r, w = await netmark.open_connection("127.0.0.1", port)
        w.close()
        assert calls == [0x80000]
        srv.close()
    run(go())


def test_tailscale_up_never_carries_the_exit_node_set_does(tmp_path):
    prefs = agent.TsPrefs(str(tmp_path / "ts.json"), "exit-1")
    assert prefs.flags(True, up=True)[:2] == ["--exit-node=", "--exit-node-allow-lan-access=false"]  # no netmap yet at `up`
    assert prefs.flags(True)[:2] == ["--exit-node=exit-1", "--exit-node-allow-lan-access=true"]  # `set` on the running daemon
