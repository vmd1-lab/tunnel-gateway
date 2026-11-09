"""Tests for the DoH-first DNS stub, against fake DoH (real TLS) and plain DNS servers on loopback."""
import asyncio
import os
import shutil
import ssl
import struct
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
import dnsproxy  # noqa: E402

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs the openssl CLI for test certs")


def run(coro):
    return asyncio.run(coro)


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    d = tmp_path_factory.mktemp("certs")
    cnf = d / "o.cnf"
    cnf.write_text("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=doh\n[ext]\n"
                   "subjectAltName=DNS:dns1.test,DNS:dns2.test,DNS:dns3.test\n"
                   "authorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n")

    def sh(*a):
        subprocess.run(a, cwd=d, check=True, capture_output=True)
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-keyout", "ca.key", "-out", "ca.crt",
       "-subj", "/CN=test-ca", "-addext", "basicConstraints=critical,CA:TRUE",
       "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash")
    sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", "s.key", "-out", "s.csr", "-config", str(cnf))
    sh("openssl", "x509", "-req", "-in", "s.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2",
       "-out", "s.crt", "-extfile", str(cnf), "-extensions", "ext")
    return d


def answer(query, ips=("192.0.2.1",), ttl=60, rc=0):
    name, _, _, _ = dnsproxy.parse_query(query)
    end = dnsproxy._question_end(query)
    out = query[:2] + struct.pack("!H", 0x8180 | rc) + b"\x00\x01" + struct.pack("!H", len(ips)) + b"\x00" * 4
    out += query[12:end]
    for ip in ips:
        out += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + bytes(int(x) for x in ip.split("."))
    return out


class Fake:
    """Fake upstream: `handler(query_wire) -> response_wire | None`; None means HTTP 500 / no UDP reply."""

    def __init__(self, handler):
        self.handler, self.hits, self.names = handler, 0, []

    def note(self, wire):
        self.hits += 1
        self.names.append(dnsproxy.parse_query(wire)[0])


async def doh(certs, handler, chunked=False):
    f = Fake(handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certs / "s.crt", certs / "s.key")

    async def h(r, w):
        try:
            head = (await r.readuntil(b"\r\n\r\n")).decode().lower()
            n = int(head.split("content-length:")[1].split("\r\n")[0])
            body = await r.readexactly(n)
            f.note(body)
            resp = f.handler(body)
            if resp is None:
                w.write(b"HTTP/1.1 500 Oops\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            elif chunked:
                w.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                        + b"%x\r\n" % len(resp) + resp + b"\r\n0\r\n\r\n")
            else:
                w.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: %d\r\n"
                        b"Connection: close\r\n\r\n" % len(resp) + resp)
            await w.drain()
        except Exception:
            pass
        finally:
            w.close()
    srv = await asyncio.start_server(h, "127.0.0.1", 0, ssl=ctx)
    return f, srv.sockets[0].getsockname()[1]


async def plain(handler):
    f = Fake(handler)
    loop = asyncio.get_running_loop()

    class P(asyncio.DatagramProtocol):
        def connection_made(self, t):
            self.t = t

        def datagram_received(self, data, addr):
            f.note(data)
            resp = f.handler(data)
            if resp is not None:
                self.t.sendto(resp, addr)
    t, _ = await loop.create_datagram_endpoint(P, local_addr=("127.0.0.1", 0))
    return f, t.get_extra_info("sockname")[1]


def stub(certs, doh_entries, fallback=(), network=(), **kw):
    ctx = ssl.create_default_context(cafile=str(certs / "ca.crt"))
    return dnsproxy.DnsStub({"doh": doh_entries, "fallback": list(fallback), "timeout": 1.0, **kw},
                            network_servers=list(network), ssl_ctx=ctx)


def entry(host, port, ips=("127.0.0.1",)):
    return {"host": host, "port": port, "ips": list(ips) if ips else None}


def ask(s, name, qtype=1):
    wire = dnsproxy.build_query(name, qtype)
    resp = run_in(s.resolve(wire))
    return wire, resp


def run_in(coro):
    return coro  # awaited by the caller's loop


def test_doh_servers_are_tried_in_order_and_plain_is_untouched(certs):
    async def go():
        a, pa = await doh(certs, lambda q: answer(q, ["10.0.0.1"]))
        b, pb = await doh(certs, lambda q: answer(q, ["10.0.0.2"]))
        p, pp = await plain(lambda q: answer(q, ["10.0.0.3"]))
        s = stub(certs, [entry("dns1.test", pa), entry("dns2.test", pb)], fallback=[f"127.0.0.1:{pp}"])
        resp = await s.resolve(dnsproxy.build_query("example.com"))
        assert dnsproxy.answer_ips(resp) == ["10.0.0.1"]
        assert (a.hits, b.hits, p.hits) == (1, 0, 0)
    run(go())


def test_failed_doh_is_skipped_during_cooldown_and_next_one_answers(certs):
    async def go():
        a, pa = await doh(certs, lambda q: None)  # HTTP 500
        b, pb = await doh(certs, lambda q: answer(q, ["10.0.0.2"]))
        s = stub(certs, [entry("dns1.test", pa), entry("dns2.test", pb)])
        for n in ("one.example", "two.example", "three.example"):
            resp = await s.resolve(dnsproxy.build_query(n))
            assert dnsproxy.answer_ips(resp) == ["10.0.0.2"]
        assert a.hits == 1 and b.hits == 3  # tried once, then skipped
        assert s.status()["upstreams"]["doh:dns1.test"]["cooling_s"] > 0
        assert "HTTP 500" in s.status()["upstreams"]["doh:dns1.test"]["last_error"]
    run(go())


def test_servfail_from_an_upstream_counts_as_failure(certs):
    async def go():
        a, pa = await doh(certs, lambda q: answer(q, [], rc=2))
        b, pb = await doh(certs, lambda q: answer(q, ["10.0.0.2"]))
        s = stub(certs, [entry("dns1.test", pa), entry("dns2.test", pb)])
        resp = await s.resolve(dnsproxy.build_query("example.com"))
        assert dnsproxy.answer_ips(resp) == ["10.0.0.2"]
    run(go())


def test_nxdomain_is_an_answer_not_a_failure(certs):
    async def go():
        a, pa = await doh(certs, lambda q: answer(q, [], rc=3))
        b, pb = await doh(certs, lambda q: answer(q, ["10.0.0.2"]))
        s = stub(certs, [entry("dns1.test", pa), entry("dns2.test", pb)])
        resp = await s.resolve(dnsproxy.build_query("nope.example"))
        assert dnsproxy.rcode(resp) == 3 and b.hits == 0
    run(go())


def test_doh_host_without_ips_is_bootstrapped_through_another_doh_server(certs):
    async def go():
        def first(q):
            name = dnsproxy.parse_query(q)[0]
            return answer(q, ["127.0.0.1"]) if name == "dns2.test" else answer(q, [], rc=2)
        a, pa = await doh(certs, first)
        b, pb = await doh(certs, lambda q: answer(q, ["10.0.0.9"]))
        s = stub(certs, [entry("dns1.test", pa), entry("dns2.test", pb, ips=None)])
        resp = await s.resolve(dnsproxy.build_query("example.com"))
        assert dnsproxy.answer_ips(resp) == ["10.0.0.9"]
        assert "dns2.test" in a.names  # the DoH host's own name was looked up over DoH
    run(go())


def test_fallback_order_plain_then_network_when_all_doh_fail(certs):
    async def go():
        a, pa = await doh(certs, lambda q: None)
        p1, pp1 = await plain(lambda q: answer(q, [], rc=2))
        p2, pp2 = await plain(lambda q: answer(q, ["10.0.0.3"]))
        net, pn = await plain(lambda q: answer(q, ["10.0.0.4"]))
        s = stub(certs, [entry("dns1.test", pa)], fallback=[f"127.0.0.1:{pp1}", f"127.0.0.1:{pp2}", "network"],
                 network=[("127.0.0.1", pn)])
        resp = await s.resolve(dnsproxy.build_query("example.com"))
        assert dnsproxy.answer_ips(resp) == ["10.0.0.3"]
        assert (p1.hits, p2.hits, net.hits) == (1, 1, 0)
        # now the plain servers die too: the network's own DNS is the last resort
        p2.handler = lambda q: None
        resp = await s.resolve(dnsproxy.build_query("other.example"))
        assert dnsproxy.answer_ips(resp) == ["10.0.0.4"]
    run(go())


def test_everything_failing_returns_servfail_with_the_clients_id(certs):
    async def go():
        a, pa = await doh(certs, lambda q: None)
        s = stub(certs, [entry("dns1.test", pa)])
        q = dnsproxy.build_query("example.com")
        resp = await s.resolve(q)
        assert dnsproxy.rcode(resp) == 2 and resp[:2] == q[:2]
    run(go())


def test_private_names_never_reach_doh(certs):
    async def go():
        a, pa = await doh(certs, lambda q: answer(q, ["10.0.0.1"]))
        net, pn = await plain(lambda q: answer(q, ["172.16.0.5"]))
        s = dnsproxy.DnsStub({"doh": [entry("dns1.test", pa)], "fallback": [], "timeout": 1.0},
                             network_servers=[("127.0.0.1", pn)], local_suffixes_extra=["corp.example"],
                             ssl_ctx=ssl.create_default_context(cafile=str(certs / "ca.crt")))
        for n in ("canary", "db.internal", "x.cluster.local", "printer.corp.example"):
            resp = await s.resolve(dnsproxy.build_query(n))
            assert dnsproxy.answer_ips(resp) == ["172.16.0.5"], n
        assert a.hits == 0 and net.hits == 4
        resp = await s.resolve(dnsproxy.build_query("example.com"))  # a public name still goes to DoH
        assert a.hits == 1 and dnsproxy.answer_ips(resp) == ["10.0.0.1"]
    run(go())


def test_cache_answers_repeats_without_asking_upstream_and_restores_the_id(certs):
    async def go():
        a, pa = await doh(certs, lambda q: answer(q, ["10.0.0.1"], ttl=120))
        s = stub(certs, [entry("dns1.test", pa)])
        q1, q2 = dnsproxy.build_query("example.com"), dnsproxy.build_query("example.com")
        r1, r2 = await s.resolve(q1), await s.resolve(q2)
        assert a.hits == 1 and r1[:2] == q1[:2] and r2[:2] == q2[:2]
    run(go())


def test_chunked_http_responses_are_decoded(certs):
    async def go():
        a, pa = await doh(certs, lambda q: answer(q, ["10.0.0.1"]), chunked=True)
        s = stub(certs, [entry("dns1.test", pa)])
        assert dnsproxy.answer_ips(await s.resolve(dnsproxy.build_query("example.com"))) == ["10.0.0.1"]
    run(go())


def test_udp_truncates_big_answers_and_tcp_returns_them_whole(certs):
    async def go():
        ips = [f"10.1.{i // 250}.{i % 250 + 1}" for i in range(60)]  # ~1 KB: over the 512 a plain UDP client accepts
        a, pa = await doh(certs, lambda q: answer(q, ips))
        s = stub(certs, [entry("dns1.test", pa)])
        host, port = await s.start("127.0.0.1", 0)
        q = dnsproxy.build_query("big.example")
        udp = await dnsproxy.udp_query(host, port, q, 3)  # udp_query follows TC over TCP itself
        assert len(dnsproxy.answer_ips(udp)) == 60
        # and a raw UDP client sees the truncation
        loop = asyncio.get_running_loop()
        fut = loop.create_future()

        class P(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                fut.set_result(data)
        t, _ = await loop.create_datagram_endpoint(P, remote_addr=(host, port))
        t.sendto(q)
        raw = await asyncio.wait_for(fut, 3)
        t.close()
        assert raw[2] & 0x02 and len(raw) < 512
        s.stop()
    run(go())


def test_resolv_conf_is_rewritten_restored_and_survives_an_agent_restart(tmp_path):
    rc, saved = tmp_path / "resolv.conf", tmp_path / "run" / "orig"
    rc.write_text("nameserver 127.0.0.11\nsearch corp.example\noptions ndots:0\n")
    servers, search = dnsproxy.install_resolv("127.0.0.153", str(rc), str(saved))
    assert servers == [("127.0.0.11", 53)] and search == ["corp.example"]
    text = rc.read_text()
    assert "nameserver 127.0.0.153" in text and "127.0.0.11" not in text and "search corp.example" in text
    # the agent restarts while resolv.conf still points at the stub: it must still learn the real resolvers
    servers, search = dnsproxy.install_resolv("127.0.0.153", str(rc), str(saved))
    assert servers == [("127.0.0.11", 53)]
    dnsproxy.restore_resolv(str(rc), str(saved))
    assert rc.read_text().startswith("nameserver 127.0.0.11")


async def doh_h2_only(certs, handler):
    """Like dnsdist behind Traefik: speaks HTTP/2 only and answers HTTP/1.1 with 400."""
    import h2.config
    import h2.connection
    import h2.events
    f = Fake(handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certs / "s.crt", certs / "s.key")
    ctx.set_alpn_protocols(["h2", "http/1.1"])

    async def h(r, w):
        try:
            if w.get_extra_info("ssl_object").selected_alpn_protocol() != "h2":
                w.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                await w.drain()
                return
            conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=False))
            conn.initiate_connection()
            w.write(conn.data_to_send())
            bodies = {}
            while True:
                data = await r.read(65535)
                if not data:
                    return
                for ev in conn.receive_data(data):
                    if isinstance(ev, h2.events.DataReceived):
                        bodies[ev.stream_id] = bodies.get(ev.stream_id, b"") + ev.data
                        conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                    elif isinstance(ev, h2.events.StreamEnded):
                        body = bodies.pop(ev.stream_id, b"")
                        f.note(body)
                        resp = f.handler(body)
                        conn.send_headers(ev.stream_id, [(":status", "200"), ("content-type", "application/dns-message")])
                        conn.send_data(ev.stream_id, resp, end_stream=True)
                w.write(conn.data_to_send())
                await w.drain()
        except Exception:
            pass
        finally:
            w.close()
    srv = await asyncio.start_server(h, "127.0.0.1", 0, ssl=ctx)
    return f, srv.sockets[0].getsockname()[1]


def test_doh_over_http2_works_against_a_server_that_refuses_http11(certs):
    async def go():
        f, port = await doh_h2_only(certs, answer)
        s = stub(certs, [entry("dns1.test", port)])
        resp = await s.resolve(dnsproxy.build_query("example.com"))
        assert dnsproxy.answer_ips(resp) == ["192.0.2.1"] and f.hits == 1 and s.stats["doh:dns1.test"]["served"] == 1
    run(go())


def test_doh_does_not_verify_the_certificate_unless_asked():
    import ssl
    default = dnsproxy.DnsStub({"doh": [], "fallback": []})
    assert default.ssl_ctx.verify_mode == ssl.CERT_NONE and default.ssl_ctx.check_hostname is False
    strict = dnsproxy.DnsStub({"doh": [], "fallback": [], "verify_tls": True})
    assert strict.ssl_ctx.verify_mode == ssl.CERT_REQUIRED and strict.ssl_ctx.check_hostname is True


def test_env_dns_verify_tls_reaches_the_dns_config(monkeypatch):
    import agent
    monkeypatch.setattr(agent, "can_tun", lambda: False)
    base = {"CANARY": "1.2.3.4:443", "TS_AUTHKEY": "k"}
    assert "verify_tls" not in (agent.config_from_env(base).get("dns") or {})
    assert agent.config_from_env({**base, "DNS_VERIFY_TLS": "true"})["dns"]["verify_tls"] is True
