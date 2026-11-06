import shutil
import socket
import ssl
import subprocess
import threading

import pytest

import agent
import autotrust

pytestmark = pytest.mark.skipif(not shutil.which("openssl"), reason="needs the openssl CLI to make test certificates")


def sh(*a, cwd):
    subprocess.run(a, cwd=cwd, check=True, capture_output=True)


@pytest.fixture
def pki(tmp_path):
    d = str(tmp_path)
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2",
       "-subj", "/CN=Test Filter CA", cwd=d)
    sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", "/CN=localhost", cwd=d)
    (tmp_path / "ext").write_text("subjectAltName=DNS:localhost\n")
    sh("openssl", "x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "leaf.pem",
       "-days", "2", "-extfile", "ext", cwd=d)
    (tmp_path / "chain.pem").write_text((tmp_path / "leaf.pem").read_text() + (tmp_path / "ca.pem").read_text())
    return tmp_path


@pytest.fixture
def server(pki):
    """A TLS server that sends leaf + CA, like a re-signing proxy."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(pki / "chain.pem"), str(pki / "leaf.key"))
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    stop = threading.Event()

    def loop():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except OSError:
                continue
            try:
                ctx.wrap_socket(c, server_side=True).close()
            except (ssl.SSLError, OSError):
                c.close()

    threading.Thread(target=loop, daemon=True).start()
    yield srv.getsockname()[1]
    stop.set()
    srv.close()


def test_parse_setting():
    assert autotrust.parse_setting(None) == (False, set())
    assert autotrust.parse_setting("false") == (False, set())
    assert autotrust.parse_setting("TRUE") == (True, set())
    assert autotrust.parse_setting("sha256:AB:cd, ef01") == (True, {"abcd", "ef01"})


def test_untrusted_chain_is_detected_and_its_ca_found(server, pki):
    system = autotrust._client_ctx()
    assert autotrust.check("localhost", system, port=server) is False  # reachable, certificate not trusted
    chain = autotrust.fetch_chain("localhost", port=server)
    assert len(chain) == 2
    ca = autotrust.anchor_for("localhost", chain, port=server)
    assert ca == chain[-1] and "Test Filter CA" in autotrust.subject_of(ca)
    bundle = autotrust._client_ctx(cadata=ssl.DER_cert_to_PEM_cert(ca))
    assert autotrust.check("localhost", bundle, port=server) is True
    assert autotrust.check("localhost", system, port=1) is None  # nothing listening


def probe_stub(table):
    return lambda host, ctx, timeout: (host, *table[host])


def system_file(tmp_path):
    """A stand-in system bundle holding one real, unrelated certificate (an empty one cannot be loaded)."""
    f = tmp_path / "system.pem"
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "other.key", "-out", "other.pem", "-days", "2",
       "-subj", "/CN=Some Public Root", cwd=str(tmp_path))
    f.write_text("# system roots\n" + (tmp_path / "other.pem").read_text())
    return f


def run(tmp_path, monkeypatch, setting, table, **kw):
    monkeypatch.setattr(autotrust, "SYSTEM_BUNDLE", str(system_file(tmp_path)))
    return autotrust.run(setting, list(table), bundle_path=str(tmp_path / "out" / "bundle.pem"), probe=probe_stub(table), **kw)


def der(pki, name="ca.pem"):
    return ssl.PEM_cert_to_DER_cert((pki / name).read_text())


def test_disabled_does_nothing(tmp_path, monkeypatch):
    r = run(tmp_path, monkeypatch, "false", {"a.example": ("ok", None)})
    assert r["enabled"] is False and r["bundle"] is None and not (tmp_path / "out").exists()


def test_no_interception_enrols_nothing(tmp_path, monkeypatch):
    r = run(tmp_path, monkeypatch, "true", {"a.example": ("ok", None), "b.example": ("unreachable", None)})
    assert r["bundle"] is None and r["unreachable"] == ["b.example"] and r["note"] == "no TLS interception seen"


def test_ca_that_signed_two_sites_is_enrolled_into_a_separate_bundle(pki, tmp_path, monkeypatch):
    ca = der(pki)
    r = run(tmp_path, monkeypatch, "true", {"a.example": ("untrusted", ca), "b.example": ("untrusted", ca), "c.example": ("ok", None)})
    assert r["bundle"] and r["intercepted"] == ["a.example", "b.example"]
    e = r["enrolled"][0]
    assert e["fingerprint"] == autotrust.fingerprint(ca) and e["sites"] == ["a.example", "b.example"] and "Test Filter CA" in e["subject"]
    text = (tmp_path / "out" / "bundle.pem").read_text()
    assert text.startswith("# system roots") and "BEGIN CERTIFICATE" in text  # system roots first, then the CA
    assert (tmp_path / "system.pem").read_text().count("BEGIN CERTIFICATE") == 1  # the system store itself is untouched


def test_a_ca_seen_on_only_one_site_is_not_enrolled(pki, tmp_path, monkeypatch):
    r = run(tmp_path, monkeypatch, "true", {"a.example": ("untrusted", der(pki)), "b.example": ("ok", None)})
    assert r["bundle"] is None and r["enrolled"] == [] and r["note"] == "interception seen but no CA qualified"
    r = run(tmp_path, monkeypatch, "true", {"a.example": ("untrusted", der(pki)), "b.example": ("ok", None)}, min_sites=1)
    assert r["enrolled"]  # the threshold is configurable


def test_pins_enrol_only_the_matching_fingerprint(pki, tmp_path, monkeypatch):
    ca, leaf = der(pki), der(pki, "leaf.pem")
    table = {"a.example": ("untrusted", ca), "b.example": ("untrusted", leaf)}
    r = run(tmp_path, monkeypatch, "sha256:" + autotrust.fingerprint(ca), table)
    assert [e["fingerprint"] for e in r["enrolled"]] == [autotrust.fingerprint(ca)]  # a pin needs just one site
    r = run(tmp_path, monkeypatch, "sha256:" + "0" * 64, table)
    assert r["bundle"] is None and r["enrolled"] == []


def test_tailscaled_gets_the_bundle_and_nothing_else_does(monkeypatch):
    p = agent.TailscalePath("tailscale", {"tun": False})
    monkeypatch.setitem(agent.TRUST, "bundle", None)
    assert p.tailscaled_env() is None  # off: no change from before
    monkeypatch.setitem(agent.TRUST, "bundle", "/run/tunnel-agent/ca-bundle.pem")
    assert p.tailscaled_env() == {"SSL_CERT_FILE": "/run/tunnel-agent/ca-bundle.pem"}
    v = agent.TailscalePath("tailscale-wss", {"tun": False, "via": {"url": "wss://x", "secret": "s"}})
    v.aux_port = 1151
    assert v.tailscaled_env()["SSL_CERT_FILE"] == "/run/tunnel-agent/ca-bundle.pem" and v.tailscaled_env()["HTTPS_PROXY"].endswith(":1151")
