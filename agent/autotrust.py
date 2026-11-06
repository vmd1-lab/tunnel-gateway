"""Opt-in start-up probe for a TLS-inspecting network.

A middlebox that re-signs TLS (a school or corporate filter) makes tailscaled fail: it verifies certificates and the
box's CA is not in the container. This module connects to a few well-known sites, and when several of them present a
certificate that does not chain to the system store, it takes the CA that signed them and writes a *separate* bundle
(system roots + that CA). The agent gives that bundle to tailscaled only (SSL_CERT_FILE); the system store, the DoH
stub and everything else stay strict.

Trusting whoever intercepts first is a real risk (a trusted rogue CA can impersonate Tailscale's control plane), so:
  * it is off unless AUTO_TRUST_CA is set;
  * the probe sends nothing but a TLS ClientHello (no secret ever leaves);
  * a CA is only enrolled when it signed at least `min_sites` probed sites (a one-off self-signed certificate is not
    enough), or, with fingerprint pins, when its SHA-256 matches a pin;
  * every enrolled CA is logged with its name and fingerprint and shown in the status endpoint.
"""
import concurrent.futures
import hashlib
import logging
import os
import socket
import ssl
import tempfile

log = logging.getLogger("tunnel-agent")

# Mixed on purpose: filters inspect by category, so one social network, one DNS/VPN service, one video site, one code host,
# a news site and Tailscale itself give several chances to see the same interception CA.
DEFAULT_SITES = ["facebook.com", "nextdns.io", "instagram.com", "x.com", "youtube.com", "github.com",
                 "bbc.co.uk", "controlplane.tailscale.com"]
SYSTEM_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
MAX_ANCHORS = 3


def fingerprint(der):
    return hashlib.sha256(der).hexdigest()


def parse_setting(value):
    """'' / false / 0 -> (False, set()); true -> (True, set()); 'sha256:AB..,sha256:CD..' (or bare hex) -> (True, pins)."""
    v = (str(value) if value is not None else "").strip()
    if v.lower() in ("", "false", "0", "no", "off"):
        return False, set()
    if v.lower() in ("true", "1", "yes", "on"):
        return True, set()
    pins = {p.strip().lower().removeprefix("sha256:").replace(":", "") for p in v.split(",") if p.strip()}
    return True, pins


def _client_ctx(cafile=None, cadata=None, verify=True):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if not verify:
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        return ctx
    if cadata:
        ctx.load_verify_locations(cadata=cadata)
        ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN  # an intermediate may be the highest certificate sent
    elif cafile or os.path.exists(SYSTEM_BUNDLE):
        ctx.load_verify_locations(cafile=cafile or SYSTEM_BUNDLE)
    else:
        ctx.load_default_certs()  # not Debian: whatever OpenSSL's default store is
    return ctx


def check(host, ctx, port=443, timeout=4.0):
    """True: verifies. False: reachable but the certificate does not verify. None: no TLS connection at all."""
    try:
        with socket.create_connection((host, port), timeout) as s, ctx.wrap_socket(s, server_hostname=host):
            return True
    except ssl.SSLCertVerificationError:
        return False
    except (OSError, ssl.SSLError):
        return None


def fetch_chain(host, port=443, timeout=4.0):
    """The certificates the server sent, leaf first, as DER. Unverified: only used to *find* the CA, never trusted as is."""
    with socket.create_connection((host, port), timeout) as s, _client_ctx(verify=False).wrap_socket(s, server_hostname=host) as t:
        certs = t._sslobj.get_unverified_chain()  # public in 3.13; the private spelling works on 3.10+
        return [c.public_bytes(ssl._ssl.ENCODING_DER) for c in certs]


def anchor_for(host, chain, port=443, timeout=4.0):
    """The highest certificate in `chain` that, alone, makes `host` verify: the CA a proxy signed with."""
    for der in reversed(chain):
        ctx = _client_ctx(cadata=ssl.DER_cert_to_PEM_cert(der))
        if check(host, ctx, port, timeout):
            return der
    return None


def subject_of(der):
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem") as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
            f.flush()
            d = ssl._ssl._test_decode_cert(f.name)
        return ", ".join(v for rdn in d.get("subject", ()) for k, v in rdn)
    except Exception:  # noqa: BLE001 - a name is a nicety
        return "unknown"


def probe_site(host, system_ctx, timeout=4.0):
    ok = check(host, system_ctx, timeout=timeout)
    if ok is None:
        return host, "unreachable", None
    if ok:
        return host, "ok", None
    try:
        anchor = anchor_for(host, fetch_chain(host, timeout=timeout), timeout=timeout)
    except (OSError, ssl.SSLError, AttributeError):
        return host, "untrusted", None
    return host, "untrusted", anchor


def run(setting, sites=None, min_sites=2, bundle_path="/run/tunnel-agent/ca-bundle.pem", timeout=4.0, probe=probe_site):
    """Probe, decide, and write the tailscaled-only bundle. Returns a status dict (always; `bundle` is None if nothing was enrolled)."""
    enabled, pins = parse_setting(setting)
    report = {"enabled": enabled, "bundle": None, "enrolled": [], "intercepted": [], "unreachable": [], "note": None}
    if not enabled:
        return report
    sites = list(sites or DEFAULT_SITES)
    sysctx = _client_ctx()
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(sites))) as ex:
        results = list(ex.map(lambda h: probe(h, sysctx, timeout), sites))
    by_anchor = {}
    for host, state, anchor in results:
        if state == "unreachable":
            report["unreachable"].append(host)
        elif state == "untrusted":
            report["intercepted"].append(host)
            if anchor:
                by_anchor.setdefault(anchor, []).append(host)
    if not report["intercepted"]:
        report["note"] = "no TLS interception seen"
        log.info("auto_trust_ca: no TLS interception seen (%d sites checked)", len(sites) - len(report["unreachable"]))
        return report
    chosen = []
    for der, hosts in sorted(by_anchor.items(), key=lambda kv: -len(kv[1])):
        fp = fingerprint(der)
        if pins and fp not in pins:
            log.warning("auto_trust_ca: not enrolling %s (%s): its fingerprint is not pinned", subject_of(der), fp)
        elif not pins and len(hosts) < min_sites:
            log.warning("auto_trust_ca: not enrolling %s (%s): it signed only %s (need %d sites)", subject_of(der), fp, hosts, min_sites)
        else:
            chosen.append((der, hosts, fp))
    chosen = chosen[:MAX_ANCHORS]
    if not chosen:
        report["note"] = "interception seen but no CA qualified"
        return report
    try:
        base = SYSTEM_BUNDLE if os.path.exists(SYSTEM_BUNDLE) else (ssl.get_default_verify_paths().cafile or "")
        system_pem = open(base).read() if base and os.path.exists(base) else ""
        os.makedirs(os.path.dirname(bundle_path), exist_ok=True)
        with open(bundle_path, "w") as f:
            f.write(system_pem)
            for der, _, _ in chosen:
                f.write("\n" + ssl.DER_cert_to_PEM_cert(der))
        os.chmod(bundle_path, 0o644)
    except OSError as e:
        report["note"] = f"could not write {bundle_path}: {e}"
        log.warning("auto_trust_ca: %s", report["note"])
        return report
    ctx = _client_ctx(cafile=bundle_path)
    for der, hosts, fp in chosen:
        name = subject_of(der)
        report["enrolled"].append({"fingerprint": fp, "subject": name, "sites": hosts})
        log.warning("auto_trust_ca: this network intercepts TLS. Trusting %s (sha256 %s, signed %s) for tailscaled only", name, fp, hosts)
    report["bundle"] = bundle_path
    still = [h for h in report["intercepted"] if check(h, ctx, timeout=timeout) is False]
    if still:
        log.warning("auto_trust_ca: still not verifying with the bundle: %s", still)
    return report
