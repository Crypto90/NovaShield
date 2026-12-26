# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""File integrity monitoring, package verification and the internet view (Shodan InternetDB)."""
import asyncio

import httpx

from novashield.scanner import checks, internetdb
from novashield.scanner.parse import parse_integrity

H1, H2, H3 = "a" * 64, "b" * 64, "c" * 64
LINES = [
    f"f={H1}|/etc/passwd", f"f={H1}|/etc/sudoers", f"f={H2}|/etc/ssh/sshd_config", f"b={H1}|/usr/bin/sudo", f"b={H2}|/usr/bin/ps",
    "f=nothex|/etc/hosts", "verify_tool=dpkg",
    "v=??5?????? c /etc/ssh/sshd_config", "v=??5??????   /usr/bin/ps", "v=.M.......    /usr/bin/passwd", "v=garbage line",
    "verify_done=1",
]


def _by_id(results):
    return {r.check_id: r for r in results}


def _run(facts, previous=None):
    ctx = checks.Context(kind="linux", facts=facts, settings={}, threat_stats={}, vulns=[], osv_status="ok", external=None,
                         shield_enabled=False, previous=previous)
    return _by_id(checks.run_checks(ctx))


def test_parse_integrity():
    d = parse_integrity(LINES + ["preload=/usr/local/lib/libprocesshider.so"])
    assert d["files"] == {"/etc/passwd": H1, "/etc/sudoers": H1, "/etc/ssh/sshd_config": H2}
    assert d["bins"] == {"/usr/bin/sudo": H1, "/usr/bin/ps": H2} and d["verify_tool"] == "dpkg" and d["verify_done"]
    mods = {m["path"]: m for m in d["modified"]}
    assert mods["/etc/ssh/sshd_config"]["config"] and mods["/etc/ssh/sshd_config"]["content"]
    assert mods["/usr/bin/ps"]["content"] and not mods["/usr/bin/ps"]["config"]
    assert not mods["/usr/bin/passwd"]["content"]  # mode change only
    assert d["preload"] == ["/usr/local/lib/libprocesshider.so"]
    apk = parse_integrity(["verify_tool=apk", "a=U usr/bin/ssh", "a=A usr/lib/libx.so", "verify_done=1"])
    assert [(m["path"], m["content"]) for m in apk["modified"]] == [("/usr/bin/ssh", True), ("/usr/lib/libx.so", False)]


def test_integrity_checks_flag_tampered_binaries_and_preload():
    bad = parse_integrity(LINES + ["preload=/usr/local/lib/libprocesshider.so"])
    r = _run({"integrity": bad})
    assert r["INT-003"].status == "fail" and r["INT-003"].severity == "critical" and "/usr/bin/ps" in r["INT-003"].evidence
    assert "/etc/ssh/sshd_config" not in r["INT-003"].evidence  # config files may change
    assert r["INT-004"].status == "fail"
    clean = parse_integrity([l for l in LINES if "/usr/bin/ps" not in l or l.startswith("b=")])
    r = _run({"integrity": clean})
    assert r["INT-003"].status == "pass" and r["INT-004"].status == "pass"
    r = _run({"integrity": parse_integrity([f"f={H1}|/etc/passwd"])})
    assert r["INT-003"].status == "na"


def test_drift_of_critical_files_and_binaries():
    base = {"sshd": {}, "listening": [], "accounts": {}, "persistence": {}}
    prev = {**base, "integrity": parse_integrity(LINES)}
    cur_lines = [l.replace(f"f={H1}|/etc/sudoers", f"f={H3}|/etc/sudoers").replace(f"b={H1}|/usr/bin/sudo", f"b={H3}|/usr/bin/sudo")
                 for l in LINES if "/usr/bin/ps" not in l or l.startswith("b=")]
    cur = {**base, "integrity": parse_integrity(cur_lines + [f"f={H1}|/etc/sudoers.d/backdoor"])}
    r = _run(cur, prev)
    assert r["CHG-007"].status == "warn" and r["CHG-007"].severity == "high"
    assert "changed /etc/sudoers" in r["CHG-007"].evidence and "new /etc/sudoers.d/backdoor" in r["CHG-007"].evidence
    # sudo changed but the package database vouches for it -> informational
    assert r["CHG-008"].status == "info" and "/usr/bin/sudo" in r["CHG-008"].evidence
    # same change without package verification -> suspicious
    cur["integrity"]["verify_done"] = False
    r = _run(cur, prev)
    assert r["CHG-008"].status == "warn" and r["CHG-008"].severity == "high"
    r = _run(prev, prev)
    assert r["CHG-007"].status == "pass" and "CHG-008" not in r


def test_internetdb_lookup_and_checks(monkeypatch):
    def handler(req: httpx.Request) -> httpx.Response:
        ip = req.url.path.strip("/")
        if ip == "198.18.0.1":
            return httpx.Response(404, json={"detail": "No information available"})
        return httpx.Response(200, json={"ip": ip, "ports": [443, 22, 3306], "vulns": ["CVE-2023-38408", "CVE-2024-6387"],
                                          "tags": ["eol-product", "self-signed"], "hostnames": ["shop.example.com"],
                                          "cpes": ["cpe:/a:openbsd:openssh:8.2p1"]})
    monkeypatch.setattr(internetdb, "TRANSPORT", httpx.MockTransport(handler))
    internetdb._cache.clear()
    assert internetdb.public_ips("192.168.1.10") == [] and internetdb.public_ips("8.8.8.8") == ["8.8.8.8"]
    res = asyncio.run(internetdb.exposure(["8.8.4.4", "10.0.0.1"]))
    assert len(res) == 1 and res[0]["ports"] == [22, 443, 3306] and res[0]["known"]
    nothing = asyncio.run(internetdb.lookup("198.18.0.1"))
    assert nothing["known"] is False and nothing["ports"] == []
    r = _run({"internet_view": res})
    assert r["EXP-101"].status == "fail" and "3306 MySQL" in r["EXP-101"].detail
    assert r["EXP-102"].status == "warn" and "CVE-2024-6387" in r["EXP-102"].evidence
    assert r["EXP-104"].status == "warn" and r["EXP-103"].status == "pass"
    res[0]["tags"] = ["compromised"]
    assert _run({"internet_view": res})["EXP-103"].severity == "critical"
    r = _run({"internet_view": [{**nothing}]})
    assert r["EXP-101"].status == "info" and r["EXP-102"].status == "pass"


def test_server_certificates_and_renewal():
    from novashield.scanner.parse import parse_certs

    c = parse_certs(["cert=/etc/letsencrypt/live/shop.example/cert.pem|Jan  2 03:04:05 2001 GMT|CN = shop.example",
                     "cert=/etc/ssl/certs/ok.pem|Nov 19 11:45:54 2099 GMT|CN = ok", "letsencrypt=1"])
    assert c["certs"][0]["days_left"] < 0 and c["certs"][1]["days_left"] > 1000 and c["letsencrypt"] and c["renew"] == []
    r = _run({"sshd": {}, "certs": c})
    assert r["CRT-001"].status == "fail" and r["CRT-001"].severity == "critical" and "shop.example" in r["CRT-001"].evidence
    assert r["CRT-002"].status == "fail"
    c["certs"] = c["certs"][1:]
    c["renew"] = ["certbot.timer"]
    r = _run({"sshd": {}, "certs": c})
    assert r["CRT-001"].status == "pass" and r["CRT-002"].status == "pass"


def _self_signed(tmp_path, bits=2048):
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mail.example.test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=9))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("mail.example.test")]), critical=False)
            .sign(key, hashes.SHA256()))
    cp, kp = tmp_path / "c.pem", tmp_path / "k.pem"
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return cp, kp


def test_starttls_certificate_inspection(tmp_path):
    import socket
    import ssl
    import threading

    from novashield.scanner.external import tls_info

    cp, kp = _self_signed(tmp_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cp, kp)
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve():
        srv.settimeout(0.5)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except OSError:
                continue
            try:
                c.settimeout(3)
                c.sendall(b"220 mail.example.test ESMTP\r\n")
                c.recv(256)
                c.sendall(b"250-mail.example.test\r\n250-PIPELINING\r\n250 STARTTLS\r\n")
                c.recv(256)
                c.sendall(b"220 2.0.0 Ready to start TLS\r\n")
                s = ctx.wrap_socket(c, server_side=True)
                s.recv(1)
                s.close()
            except (OSError, ssl.SSLError):
                pass
            finally:
                c.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        info = tls_info("127.0.0.1", port, None, timeout=5, starttls="smtp")
    finally:
        stop.set()
        t.join(3)
        srv.close()
    assert info["starttls"] == "smtp" and info["valid"] is False and "self" in info["verify_error"].lower()
    assert info["days_left"] in (8, 9) and info["key"] == "RSA" and info["key_bits"] == 2048 and info["sig_hash"] == "sha256"
    assert info["sans"] == ["mail.example.test"] and info["self_signed"] is True and info["hostname_checked"] is False
    ext = {"open_ports": [], "tls": [info, {**info, "key_bits": 1024, "sig_hash": "sha1", "port": 465, "starttls": None}]}
    ctxc = checks.Context(kind="endpoint", facts={}, settings={}, threat_stats={}, vulns=[], osv_status="", external=ext,
                          shield_enabled=False, previous=None)
    res = [r for r in checks.run_checks(ctxc) if r.check_id in ("EXP-002", "EXP-010")]
    assert any(r.check_id == "EXP-002" and r.status == "fail" and "SMTP STARTTLS" in r.title for r in res)
    weak = [r for r in res if r.check_id == "EXP-010"]
    assert len(weak) == 1 and "RSA 1024-bit" in weak[0].detail and "SHA1" in weak[0].detail
