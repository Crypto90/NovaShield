# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""File integrity monitoring, package verification and the internet view (Shodan InternetDB)."""
import asyncio
import subprocess

import httpx
import pytest

from gate_lab import SHELLS, Lab
from novashield import engine, gate
from novashield.db import session_scope
from novashield.models import Finding, Job, utcnow
from novashield.scanner import checks, internetdb
from novashield.scanner.parse import parse_all, parse_integrity
from scan_helpers import Server, add_host, connect, host, notes, report
from test_collector_limits import _part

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
    # a verification that did not come to its end: what it has found counts, that it has found nothing does not
    r = _run({"integrity": parse_integrity([l for l in LINES if not l.startswith("verify_done")])})
    assert (r["INT-003"].status, r["INT-003"].severity, r["INT-003"].items) == ("fail", "critical", ["/usr/bin/ps"])
    r = _run({"integrity": parse_integrity(["verify_tool=dpkg", "v=.M.......    /usr/bin/passwd"])})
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
    # sudo changed and none of the verified packages is modified -> informational
    assert r["CHG-008"].status == "info" and "/usr/bin/sudo" in r["CHG-008"].evidence
    # same change without package verification -> suspicious
    cur["integrity"]["verify_done"] = False
    r = _run(cur, prev)
    assert r["CHG-008"].status == "warn" and r["CHG-008"].severity == "high"
    r = _run(prev, prev)
    assert r["CHG-007"].status == "pass" and "CHG-008" not in r


OWNED = ["o=/usr/bin/sudo|sudo 1.9.15-3", "o=/bin/ps|procps 4.0.4-4", "verified=procps sudo"]  # (procps still knows its programs without /usr)


def test_a_changed_program_needs_an_update_of_its_package():
    """It is explained when its package was verified and is another version than before - not because nothing else was found."""
    lines = [l for l in LINES if not l.startswith("v=")]
    before = {"sshd": {}, "integrity": parse_integrity([*lines, f"b={H1}|/usr/bin/lsof", *OWNED])}
    assert before["integrity"]["verified"] == ["procps", "sudo"] and before["integrity"]["owners"] == {"/bin/sudo": "sudo 1.9.15-3", "/bin/ps": "procps 4.0.4-4"}

    def changed(path, owner="", *more, previous=before):
        now = [l for l in lines if not l.endswith("|" + path)] + [f"b={H3}|{path}", *([f"o={path}|{owner}"] if owner else []), "verified=sudo", *more]
        r = _run({"sshd": {}, "integrity": parse_integrity(now)}, previous)["CHG-008"]
        return r.status, r.severity, r.evidence
    assert changed("/usr/bin/sudo", "sudo 1.9.15-4") == ("info", "info", "/usr/bin/sudo")
    assert changed("/usr/bin/sudo", "sudo 1.9.15-3") == ("warn", "high", "/usr/bin/sudo (sudo 1.9.15-3 is the version it was before)")
    assert changed("/usr/bin/lsof") == ("warn", "high", "/usr/bin/lsof (it belongs to no package)")
    assert changed("/usr/bin/ps", "procps 4.0.5-1", "v=??5??????   /bin/ps") == ("warn", "high", "/usr/bin/ps (not as its package brought it)")
    # the first scan with a newer gate: nobody knows the version before
    old = {"sshd": {}, "integrity": parse_integrity(lines)}
    assert changed("/usr/bin/sudo", "sudo 1.9.15-3", previous=old)[0] == "info"
    # an older gate does not say which packages it verifies
    r = _run({"sshd": {}, "integrity": parse_integrity([l.replace(f"b={H1}|/usr/bin/sudo", f"b={H3}|/usr/bin/sudo") for l in lines])}, old)["CHG-008"]
    assert r.status == "info" and "does not say" in r.detail and "verified against" not in r.detail


def test_another_file_in_the_place_of_a_program():
    """The list has the file a program really is. A link to another one, or a program that comes first in the PATH, is a new path."""
    lines = [*LINES[:5], "verify_tool=dpkg", "verify_done=1", *OWNED]
    before = {"sshd": {}, "integrity": parse_integrity(lines)}

    def after(path, *more, previous=before):
        now = [l for l in lines if not l.endswith("|/usr/bin/ps") and not l.startswith("o=/bin/ps")]
        return _run({"sshd": {}, "integrity": parse_integrity([*now, f"b={H2}|{path}", *more])}, previous).get("CHG-008")
    r = after("/opt/ps")
    assert (r.status, r.severity, r.evidence, r.items) == ("warn", "high", "/opt/ps (it belongs to no package)", ["/opt/ps"])
    assert after("/usr/local/sbin/ps").status == "warn"
    assert after("/usr/bin/procps-ng", "o=/usr/bin/procps-ng|procps-ng 4") is None  # of another package
    assert after("/opt/ps", previous={"sshd": {}, "integrity": parse_integrity([*lines, f"b={H2}|/opt/ps"])}) is None  # known
    # a system without a package database, or an older gate: nobody can say whose program it is
    old = [l for l in LINES if not l.startswith("v")]
    assert "CHG-008" not in _run({"sshd": {}, "integrity": parse_integrity([*old, f"b={H2}|/opt/ps"])}, before)


@pytest.mark.parametrize("os_id,name", [("synology-dsm", "DSM"), ("arch", "the system")])
def test_a_system_without_a_package_database_novashield_reads(os_id, name):
    """Nobody can say there whether an update has changed a program."""
    lines = [l for l in LINES if not l.startswith("v")]
    before, now = ({"sshd": {}, "os": {"id": os_id}, "integrity": parse_integrity([x.replace(f"b={H1}|/usr/bin/sudo", f"b={h}|/usr/bin/sudo") for x in lines])} for h in (H1, H3))
    r = _run(now, before)["CHG-008"]
    assert (r.status, r.severity, r.items, r.evidence) == ("warn", "high", ["/usr/bin/sudo"], "/usr/bin/sudo (no package database NovaShield reads)")
    assert f"The usual cause is an update of {name}." in r.detail and "not through an update" not in r.detail
    assert "There is no package database" not in r.detail and "dpkg, rpm and apk" in r.detail  # Arch has one: pacman's


@pytest.mark.parametrize("shell", SHELLS)
def test_the_packages_of_all_compared_programs_are_verified(tmp_path, shell):
    lab = Lab(tmp_path, shell)
    for name in ("lsof", "sudo", "ps", "own"):
        lab.tool(name, "exit 0", log=False)
    b = lab.bin
    lab.tool("dpkg-query", f"""case "$1" in
-S) shift; for p in "$@"; do case "$p" in {b}/lsof) echo "lsof: $p" ;; {b}/sudo) echo "sudo-rs:amd64: $p" ;; {b}/ps) echo "diversion by x from: $p"; echo "procps: $p" ;; esac; done; echo "no path found" >&2; exit 1 ;;
-W) shift 2; for p in "$@"; do case "$p" in lsof|sudo-rs|procps|bash) echo "$p 1.0-1" ;; net-tools) echo "net-tools " ;; esac; done ;; esac""", log=False)
    lab.tool("dpkg", f'[ "$1" = --verify ] && echo "$*" >> {tmp_path}/verified && echo "??5??????   {b}/lsof" && exit 1', log=False)
    part = _part("integrity")(gate.files()["collect.sh"]).replace("for b in sudo", "for b in own sudo").replace("lim 60 dpkg --verify", "lim 2 dpkg --verify")
    (tmp_path / "part.sh").write_text(lab.redirect(part))

    def scan():
        out = subprocess.run([*lab.shell, str(tmp_path / "part.sh")], env=lab.env() | {"NS_MODE": "scan"}, capture_output=True, text=True, timeout=60).stdout
        return parse_all(out)[0]
    facts = scan()["integrity"]
    assert facts["owners"] == {f"{b}/lsof": "lsof 1.0-1", f"{b}/sudo": "sudo-rs 1.0-1", f"{b}/ps": "procps 1.0-1"} and f"{b}/own" in facts["bins"]
    assert facts["verified"] == ["bash", "lsof", "procps", "sudo-rs"] and (tmp_path / "verified").read_text() == "--verify bash lsof procps sudo-rs\n"
    assert facts["verify_done"] and [m["path"] for m in facts["modified"]] == [f"{b}/lsof"]
    assert "(bash, lsof, procps, sudo-rs)" in _run({"integrity": {**facts, "modified": []}})["INT-003"].detail
    # a verification that did not come to its end has verified nothing
    lab.tool("dpkg", "exec sleep 30", log=False)
    facts = scan()
    assert not facts["integrity"]["verify_done"] and "verification of the packages" in facts["meta"]["_warning"]
    assert _run({"integrity": facts["integrity"]})["INT-003"].status == "na"


def test_alpine_verifies_all_packages(tmp_path):
    lab = Lab(tmp_path)
    lab.tool("sudo", "exit 0", log=False)
    lab.tool("apk", """case "$1" in info) shift 2; for p in "$@"; do echo "$p is owned by some-1.0-r0"; done ;; audit) echo "U etc/motd" ;; esac""", log=False)
    text = lab.redirect(_part("integrity")(gate.files()["collect.sh"])).replace("has dpkg", "false").replace("has rpm", "false")
    (tmp_path / "part.sh").write_text(text)
    out = subprocess.run([*lab.shell, str(tmp_path / "part.sh")], env=lab.env() | {"NS_MODE": "scan"}, capture_output=True, text=True, timeout=60).stdout
    facts = parse_all(out)[0]["integrity"]
    assert facts["verify_tool"] == "apk" and facts["verify_done"] and facts["owners"][f"{lab.bin}/sudo"] == "some-1.0-r0"
    assert _run({"integrity": facts})["INT-003"].detail == "Core packages verified with apk: no modified programs or libraries."


def test_what_a_playbook_wrote_is_no_news(monkeypatch):
    """The message after the SSH playbook named the playbook's own file - and still has to come when somebody else changes it."""
    sent, hid = notes(monkeypatch), add_host("own-changes", status="online")
    files, drop, now = {"/etc/passwd": H1, "/etc/ssh/sshd_config": H1}, "/etc/ssh/sshd_config.d/00-novashield.conf", {}

    def scan() -> tuple[str, list[str]]:
        sent.clear()
        connect(monkeypatch, Server(report(extra="@@NS:sshd\npermitrootlogin no\n@@NS:integrity\n" + "".join(f"f={h}|{p}\n" for p, h in {**files, **now}.items()))))
        asyncio.run(engine.scan_host(hid))
        with session_scope() as db:
            f = db.query(Finding).filter(Finding.host_id == hid, Finding.check_id == "CHG-007").order_by(Finding.id.desc()).first()
            return (f.evidence or f.detail if f else ""), [t for e, _, t in sent if e == "change"]

    def job(*lines: str, playbook="ssh_hardening", status="success"):
        with session_scope() as db:
            db.add(Job(host_id=hid, playbook=playbook, status=status, triggered_by="admin", finished_at=utcnow(), output="\n".join(["NS_CHANGED " + l for l in lines]) + "\n"))
    scan()
    job(f"{drop} - {H2}")
    now[drop] = H2
    assert scan() == (f"Changed by a NovaShield playbook, and by nobody since: {drop}", [])
    assert scan() == ("", [])
    job(f"{drop} {H2} {H3}")
    job(f"{drop} {H3} {H1}", playbook="honeypot_sensor")  # two of them between two scans
    now[drop] = H1
    assert scan()[1] == []
    job(f"{drop} {H1} {H2}")
    now[drop] = H3  # and then somebody else
    assert scan() == (f"changed {drop}", [f"Changes detected on {host(hid).name}"])
    job(f"{drop} {H1} {H2}")  # somebody changed it before the playbook did
    now[drop] = H2
    assert len(scan()[1]) == 1
    job(f"{drop} {H2} {H1}", status="rolled_back")
    now[drop], files["/etc/passwd"] = H1, H3
    assert scan()[0] == f"changed /etc/passwd; changed {drop}"
    job(f"{drop} {H1} -")
    del now[drop]
    assert scan()[1] == []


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
