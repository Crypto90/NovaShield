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
    assert r["EXP-104"].status == "warn" and "EXP-103" not in r
    res[0]["tags"] = ["compromised"]
    assert _run({"internet_view": res})["EXP-103"].severity == "critical"
    r = _run({"internet_view": [{**nothing}]})
    assert r["EXP-101"].status == "info" and r["EXP-102"].status == "pass"
