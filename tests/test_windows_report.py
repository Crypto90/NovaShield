# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What NovaShield makes of the report of a Windows system: support dates, logons, and answers that did not come."""
import asyncio
import json
from datetime import date, datetime, timedelta, timezone

import pytest
import scan_helpers

from novashield import engine, shield
from novashield.db import session_scope
from novashield.models import Finding, Host, ThreatEvent
from novashield.scanner import checks, windows

REPORT = {"os": {"caption": "Microsoft Windows Server 2022 Standard", "build": "20348", "edition": "ServerStandard", "displayVersion": "21H2"}, "isAdmin": True,
          "defender": {"enabled": True, "realtime": True}, "av": [], "firewallService": "Running", "firewall": [{"name": n, "enabled": True} for n in ("Domain", "Private", "Public")],
          "rdp": {"enabled": False}, "smb": {"v1": False}, "uac": {"enabled": True}, "users": 2, "guestEnabled": False, "builtinAdmin": {"enabled": False},
          "pending": [], "rebootPending": False}


def results(today=date(2026, 12, 22), **report):
    facts = windows.to_facts(json.loads(json.dumps({**REPORT, **report})))
    return {r.check_id: r for r in checks.run_checks(checks.Context(kind="windows", facts=facts, today=today))}


@pytest.mark.parametrize("caption,display,edition,build,end", [
    ("Microsoft Windows 10 Enterprise LTSC", "21H2", "EnterpriseS", "19044", "2027-01-12"), ("Microsoft Windows 10 Enterprise LTSC", None, "EnterpriseS", "17763", "2029-01-09"),
    ("Microsoft Windows 10 Enterprise 2016 LTSB", None, "EnterpriseSN", "14393", "2026-10-13"), ("Microsoft Windows 10 IoT Enterprise LTSC", "21H2", "IoTEnterpriseS", "19044", "2032-01-13"),
    ("Microsoft Windows 11 Enterprise LTSC", "24H2", "EnterpriseS", "26100", "2029-10-09"), ("Microsoft Windows 11 IoT Enterprise LTSC", "24H2", "IoTEnterpriseS", "26100", "2034-10-10"),
    ("Microsoft Windows 11 IoT Enterprise", "24H2", "IoTEnterprise", "26100", "2027-10-12"), ("Microsoft Windows 11 Enterprise", "25H2", "Enterprise", "26200", "2028-10-10"),
    ("Microsoft Windows 11 Pro", "26H1", "Professional", "28000", "2028-03-14"), ("Microsoft Windows 11 Pro", "26H2", "Professional", "26300", "2028-10-10"),
    ("Microsoft Windows 11 Education", "26H2", "Education", "26300", "2029-10-09"), ("Microsoft Windows 10 Pro", "21H2", "Professional", "19044", "2023-06-13"),
    ("Microsoft Windows 10 Pro", None, "Professional", "17763", "2023-06-13"), ("Microsoft Windows Server 2025 Datacenter", "24H2", "ServerDatacenter", "26100", "2034-11-14"),
    ("Microsoft Windows 11 Pro", "29H2", "Professional", "30000", None)])
def test_end_of_support(caption, display, edition, build, end):
    assert windows.eol(caption, display, edition, build) == (date.fromisoformat(end) if end else None)
    r = results(os={"caption": caption, "displayVersion": display, "edition": edition, "build": build})["WIN-013"]
    assert r.status == ("info" if end is None else "fail" if end < "2026-12-22" else "warn" if end < "2027-04-21" else "pass")
    assert "None" not in r.detail and (end or "unknown") in r.detail


def test_the_end_of_support_is_announced():
    server = {"caption": "Microsoft Windows Server 2016 Standard", "edition": "ServerStandard", "build": "14393"}
    for today, status in ((date(2026, 9, 1), "pass"), (date(2026, 12, 22), "warn"), (date(2027, 1, 12), "warn"), (date(2027, 1, 13), "fail")):
        assert results(today, os=server)["WIN-013"].status == status, today
    assert "21 days" in results(os=server)["WIN-013"].detail


def test_answers_that_did_not_come():
    needs = {"WIN-003": {"firewall": []}, "WIN-004": {"rdp": None}, "WIN-006": {"uac": None}, "WIN-008": {"users": 0}, "WIN-009": {"users": None}, "WIN-011": {"rebootPending": None}}
    good = results()
    for cid, change in needs.items():
        assert good[cid].status == "pass" and results(**change)[cid].status == "na", cid
    kv = dict(windows.to_facts({"os": {}})["inventory"]["sections"][1]["items"])
    assert [kv[k] for k in ("RDP", "SMBv1", "UAC")] == ["unknown"] * 3 and kv["Firewall"] == "unknown (service: unknown)"
    assert results(firewall=REPORT["firewall"][:2])["WIN-003"].status == "na"
    assert results(firewall=[{"name": "Public", "enabled": False}])["WIN-003"].status == "fail"  # what was found counts
    assert results(firewallService="Stopped")["WIN-003"].status == "fail" and results(firewallService="Stopped", firewall=[])["WIN-003"].status == "fail"


def test_updates_with_a_severity_are_security_updates():
    for severity, status in (("Low", "fail"), ("Moderate", "fail"), ("Unspecified", "pass"), (None, "pass")):
        assert results(pending=[{"title": "x", "severity": severity, "security": False}])["WIN-010"].status == status, severity


# --------------------------------------------------------------------------- logons


def line(text, minutes=10):
    return f"{datetime.now(timezone.utc) - timedelta(minutes=minutes):%Y-%m-%dT%H:%M:%S}.1234567Z sshd: {text}"


def scan(monkeypatch, **report):
    data = {**REPORT, "ssh_client": "198.51.100.1 50000 22", "now": 1798000000, **report}
    scan_helpers.connect(monkeypatch, scan_helpers.Server(json.dumps(data)))
    sent = scan_helpers.notes(monkeypatch, shield)
    hid = scan_helpers.add_host("win", kind="windows", username="Administrator")
    asyncio.run(engine.scan_host(hid))
    with session_scope() as db:
        events = {(e.ip, e.kind): e.count for e in db.query(ThreatEvent).filter(ThreatEvent.host_id == hid)}
        finding = db.query(Finding).filter(Finding.host_id == hid, Finding.check_id == "WIN-015").first()
        host = db.get(Host, hid)
        return host, events, sent, finding and (finding.detail, finding.evidence)


def test_password_guessing_over_ssh_reaches_the_shield(monkeypatch):
    guesses = [line(f"Failed password for invalid user u{i} from 203.0.113.44 port {i} ssh2") for i in range(1, 41)]
    host, events, sent, finding = scan(monkeypatch, ssh=guesses, sshFailures=40, failedNoAddress=40, failedLogons=[{"ip": "203.0.113.45", "count": 3}])
    assert host.status == "online" and events == {("203.0.113.44", "ssh_invalid_user"): 40, ("203.0.113.45", "win_logon_failed"): 3}
    assert len(sent) == 1 and "203.0.113.44 crossed the block threshold" in sent[0][2]
    assert finding == ("43 failed logons since the last scan, 40 of them over SSH.", "203.0.113.45 (3), 203.0.113.44 (SSH, 40)")


def test_logins_over_ssh_are_reported_but_not_novashields_own(monkeypatch):
    own = line("Accepted publickey for Administrator from 198.51.100.1 port 50000 ssh2: ED25519 SHA256:abc", 0)
    assert scan(monkeypatch, ssh=[own])[1:3] == ({}, [])
    stranger = line("Accepted password for administrator from 203.0.113.46 port 50001 ssh2")
    _, _, sent, _ = scan(monkeypatch, ssh=[own, stranger])
    assert [(kind, severity) for kind, severity, _ in sent] == [("login", "medium")]
    guesses = [line(f"Failed password for administrator from 203.0.113.47 port {i} ssh2", 20) for i in range(1, 7)]
    _, _, sent, _ = scan(monkeypatch, ssh=[own, stranger.replace(".46", ".47"), *guesses])
    assert [(kind, severity) for kind, severity, _ in sent] == [("login", "critical")]

