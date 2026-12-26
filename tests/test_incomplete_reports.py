# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""A report that ends in the middle is no scan: findings, alarms and the comparison with the last scan stay as they are."""
import asyncio
import time

import pytest

from novashield import engine
from novashield.db import session_scope
from novashield.models import Finding, Scan
from novashield.scanner import parse
from scan_helpers import NO_NETWORK, add_host, change, host, notes, scans
from test_collector_limits import NOTES, SECTIONS, agent, lab  # noqa: F401  (fixtures)
from test_scanner import SAMPLE

TAG = "@@NS-0011223344556677:"


def full(sudoers: str = "a" * 64, end: str = "end=notes\n", last: str = "incomplete notes") -> str:
    """The sample report as today's collector prints it."""
    text = SAMPLE.strip("\n").replace("@@NS:", TAG).replace(f"{TAG}meta\n", f"{TAG}meta\n{end}", 1)
    text += f"\n{TAG}integrity\nf={sudoers}|/etc/sudoers\nverify_done=1\n"
    if f"{TAG}proxmox" not in text:
        text += f"{TAG}proxmox\n"
    return text + "".join(f"{TAG}{s}\n" for s in last.split())


@pytest.fixture
def quiet(monkeypatch):
    real = engine.all_settings
    monkeypatch.setattr(engine, "all_settings", lambda db: {**real(db), **NO_NETWORK})
    return notes(monkeypatch)


def push(hid: int, text: str) -> None:
    asyncio.run(engine.scan_host(hid, trigger="agent", pushed=text))


def findings(hid: int) -> dict[str, str]:
    with session_scope() as db:
        last = db.query(Scan).filter(Scan.host_id == hid, Scan.status == "done").order_by(Scan.id.desc()).first()
        return {f.check_id: f.status for f in db.query(Finding).filter(Finding.scan_id == last.id)}


def test_a_scan_that_was_cut_changes_nothing(quiet):
    hid = add_host("cut", status="online", options={"access": {"mode": "agent", "tier": "monitor"}})
    text = full()
    push(hid, text)
    before, score = findings(hid), host(hid).score
    assert scans(hid) == [("done", "")] and before["ACC-001"] == "fail"
    parts = [i for i in range(len(text)) if text.startswith(TAG, i)][1:]
    for n, cut in enumerate((parts[1], parts[3], parts[len(parts) // 2] + 40, parts[-1])):
        change(hid, scan_fails=n)  # the scheduler asks for another one after each
        push(hid, text[:cut])
        assert scans(hid)[-1][0] == "failed" and "ends in the middle" in scans(hid)[-1][1]
        assert (findings(hid), host(hid).score, host(hid).status) == (before, score, "online")
    assert [(e, s) for e, s, t in quiet if "scanned" in t] == [("host_down", "medium")]  # once, after three in a row
    quiet.clear()
    push(hid, full(sudoers="b" * 64))  # what changed in the meantime is noticed
    assert findings(hid)["CHG-007"] == "warn" and [e for e, _, _ in quiet if e != "vulnerability"] == ["change"]


def test_reports_of_older_agents_count(quiet):
    """Before 0.6.2 the data of the last section was the end."""
    hid = add_host("older", status="online", options={"access": {"mode": "agent", "tier": "monitor"}})
    push(hid, full(end="", last=""))
    push(hid, full(end=""))
    assert scans(hid) == [("done", "")] * 2
    push(hid, full(end="", last="").rpartition(TAG)[0])
    push(hid, full(last=""))  # today's collector says what comes last
    assert [s for s, _ in scans(hid)[2:]] == ["failed"] * 2


def test_a_probe_that_was_cut(quiet):
    hid = add_host("cut-probe", status="online", options={"access": {"mode": "agent", "tier": "monitor"}},
                   alarm_state={"disk:/srv": {"level": "crit", "value": 99}})
    probe = (f"{TAG}meta\nend=notes\nuptime=1\n{TAG}health\nnproc=2\nloadavg=0.1 0.1 0.1\n{TAG}disks\n/dev/sda1 100 40 60 40% /\n/dev/sdb1 100 99 1 99% /srv\n"
             f"{TAG}inodes\n{TAG}processes\n{TAG}ssh_log\n{TAG}notes\n")
    asyncio.run(engine.probe_host(hid, pushed=probe[:probe.index(f"{TAG}disks")]))
    h = host(hid)
    assert "was not used" in h.status_detail and h.last_report_at is None and h.last_probe_at is None and "disk:/srv" in h.alarm_state
    change(hid, last_scan_at=engine.utcnow())
    asyncio.run(engine.probe_host(hid, pushed=probe[:probe.index(f"{TAG}notes")]))  # all about its health is there
    h = host(hid)
    assert h.status_detail == "" and h.last_report_at and "disk:/srv" in h.alarm_state and h.facts["disks_now"][1]["pct"] == 99


def test_the_collector_names_its_last_section():
    text = engine.COLLECT_SCRIPT
    assert 'echo "end=notes"' in text and text.rstrip().endswith("finish") and "sec notes; printf '%s' \"$NOTES\"; exit 0; }" in text
    assert parse.META_RE.search(full()) and "end=notes" in parse.split_sections(full())["meta"]


def test_an_agent_does_not_send_half_a_scan(agent):  # noqa: F811
    """The collector is ended by the server (memory, shutdown): what it has about the health is sent as a probe, with a note."""
    a = agent(SECTIONS + 'if [ "$NS_MODE" = scan ]; then echo "@@NS-0011223344556677:sshd"; kill -9 $$; fi\n' + NOTES,
              edit=lambda t: t.replace("PROBE_S=300", "PROBE_S=2"))
    a.start()
    got = a.wait("/report", 2)
    assert {g[2].rpartition("=")[2] for g in got} == {"probe"}
    for g in got[:2]:
        parse.check_end(a.body(g[0]), "probe")
        facts, _ = parse.parse_all(a.body(g[0]))
        assert "the scan was stopped by this server (at: sshd)" in facts["meta"]["_warning"]
    assert (a.lab.root / "spool/scan.again").exists()


def test_an_agent_sends_nothing_of_a_report_without_health_data(agent):  # noqa: F811
    a = agent("echo '@@NS-0011223344556677:meta'\necho x=1\nexit 3\n", edit=lambda t: t.replace("PROBE_S=300", "PROBE_S=1"))
    a.start()
    end = time.time() + 30
    while time.time() < end and len(a.requests("/stream")) < 5:
        time.sleep(0.2)
    assert len(a.requests("/stream")) >= 5 and not a.requests("/report")


def test_an_agent_sends_a_complete_scan_as_one(agent):  # noqa: F811
    a = agent(SECTIONS + NOTES)
    a.start()
    got = a.wait("/report")
    parse.check_end(a.body(got[0][0]), "scan")
    assert got[0][2].endswith("mode=scan") and parse.parse_all(a.body(got[0][0]))[0]["meta"].get("_warning", "") == ""
