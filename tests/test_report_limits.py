# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""How much of one server's report is read, and that nobody waits while it is evaluated."""
import asyncio
import threading
import time
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy.exc import OperationalError

from novashield import engine, realtime, shield
from novashield.db import session_scope
from novashield.models import AuditLog, HealthSample, Host, Scan, Setting, ThreatEvent, ThreatIP, utcnow
from novashield.scanner import checks, parse
from novashield.settings_store import set_settings

SETTINGS = {"shield_mode": "protect", "shield_threshold": 20, "shield_score_decay_hours": 24, "shield_ban_hours": [24],
            "shield_ipv6_prefix": 64, "shield_allowlist": [], "shield_protect_private": True, "shield_allowlist_admin_ips": False,
            "shield_single_host_block_limit": 0}


@pytest.fixture()
def host(monkeypatch):
    monkeypatch.setattr(shield, "notify", lambda *a, **k: None)
    monkeypatch.setattr("novashield.realtime.broadcast_block", lambda *a, **k: None)
    with session_scope() as db:
        db.query(ThreatEvent).delete()
        db.query(ThreatIP).delete()
        db.merge(Setting(key="shield_mode", value="protect"))
        h = Host(name=f"report-{time.time_ns()}", address="192.0.2.61", kind="linux", options={"access": {"mode": "agent", "tier": "monitor"}})
        db.add(h)
        db.flush()
        hid = h.id
    yield hid
    with session_scope() as db:
        db.delete(db.get(Host, hid))
        db.query(ThreatEvent).delete()
        db.query(ThreatIP).delete()
        db.delete(db.get(Setting, "shield_mode"))


def source(i: int) -> str:
    return f"2001:db8:{i:x}::7"


def web(ip: str, path: str = "/.env", status: int = 404) -> str:
    return f'{ip} - - [{utcnow():%d/%b/%Y:%H:%M:%S} +0000] "GET {path} HTTP/1.1" {status} 1 "-" "x"'


def ssh(ip: str) -> str:
    return f"{utcnow():%Y-%m-%dT%H:%M:%S}+00:00 web sshd[7]: Failed password for root from {ip} port 4711 ssh2"


def output(web_lines=(), ssh_lines=(), **sections) -> str:
    text = "@@NS:meta\nhostname=a\n@@NS:ssh_log\n" + "".join(f"{l}\n" for l in ssh_lines) + "@@NS:web_log\n" + "".join(f"{l}\n" for l in web_lines)
    return text + "".join(f"@@NS:{k}\n{v}\n" for k, v in sections.items())


def test_a_long_report_blocks_neither_the_event_loop_nor_other_writers(host, monkeypatch):
    monkeypatch.setattr(shield, "MAX_SOURCES", 1000, raising=False)
    lines = [web(source(i)) for i in range(3000)]
    lines[1500:1500] = [web("198.51.100.77", "/?id=1+union+select+1")] * 5
    report = output(lines, [ssh("198.51.100.78")] * 25)

    async def run():
        gaps, failed, done = [], 0, asyncio.Event()

        async def beat():
            last = time.monotonic()
            while not done.is_set():
                await asyncio.sleep(0.02)
                gaps.append(time.monotonic() - last)
                last = time.monotonic()

        async def write():
            nonlocal failed
            while not done.is_set():
                try:
                    with session_scope() as db:
                        db.add(AuditLog(actor="test", action="tick", target="", detail=""))
                except OperationalError:
                    failed += 1
                await asyncio.sleep(0.05)
        tasks = [asyncio.create_task(beat()), asyncio.create_task(write())]
        await asyncio.sleep(0.1)
        await engine.probe_host(host, pushed=report)
        done.set()
        await asyncio.gather(*tasks)
        return max(gaps), failed
    gap, failed = asyncio.run(run())
    assert gap < 1.5 and failed == 0
    with session_scope() as db:
        assert {t.ip for t in db.query(ThreatIP).filter(ThreatIP.status == "blocked")} == {"198.51.100.77", "198.51.100.78"}
        assert db.query(ThreatIP).count() == 1001  # 1,000 of the web log and the one of the SSH log
        assert "2,001 source addresses left out" in db.get(Host, host).status_detail  # visible on the server's page
    asyncio.run(engine.probe_host(host, pushed=report))  # the same lines again count for nothing, and the note is gone
    with session_scope() as db:
        assert db.query(ThreatIP).filter(ThreatIP.ip == "198.51.100.77").one().events_total == 5
        assert db.get(Host, host).status_detail == ""


def test_too_many_lines_keep_the_newest(host, monkeypatch):
    monkeypatch.setitem(shield.MAX_LINES, "web", 50)
    res = shield.IngestResult()
    lines = [web(source(i)) for i in range(80)]
    assert shield.newest_lines("web", lines, res) == lines[-50:] and res.lines == 30 and "30 log lines" in res.note()
    assert shield.newest_lines("ssh", ["x" * 10000], res) == ["x" * 4096] and res.lines == 30
    assert shield.IngestResult().note() == ""


def test_lines_end_at_a_line_feed_only():
    assert shield.split_lines("a\u2028b\r\nc\x85d\x0ce\n\nf\n") == ["a\u2028b", "c\x85d\x0ce", "", "f"]
    assert shield.split_lines("") == []
    assert len(shield.clip_line("web", "x" * 99999)) == 32 * 1024 and len(shield.clip_line("web", "{" * 299999)) == 256 * 1024


def test_addresses_of_one_ipv6_network_share_their_rows(host):
    now = utcnow()
    events = [shield.LogEvent(now, f"2001:db8:5:1::{i:x}", "ssh_failed", "x") for i in range(1, 301)]
    with session_scope() as db:
        res = shield.ingest(db, db.get(Host, host), events, SETTINGS, now)
        assert res.touched == {"2001:db8:5:1::"} and res.attack_events == 300
        t = db.query(ThreatIP).one()
        assert (t.prefix_len, t.events_total, t.kinds) == (64, 300, {"ssh_failed": 300})
        rows = db.query(ThreatEvent).all()
        assert len(rows) == shield.ROWS_PER_NETWORK + 1 and sum(r.count for r in rows) == 300


@pytest.fixture()
def places(monkeypatch):
    """Few places for new sources; report(events) and stored() work on them."""
    def clear():
        shield._named.clear()
        shield._event_rows.clear()
    monkeypatch.setattr(shield, "NEW_SOURCES_HOUR", 40)
    monkeypatch.setattr(shield, "NEW_PER_NETWORK", 15)
    clear()
    yield
    clear()


def deliver(host, *events):
    now = utcnow()
    with session_scope() as db:
        return shield.ingest(db, db.get(Host, host), [shield.LogEvent(now, ip, kind) for ip, kind in events], SETTINGS, now)


def scores():
    with session_scope() as db:
        return {t.ip: t.score for t in db.query(ThreatIP)}


def test_a_flood_of_new_sources_does_not_hide_who_goes_on(host, places):
    res = deliver(host, *((f"2001:db8:7:{i:x}::1", "web_exploit") for i in range(60)))
    assert (res.waiting, res.skipped, len(scores())) == (45, 0, 15)  # one IPv6 /48 gets a part only
    assert "45 of the last ones, most of them from 2001:db8:7::/48, are only remembered" in res.note()
    deliver(host, *((source(i), "web_exploit") for i in range(256, 356)))
    assert len(scores()) == 40
    deliver(host, ("198.51.100.90", "web_exploit"), ("198.51.100.91", "ssh_failed"))  # logins have their own count
    assert "198.51.100.90" not in scores() and scores()["198.51.100.91"] == 1
    for _ in range(3):
        deliver(host, ("198.51.100.90", "web_exploit"))
    assert scores()["198.51.100.90"] == 20  # nothing of it is lost
    with session_scope() as db:
        assert db.query(ThreatIP).filter(ThreatIP.ip == "198.51.100.90").one().events_total == 4
        assert sum(e.count for e in db.query(ThreatEvent).filter(ThreatEvent.ip == "198.51.100.90")) == 4
    known = shield.threat_key(source(256))[0]
    deliver(host, (known, "web_exploit"))  # known sources always count
    assert scores()[known] == 10


def test_a_strong_source_of_a_crowded_network_is_recorded(host, places):
    deliver(host, *((f"2001:db8:7:{i:x}::1", "web_exploit") for i in range(60)))
    deliver(host, *[(f"2001:db8:7:{i:x}::1", "web_injection") for i in range(100, 120) for _ in range(2)])
    assert sum(1 for s in scores().values() if s == 20) == 15  # those at the threshold have their own places
    deliver(host, *[("2001:db8:7:ffff::1", "web_injection")] * 50)
    assert scores()["2001:db8:7:ffff::"] == 500  # and so have those far above it
    deliver(host, *[("2001:db8:7:fffe::1", "ssh_failed")] * 3)
    assert scores()["2001:db8:7:fffe::"] == 3


def test_what_is_remembered_has_a_limit_and_keeps_the_strongest_and_the_newest(places, monkeypatch):
    monkeypatch.setattr(shield, "MAX_REMEMBERED", 100)
    now = 3600.0 * 5000

    def name(key, points=1.0, at=now):
        return shield._new_source(77, key, True, points, 1, 20, at)
    for i in range(40):
        assert name(f"198.51.100.{i}") == (1.0, 1)
    assert name("203.0.113.1", 8.0) is None and name("203.0.113.2") is None
    for i in range(300):
        assert name(f"192.0.2.{i}") is None
    kept = shield._named[77]["waiting"][True]
    assert len(kept) <= 100 and kept["203.0.113.1"] == (8.0, 1) and "192.0.2.299" in kept and "203.0.113.2" not in kept
    assert name("203.0.113.1", 12.0) == (20.0, 2)
    assert name("203.0.113.3", 9.0) is None
    for i in range(40):
        name(f"198.51.100.{i}", at=now + 3600)  # the next hour: new places, and half of the points are still known
    assert shield._named[77]["waiting"][True]["203.0.113.3"] == (4.5, 1)
    assert name("203.0.113.3", 1.0, now + 7300) == (3.25, 2)


def test_a_login_after_many_failures_is_noticed_even_when_they_were_only_remembered(host, places, monkeypatch):
    sent = []
    monkeypatch.setattr(shield, "notify", lambda event, sev, title, msg="", **k: sent.append((sev, title, msg)))
    deliver(host, *((source(i), "ssh_failed") for i in range(256, 356)))
    for _ in range(6):
        deliver(host, ("2001:db8:9:9::1", "ssh_failed"))
    assert "2001:db8:9:9::" not in scores()
    deliver(host, ("2001:db8:9:9::2", "ssh_login"))
    assert [(sev, "after 6 failed attempts" in msg) for sev, _, msg in sent] == [("critical", True)]
    sent.clear()
    monkeypatch.setattr(shield, "MAX_SOURCES", 5)  # in a long report too, whoever got in is looked at first
    deliver(host, *[(source(i), "ssh_failed") for i in range(500, 520) for _ in range(9)], *[("198.51.100.92", "ssh_failed")] * 6, ("198.51.100.92", "ssh_login"))
    assert [(sev, "after 6 failed attempts" in msg) for sev, _, msg in sent] == [("critical", True)]


def test_event_rows_have_a_limit_per_hour_and_nothing_is_lost(host, monkeypatch):
    monkeypatch.setattr(shield, "EVENT_ROWS_HOUR", 10)
    shield._event_rows.clear()

    def rows():
        with session_scope() as db:
            return db.query(ThreatEvent).count(), sum(e.count for e in db.query(ThreatEvent)), sum(t.events_total for t in db.query(ThreatIP))
    for _ in range(12):
        deliver(host, ("203.0.113.1", "ssh_failed"))
    assert rows() == (10, 12, 12)  # then a source gets one row per kind and hour
    for _ in range(3):
        res = deliver(host, ("203.0.113.1", "ssh_failed"), ("2001:db8:9:9::1", "ssh_preauth"), ("2001:db8:9:9::2", "ssh_preauth"))
    assert rows() == (11, 21, 21) and res.unlisted == 0
    res = deliver(host, *((f"198.51.100.{i}", "ssh_failed") for i in range(30)))
    assert rows() == (20, 30, 51) and res.unlisted == 21 and "21 of its last attack events count, but are not listed" in res.note()
    deliver(host, *[("203.0.113.9", "ssh_failed")] * 3)
    assert shield._event_rows[host]["failed"]["203.0.113.9"][0] == 3
    shield._event_rows[host]["hour"] -= 1  # the next hour
    deliver(host, ("203.0.113.1", "ssh_failed"))
    assert rows() == (21, 31, 55) and shield._event_rows[host]["failed"]["203.0.113.9"][0] == 3
    shield._event_rows[host]["hour"] -= 1
    shield._event_rows[host]["failed"]["203.0.113.9"] = (3, int(time.time() // 3600) - 24)
    deliver(host, ("203.0.113.1", "ssh_failed"))
    assert "203.0.113.9" not in shield._event_rows[host]["failed"]  # a day has passed
    monkeypatch.setattr(shield, "MAX_REMEMBERED", 6)
    cur = {"hour": 1, "failed": {}}
    for i, n in enumerate((9, 1, 1, 1, 1, 1, 1)):
        shield._without_row(cur, f"198.51.100.{i}", n)
    assert set(cur["failed"]) == {"198.51.100.0", "198.51.100.4", "198.51.100.5", "198.51.100.6"}
    shield._event_rows.clear()


def test_a_login_after_many_failures_is_noticed_whatever_else_the_server_reports(host, monkeypatch):
    sent = []
    monkeypatch.setattr(shield, "notify", lambda event, sev, title, msg="", **k: sent.append((sev, "after 7 failed attempts" in msg)))
    monkeypatch.setattr(shield, "EVENT_ROWS_HOUR", 10)
    shield._event_rows.clear()
    res = deliver(host, *((source(i), "web_exploit") for i in range(60)))
    assert res.unlisted == 40
    deliver(host, *[("198.51.100.93", "ssh_failed")] * 7)  # web requests do not take the rows of logins
    with session_scope() as db:
        assert db.query(ThreatEvent).filter(ThreatEvent.ip == "198.51.100.93").one().count == 7
    deliver(host, ("198.51.100.93", "ssh_login"))
    assert deliver(host, *((source(i), "ssh_failed") for i in range(60, 120))).unlisted == 41
    assert deliver(host, *[("198.51.100.94", "ssh_failed")] * 7).unlisted == 7  # no row left, but counted
    deliver(host, ("198.51.100.94", "ssh_login"))
    assert sent == [("critical", True)] * 2
    shield._event_rows.clear()


@pytest.fixture()
def second(host):
    with session_scope() as db:
        h = Host(name=f"second-{time.time_ns()}", address="192.0.2.62", kind="linux", options={"access": {"mode": "agent", "tier": "monitor"}})
        db.add(h)
        db.flush()
        hid = h.id
    yield hid
    with session_scope() as db:
        db.delete(db.get(Host, hid))


def test_two_servers_report_the_same_sources_at_the_same_moment(host, second):
    rounds, failed, together = 12, [], threading.Barrier(2)

    def follow(hid):
        for r in range(rounds):
            together.wait(30)
            try:
                deliver(hid, *((f"2001:db8:{r + 1:x}:{i:x}::1", "web_exploit") for i in range(20)), ("198.51.100.95", "ssh_failed"))
            except Exception as exc:  # noqa: BLE001
                failed.append(exc)
    threads = [threading.Thread(target=follow, args=(h,)) for h in (host, second)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert not failed
    with session_scope() as db:
        entries = db.query(ThreatIP).all()
        assert len(entries) == 20 * rounds + 1 and all(set(t.host_ids) == {host, second} for t in entries)
        assert sum(t.events_total for t in entries) == sum(e.count for e in db.query(ThreatEvent)) == 2 * 21 * rounds
        known = next(t for t in entries if t.ip == "198.51.100.95")  # nothing one of them added is overwritten by the other
        assert known.kinds == {"ssh_failed": 2 * rounds} and known.score == pytest.approx(2 * rounds + 10, abs=0.1)
        assert {h: p for h, (p, _) in known.shares.items()} == {str(h): pytest.approx(rounds, abs=0.1) for h in (host, second)}  # the 10 are nobody's word


def test_probes_and_scans_of_two_servers_at_the_same_moment(host, second, monkeypatch):
    monkeypatch.setattr(engine, "notify", lambda *a, **k: None)
    with session_scope() as db:
        for k in OUTSIDE:
            db.merge(Setting(key=k, value=False))
    sources = [f"198.51.100.{i}" for i in range(1, 101)]

    async def both(call):
        return await asyncio.wait_for(asyncio.gather(*(call(h) for h in (host, second))), 60)
    try:
        asyncio.run(both(lambda h: engine.probe_host(h, pushed=output(ssh_lines=[ssh(ip) for ip in sources for _ in range(8)]))))
        scans = asyncio.run(both(lambda h: engine.scan_host(h, trigger="agent", pushed=output([web(ip) for ip in sources], os_release="ID=debian"))))
        with session_scope() as db:
            assert {t.ip: t.events_total for t in db.query(ThreatIP).filter(ThreatIP.status == "blocked")} == {ip: 18 for ip in sources}
            assert [db.get(Scan, i).status for i in scans] == ["done", "done"]
            assert {s.host_id for s in db.query(HealthSample).filter(HealthSample.host_id.in_((host, second)))} == {host, second}
    finally:
        with session_scope() as db:
            db.query(Setting).filter(Setting.key.in_(OUTSIDE)).delete()


def test_a_part_that_cannot_be_stored_does_not_undo_the_others(host, monkeypatch):
    monkeypatch.setattr(shield, "SOURCES_PER_WRITE", 10)
    real, calls = shield._store_sources, []

    def busy(*a, **k):
        calls.append(1)
        if len(calls) == fail_at:
            raise OperationalError("INSERT", {}, Exception("database is locked"))
        return real(*a, **k)
    monkeypatch.setattr(shield, "_store_sources", busy)
    events = [shield.LogEvent(utcnow(), source(i), "web_exploit") for i in range(35)]
    fail_at = 3
    with session_scope() as db:
        res = shield.ingest(db, db.get(Host, host), events, SETTINGS)
    assert res.skipped == 15 and len(res.touched) == 20
    with session_scope() as db:
        assert db.query(ThreatIP).count() == 20
    calls.clear()
    fail_at = 1
    with pytest.raises(OperationalError):  # nothing stored yet: whoever sent the lines may send them again
        with session_scope() as db:
            shield.ingest(db, db.get(Host, host), events, SETTINGS)


def test_stored_facts_have_a_limit(monkeypatch):
    monkeypatch.setattr(engine, "MAX_FACTS", 3000)
    facts, _ = engine._parse_report(output(process_names="\n".join(f"process-{i}" for i in range(1000)), disks="x"))
    assert 50 < len(facts["process_names"]) < 200 and facts["meta"]["hostname"] == "a"
    assert "process names" in facts["meta"]["_warning"] and isinstance(facts["fail2ban"], (dict, list))
    facts, _ = engine._parse_report(output(process_names="bash\nsshd"))
    assert facts["process_names"] == ["bash", "sshd"] and "_warning" not in facts["meta"]
    monkeypatch.setattr(engine, "MAX_FACTS", 100_000)  # counted as it is stored: these characters take six each
    facts, _ = engine._parse_report(output(process_names="\n".join("\u00e9" * 1000 + str(i) for i in range(100))))
    assert 10 < len(facts["process_names"]) < 20
    monkeypatch.setattr(engine, "MAX_FACTS", 3000)  # a list ends with a complete entry
    facts, _ = engine._parse_report(output(health="nproc=2", disks="\n".join(f"/dev/sd{i} 1 1 1 99% /mnt/{i}" for i in range(100))))
    assert 5 < len(facts["disks"]) < 50 and all(d.keys() == facts["disks"][0].keys() and d["mount"] for d in facts["disks"])
    assert "disks" in facts["meta"]["_warning"] and checks.health_results({**facts, "health": {"nproc": 2}}, {})
    assert engine._bounded([{"a": [1, 2]}, {"a": ["x" * 100]}], [90]) == [{"a": [1, 2]}]
    deep: list = []
    for _ in range(3000):
        deep = [deep]
    assert engine._bounded({"a": deep, "b": "x" * 30000}, [10 ** 6])["b"] == "x" * engine.MAX_VALUE


def test_every_section_has_a_limit():
    image = "registry.example.org/team/app:latest"
    text = output([web("198.51.100.1", "/" + "x" * 9000)], sshd="".join(f"port {i % 60000 + 1}\n" for i in range(50000)) + "ciphers a",
                  containers=f"trivy={image}|" + "HIGH CVE-2020-1 a 1;" * 1000, process_names="x" * 9000, fail2ban="jail=sshd\nbanned=" + "192.0.2.1 " * 9000)
    began = time.monotonic()
    facts, raw = engine._parse_report("@@NS:meta\n_warning=x\n_cut=x\n" + text.partition("\n")[2])
    assert time.monotonic() - began < 5
    ports = [int(p) for p in facts["sshd"]["config"]["port"]]  # of too many lines the first and the last ones
    assert 19990 < len(ports) <= 20000 and ports[:2] == [1, 2] and ports[-1] == 50000 and facts["sshd"]["config"]["ciphers"] == "a"
    assert facts["process_names"] == ["x" * 4096] and len(facts["containers"]["trivy"][image]) == 1000 and len(facts["fail2ban"]["jails"]["sshd"]) == 9000
    assert facts["meta"]["_warning"] == ("Very long lists: only the beginning and the end of sshd was read. "
                                         "Longer than NovaShield stores: the end of process names was cut off.")
    assert facts["too_long"] == ["sshd", "process names"]
    assert len(raw["web_log"][0]) > 9000  # logs have limits of their own
    facts, raw = engine._parse_report(output(process_names="a") + "\n" * 400_000 + "b\n@@NS:sshd\nport 22\n")
    assert "process names" in facts["meta"]["_warning"] and facts["process_names"] == ["a", "b"] and facts["sshd"]["config"]["port"] == ["22"]


def container(name: str, ports: str) -> str:
    return f"ctr=docker|/{name}|{name}:1|running||0|true|bridge|||/var/run/docker.sock:/var/run/docker.sock:true;||false|0|always|2026-01-01T00:00:00Z|sha256:1|{ports}|3|2026-01-02T00:00:00Z"


def test_a_container_with_very_many_ports_is_read_completely():
    media = "".join(f"0.0.0.0:{p}->{p}/udp,:::{p}->{p}/udp," for p in range(20000, 30000)) + "127.0.0.1:8080->80/tcp,"
    facts, _ = engine._parse_report(output(sshd="port 22", containers="runtime=docker|27\n" + container("media", media) + "\n" + container("web", "0.0.0.0:443->443/tcp,:::443->443/tcp,")))
    assert "_warning" not in facts["meta"]
    first, second = facts["containers"]["containers"]
    assert first["name"] == "media" and first["privileged"] and first["exit_code"] == 3 and first["started"] == "2026-01-02T00:00:00Z"
    assert first["ports"] == ["0.0.0.0:20000-29999->20000-29999/udp", ":::20000-29999->20000-29999/udp", "127.0.0.1:8080->80/tcp"]
    assert second["ports"] == ["0.0.0.0:443->443/tcp", ":::443->443/tcp"] and len(checks._public_ports(first)) == len(checks._public_ports(second)) == 2


def test_ports_that_do_not_follow_each_other_stay_apart():
    apart = [f"0.0.0.0:{p}->{q}/tcp" for p, q in zip(range(1000, 1060, 2), range(80, 110))]
    row = [f"0.0.0.0:{p}->{p}/tcp" for p in (999, 1100, 1001, 1000)]  # in the order of the text
    assert parse.published_ports(",".join(apart[:20])) == apart[:20]
    assert parse.published_ports(",".join([*row, "80/tcp", *apart, ""])) == ["80/tcp", "0.0.0.0:999-1001->999-1001/tcp", "0.0.0.0:1100->1100/tcp", *apart]


def test_a_socket_that_many_processes_hold_is_nothing_special():
    held = ",".join(f'("apache2",pid={1200000 + i},fd=4)' for i in range(400))
    facts, _ = engine._parse_report(output(sshd="port 22", listening=f"tcp LISTEN 0 511 *:80 *:* users:({held})"))
    assert "_warning" not in facts["meta"] and [(l["port"], l["process"]) for l in facts["listening"]] == [(80, "apache2")]


OUTSIDE = ("osv_enabled", "external_scan_enabled", "exposure_check_enabled")  # what a scan asks other machines
SECTIONS = {"websites": ("samba=", "domain=", "server=nginx|"), "synology": ("ver_productversion=", "ver_buildnumber=", "info_upnpmodelname="),
            "sshd": ("maxauthtries ", "logingracetime ", "ciphers "), "firewall": ("#nft rules=1\nhook input ", "#ufw\nDefault: "),
            "updates": ("#pm=apk\na-1", "#pm=dnf\n#security\n", "#pm=apt\nInst a ["), "packages": ("#fmt=apk\na-1-r1 ", "#fmt=rpm\n"),
            "integrity": ("v=missing ", "f="), "kernel": ("version=", "running="), "containers": ("ctr=docker|", "daemon_json="), "listening": ("tcp LISTEN 0 1 ",),
            "certs": ("cert=/a|",), "health": ("loadavg=", "failed_units="), "disks": ("/dev/a 1 1 1 1% ",), "ssh_version": ("OpenSSH_",), "os_release": ("VERSION_ID=",)}


@pytest.mark.parametrize("fill", ["1", "A", "a-1-", "hook input ", " "])
def test_one_very_long_value_in_any_section_stops_nobody(host, fill, monkeypatch):
    """A scan with a megabyte in one value per section: neither the event loop nor another thread waits for it."""
    monkeypatch.setattr(engine, "notify", lambda *a, **k: None)
    monkeypatch.setattr(parse, "MAX_BYTES", 100_000_000)
    with session_scope() as db:
        for k in OUTSIDE:
            db.merge(Setting(key=k, value=False))
    text = "@@NS:meta\nhostname=a\n" + "".join(
        f"@@NS:{k}\n" + ("ID=debian\n" if k == "os_release" else "") + "".join(v + fill * (900_000 // len(fill) // len(vs)) + "\n" for v in vs)
        for k, vs in SECTIONS.items())

    async def run():
        gaps, last = [], time.monotonic()

        async def beat():
            nonlocal last
            while True:
                await asyncio.sleep(0.01)
                gaps.append(time.monotonic() - last)
                last = time.monotonic()
        t = asyncio.create_task(beat())
        try:
            return await asyncio.wait_for(engine.scan_host(host, trigger="agent", pushed=text), 60), max(*gaps, time.monotonic() - last, 0)
        finally:
            t.cancel()
    try:
        scan_id, gap = asyncio.run(run())
        assert gap < 1.5
        with session_scope() as db:
            scan = db.get(Scan, scan_id)
            assert scan.status == "done" and "websites" in scan.facts and "cut off" in db.get(Host, host).status_detail
    finally:
        with session_scope() as db:
            db.query(Setting).filter(Setting.key.in_(OUTSIDE)).delete()


def test_reports_have_a_limit_and_scans_a_lower_one(host, monkeypatch):
    from novashield.api import agent_routes

    class Request:
        async def stream(self):
            yield output().encode()

    async def nothing(*a, **k):
        return None
    monkeypatch.setattr(engine, "probe_host", nothing)
    monkeypatch.setattr(engine, "scan_host", nothing)

    async def run():
        for kind, most in (("probe", 20), ("scan", 8)):  # six scans besides those that may come at the interval
            for _ in range(most):
                await agent_routes.report(Request(), kind, host)
                await agent_routes._pushed[host]
            with pytest.raises(HTTPException) as e:
                await agent_routes.report(Request(), kind, host)
            assert e.value.status_code == 429
        assert "sends more scans than NovaShield evaluates (6 in 24 hours besides the usual ones)" in realtime.skipped_note(host)
        for _ in range(3):  # a scan somebody asked for is always evaluated, once
            realtime.request_scan(host)
            assert realtime.agent_push(host, "")["scan"] == 1 and realtime.agent_push(host, "")["scan"] == 0
            await agent_routes.report(Request(), "scan", host)
            await agent_routes._pushed[host]
            with pytest.raises(HTTPException):
                await agent_routes.report(Request(), "scan", host)

        async def scans(minutes, every, hours=24):
            """How many scans are taken from an agent that sends one so often."""
            nonlocal now
            with session_scope() as db:
                set_settings(db, {"scan_interval_minutes": minutes})
            done = 0
            for _ in range(hours * 60 // every):
                now += every * 60
                try:
                    await agent_routes.report(Request(), "scan", host)
                    await agent_routes._pushed[host]
                    done += 1
                except HTTPException as exc:
                    assert exc.status_code == 429
            return done

        now = 1e6
        monkeypatch.setattr(agent_routes, "time", SimpleNamespace(monotonic=lambda: now))
        for minutes, most in ((1440, 8), (360, 11), (120, 19), (15, 103)):  # each one is stored
            realtime.forget(host)
            assert await scans(minutes, 10) == most
        # an agent that does what it is told is never refused, also right after the interval was changed
        realtime.forget(host)
        for minutes in (60, 360, 15, 1440, 120, 30, 360):
            assert await scans(minutes, minutes, 48) == 48 * 60 // minutes
            await scans(minutes, 1, 1)  # and after an hour in which it sent far too many
        assert realtime.skipped_note(host)
        for minutes in (15, 60):  # nor when some of its scans take much longer than others
            realtime.forget(host)
            with session_scope() as db:
                set_settings(db, {"scan_interval_minutes": minutes})
            for took in (2, 14, 1, 30, 3) * 40:
                started, now = now, now + took * 60
                await agent_routes.report(Request(), "scan", host)
                await agent_routes._pushed[host]
                now = max(now, started + minutes * 60)
            assert not realtime.skipped_note(host)
    try:
        asyncio.run(run())
    finally:
        realtime._watchers.pop(host, None)
        with session_scope() as db:
            set_settings(db, {"scan_interval_minutes": 360})
