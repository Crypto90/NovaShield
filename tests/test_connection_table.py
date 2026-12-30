# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The connection tracking table of the kernel: how full it is, live and in a scan, and the alarm before it turns visitors away."""
import shutil
import subprocess
from datetime import timedelta
from pathlib import Path

import pytest

from novashield import alarms, realtime
from novashield.db import session_scope
from novashield.models import Host, utcnow
from novashield.scanner import checks, parse
from novashield.settings_store import DEFAULTS
from test_account_alerts import AT, _told
from test_live_stream_limits import host  # noqa: F401

SCANNER = Path(__file__).parent.parent / "novashield" / "scanner"
SHELLS = [s for s in ("dash", "bash", "busybox") if shutil.which(s)] or ["sh"]
DISK = "|/dev/sda1 50% /"


@pytest.mark.parametrize("text,table", [
    ("48000/65536", {"count": 48000, "max": 65536, "pct": 73.2}), ("0/262144", {"count": 0, "max": 262144, "pct": 0.0}),
    ("70000/65536", {"count": 70000, "max": 65536, "pct": 100.0}), ("5/0", None), ("/65536", None), ("5/", None), ("", None), (None, None),
    ("-1/65536", None), ("nan/inf", None), ("9" * 400 + "/65536", None), ("1/2/3", None),
])
def test_only_a_measured_table_with_a_limit_counts(text, table):
    assert parse.conntrack(text) == table
    assert parse.parse_health(["nproc=1"] if text is None else ["nproc=1", f"conntrack={text}"]).get("conntrack") == table


def test_the_live_stream_with_and_without_it():
    s = realtime.parse_metrics("M 1 0.10 2 5.0 40.0 0.0|conntrack 32768/65536" + DISK)
    assert s.conntrack["pct"] == 50.0 and [d["mount"] for d in s.disks] == ["/"] and s.disk_pct == 50
    for line in ("M 1 0.10 2 5.0 40.0 0.0" + DISK, "M 1 0.10 2 5.0 40.0 0.0|conntrack x/y" + DISK, f"M 1 0.10 2 5.0 40.0 0.0{DISK}|conntrack 65536/65536"):
        s = realtime.parse_metrics(line)  # an older gate, nonsense, and the name of a mount
        assert s.conntrack is None and [d["mount"] for d in s.disks] == ["/"]
    assert realtime.parse_metrics("M 1 0.10 2 5.0 40.0 0.0|conntrack 1/4").conntrack["pct"] == 25.0


def _table(tmp_path, count, most):
    d = tmp_path / "netfilter"
    d.mkdir()
    for name, v in (("count", count), ("max", most)):
        if v is not None:
            (d / f"nf_conntrack_{name}").write_text(f"{v}\n")
    return d


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("count,most,pct", [(49152, 65536, 75.0), (None, None, None), (None, 65536, None), (5, 0, None)])
def test_what_a_server_sends(tmp_path, shell, count, most, pct):
    sh, table = [shell, *(["sh"] if shell == "busybox" else [])], _table(tmp_path, count, most)
    text = (SCANNER / "watch.sh").read_text()
    text = text[text.index("metrics() {"):text.index("metrics &")].replace("/proc/sys/net/netfilter", str(table))
    for name, content in (("stat", "cpu  10 0 10 80 0 0 0 0 0 0\n"), ("meminfo", "MemTotal: 1000 kB\nMemAvailable: 600 kB\n"), ("loadavg", "0.10 0.20 0.30 1/99 4711\n")):
        (tmp_path / name).write_text(content)
        text = text.replace(f"/proc/{name}", str(tmp_path / name))
    (tmp_path / "t.sh").write_text("lim() { shift; \"$@\"; }\ndf() { printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\\n/dev/sda1 100 50 50 50%% /\\n'; }\n"
                                   f"sleep() {{ exit 0; }}\n{text}\nmetrics\n")
    r = subprocess.run([*sh, str(tmp_path / "t.sh")], capture_output=True, text=True, timeout=30)
    assert r.stderr == "" and ("|conntrack" in r.stdout) == (count is not None), r
    s = realtime.parse_metrics(r.stdout.strip())
    assert (s.conntrack and s.conntrack["pct"]) == pct and (s.mem_pct, s.disk_pct) == (40.0, 50)
    line = next(x for x in (SCANNER / "collect.sh").read_text().splitlines() if 'echo "conntrack=' in x).replace("/proc/sys/net/netfilter", str(table))
    r = subprocess.run([*sh, "-c", line], capture_output=True, text=True, timeout=30)
    assert ((t := parse.parse_health(r.stdout.splitlines()).get("conntrack")) and t["pct"]) == pct and r.stderr == ""


def _host(name, **kw):
    with session_scope() as db:
        h = Host(name=name, address="192.0.2.77", last_scan_at=utcnow(), **kw)
        db.add(h)
        db.flush()
        return h.id


def _follow(monkeypatch, name, fill, minutes, every_s=10, probe=False):
    """The messages (minute, severity, title, text) while the table is ``fill(minute)`` percent full."""
    said, start, hid = [], utcnow(), _host(name)
    monkeypatch.setattr(alarms, "notify", lambda ev, sev, title, text="", **k: said.append((at / 60, sev, title, text, k["dedup_key"])))
    with session_scope() as db:
        h = db.get(Host, hid)
        for at in range(0, minutes * 60, every_s):
            table = parse.conntrack(f"{round(fill(at / 60) * 655.36)}/65536")
            facts = {"health": {"nproc": 1, "conntrack": table}} if probe else {"disks": [], "conntrack": table}
            alarms.evaluate(db, h, facts, DEFAULTS, now=start + timedelta(seconds=at), samples=[], parts=alarms.PROBE_PARTS_WITH_STREAM if probe else alarms.LIVE_PARTS)
        assert not h.alarm_state.get("conntrack")
    return said


def test_a_wave_is_told_before_the_table_is_full_and_once_when_it_is_over(monkeypatch):
    said = _follow(monkeypatch, "wave", lambda m: min(100, 5 + 25 * (m - 5)) if 5 <= m < 12 else 5, 40)
    assert [(s[1], s[2].split(" on ")[0].split(" 7")[0].split(" 9")[0].split(" (")[0]) for s in said] == [
        ("medium", "Warning: Connection tracking table"), ("high", "CRITICAL: Connection tracking table"), ("low", "Recovered: Connection tracking table")]
    assert 7.5 < said[0][0] < 8.5 and said[1][0] < 8.8 < 9 and 22 <= said[2][0] < 22.5  # full at 8.8; ten quiet minutes
    assert "of 65,536 connections" in said[0][3] and "Kernel & network hardening (sysctl)" in said[0][3] and [s[4].rpartition(":")[2] for s in said] == ["warn", "crit", "ok"]


def test_waves_that_come_and_go_are_one_alarm(monkeypatch):
    said = _follow(monkeypatch, "waves", lambda m: 80 if m < 60 and m % 8 < 2 else 20, 90)
    assert [s[1] for s in said] == ["medium", "low"] and 65 < said[1][0] < 70


def test_probes_warn_as_well(monkeypatch):
    said = _follow(monkeypatch, "probed", lambda m: 92 if 10 <= m < 20 else 3, 60, every_s=300, probe=True)
    assert [(s[0], s[1]) for s in said] == [(10, "high"), (30, "low")]


def test_an_ordinary_day_and_a_server_without_the_table_say_nothing(monkeypatch):
    assert _follow(monkeypatch, "ordinary", lambda m: 70 if m % 20 < 5 else 10, 60) == []
    hid = _host("no-table", alarm_state={"conntrack": {"level": "warn", "since": "2026-01-01T00:00:00Z", "value": 80.0, "title": "x", "unit": ""}})
    with session_scope() as db:
        h = db.get(Host, hid)
        alarms.evaluate(db, h, {"disks": [], "conntrack": None}, DEFAULTS, samples=[], parts=alarms.LIVE_PARTS)
        assert "conntrack" in h.alarm_state  # the stream of an older gate knows nothing about it
        assert alarms.evaluate(db, h, {"health": {"nproc": 1}}, DEFAULTS, samples=[], parts=alarms.PROBE_PARTS_WITH_STREAM) == [] and "conntrack" not in h.alarm_state


def test_the_stream_raises_the_alarm_and_the_page_shows_the_value(monkeypatch):
    said = []
    monkeypatch.setattr(alarms, "notify", lambda ev, sev, title, *a, **k: said.append(title))
    w = realtime.Watcher(_host("table-live"))
    w._metrics("M 1 0.10 1 5.0 40.0 0.0" + DISK)
    w._metrics("M 1 0.10 1 5.0 40.0 0.0|conntrack 60000/65536" + DISK)
    assert said == ["CRITICAL: Connection tracking table 91.6% full on table-live"] and [p["conntrack"] for p in w.live()["points"]] == [None, 91.6]


def test_the_message_about_a_full_table_says_what_helps(host, monkeypatch):  # noqa: F811
    got = _told(host, monkeypatch, f"S {AT}kernel: nf_conntrack: nf_conntrack: table full, dropping packet", f"S {AT}kernel: Out of memory: Killed process 77 (mysqld)")
    assert [g[1] for g in got] == ["Connection tracking table full (possible DDoS)", "OOM killer terminated mysqld"]
    assert got[0][2].startswith(alarms.CONNTRACK_HELP) and "table full, dropping packet" in got[0][2] and alarms.CONNTRACK_HELP not in got[1][2]


@pytest.mark.parametrize("mem,most,status", [(1945, 65536, "warn"), (1945, 262144, "pass"), (1945, 1048576, "pass"), (980, 65536, "warn"), (980, 131072, "pass"), (480, 65536, "pass"),
                                             (240, 8192, "warn"), (15900, 262144, "pass"), (None, 65536, None)])
def test_the_scan_names_a_table_that_is_too_small_for_the_memory(mem, most, status):
    facts = {"sysctl": {"net.ipv4.tcp_syncookies": "1"}, "health": {"mem_total_mb": mem, "conntrack": parse.conntrack(f"100/{most}")}}
    found = [r for r in checks.sysctl_hardening(checks.Context("linux", facts)) if r.check_id == "KRN-006"]
    assert [r.status for r in found] == ([status] if status else []) and all((r.playbook == "sysctl_hardening") == (status == "warn") for r in found)
    assert not [r for r in checks.sysctl_hardening(checks.Context("linux", {"sysctl": facts["sysctl"]})) if r.check_id == "KRN-006"]


def test_no_table_takes_much_of_the_memory():
    assert all(checks.conntrack_size(mb) * 400 <= 0.06 * mb * 2**20 for mb in (225, 450, 900, 1800, 4000, 64000)) and checks.conntrack_size(100) == 16384
