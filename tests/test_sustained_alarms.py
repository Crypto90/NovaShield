# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Resource alarms go by what was measured, however far apart the measurements are: every 10 seconds, at every probe or with every scan.
Without enough of them an alarm stays what it is."""
import math
import shutil
import subprocess
from collections import deque
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from novashield import alarms, realtime
from novashield.db import session_scope
from novashield.models import HealthSample, Host, utcnow
from novashield.settings_store import DEFAULTS
from scan_helpers import add_host, change, host, notes

HIGH = {"cpu_pct": 99.5, "mem_pct": 99.5, "swap_pct": 99.5, "load1": 50.0}
LOW = {"cpu_pct": 5.0, "mem_pct": 40.0, "swap_pct": 0.0, "load1": 0.1}


def run(hid: int, values: list[dict], every_s: float, **settings) -> list[int]:
    """One probe after the other, the last one now. Returns the number of active alarms after each."""
    start, active = utcnow() - timedelta(seconds=every_s * (len(values) - 1)), []
    with session_scope() as db:
        h = db.get(Host, hid)
        for i, v in enumerate(values):
            now = start + timedelta(seconds=every_s * i)
            db.add(HealthSample(host_id=hid, online=True, ts=now, cpu_count=1, disk_pct=10, **v))
            db.flush()
            active.append(len(alarms.evaluate(db, h, {"disks": [{"mount": "/", "pct": 10}]}, {**DEFAULTS, **settings}, now=now)))
    return active


@pytest.mark.parametrize("every_s,settings", [(60, {}), (240, {}), (300, {}), (305, {}), (330, {}), (345, {}), (600, {"probe_interval_minutes": 10}),
                                              (910, {"probe_interval_minutes": 15}), (3610, {"probe_interval_minutes": 60})])
def test_probes_raise_and_end_every_alarm_once(monkeypatch, every_s, settings):
    sent = notes(monkeypatch, alarms)
    hid = add_host("probed")
    n, after = max(4, int(3 * 3600 / every_s)), max(3, int(900 / every_s))
    active = run(hid, [LOW] * 3 + [HIGH] * n + [LOW] * after, every_s, **settings)
    assert active[3] == 0 and active[2 + n] == 4 and active[-1] == 0  # one high value is no alarm
    first, over = active.index(4), 3 + n + active[3 + n:].index(0)
    assert (first - 3) * every_s <= max(every_s, 700) and (over - 3 - n) * every_s <= 700
    kinds = [t.split(":")[0] for _, _, t in sent]
    assert (kinds.count("CRITICAL"), kinds.count("Recovered")) == (4, 4) and kinds.count("Warning") <= 4 and set(kinds[-4:]) == {"Recovered"}


def test_a_scan_between_two_probes_changes_nothing(monkeypatch):
    sent = notes(monkeypatch, alarms)
    hid = add_host("mixed")
    run(hid, [HIGH] * 6, 310)
    n = len(sent)
    now = utcnow()
    with session_scope() as db:
        h = db.get(Host, hid)
        for s in (30, 340, 650, 670, 960):
            at = now + timedelta(seconds=s)
            db.add(HealthSample(host_id=hid, online=True, ts=at, cpu_count=1, **HIGH))
            db.flush()
            assert len(alarms.evaluate(db, h, {}, DEFAULTS, now=at)) == 4
    assert len(sent) == n


def test_a_gap_is_not_sustained(monkeypatch):
    sent = notes(monkeypatch, alarms)
    hid = add_host("away")
    now = utcnow()
    with session_scope() as db:
        h = db.get(Host, hid)
        for minutes in (45, 0):
            db.add(HealthSample(host_id=hid, online=True, ts=now - timedelta(minutes=minutes), cpu_count=1, **HIGH))
        db.flush()
        assert alarms.evaluate(db, h, {}, DEFAULTS, now=now) == [] and sent == []


def test_windows_goes_by_two_scans_in_a_row(monkeypatch):
    sent = notes(monkeypatch, alarms)
    hid = add_host("win", kind="windows")
    assert run(hid, [LOW, HIGH, HIGH, HIGH, LOW], 6 * 3600) == [0, 0, 4, 4, 0]
    assert len(sent) == 8


def _line(mem: float, disks: str = "|/dev/sda1 50% /") -> str:
    return f"M 1 0.10 2 5.0 {mem} 0.0{disks}"


def _streamed(w: realtime.Watcher, values: list[float], every_s: float = 10) -> None:
    for v in values:
        for s in w.metrics:
            s.ts -= timedelta(seconds=every_s)
        w._metrics(_line(v))


def test_a_new_stream_neither_ends_nor_repeats_an_alarm(monkeypatch):
    sent = notes(monkeypatch, alarms)
    hid = add_host("streamed", last_scan_at=utcnow(), alarm_state={"mem": {"level": "crit", "since": "2026-01-01T00:00:00Z", "value": 99.1, "title": "Memory", "unit": "%"}})
    w = realtime.Watcher(hid)
    _streamed(w, [99.2] * 30)
    assert host(hid).alarm_state["mem"]["level"] == "crit" and sent == []
    _streamed(w, [96.9] + [99.2] * 60)  # one value a little lower
    assert host(hid).alarm_state["mem"]["level"] == "crit" and sent == []
    _streamed(w, [40.0] * 30)
    assert "mem" in host(hid).alarm_state and sent == []  # not long enough to say that it is over
    _streamed(w, [40.0] * 40)
    assert "mem" not in host(hid).alarm_state and len(sent) == 1 and sent[0][2].startswith("Recovered: Memory")


def test_a_stream_after_a_restart_ends_an_alarm_when_the_values_are_fine(monkeypatch):
    sent = notes(monkeypatch, alarms)
    hid = add_host("fine-again", last_scan_at=utcnow(), alarm_state={"mem": {"level": "warn", "since": "2026-01-01T00:00:00Z"}})
    w = realtime.Watcher(hid)
    _streamed(w, [40.0] * 20)
    assert "mem" in host(hid).alarm_state
    _streamed(w, [40.0] * 20)
    assert "mem" not in host(hid).alarm_state and len(sent) == 1


def follow(monkeypatch, name: str, cpu, hours: float, every_s: float = 10, live: bool = True) -> list[tuple[float, str]]:
    """The messages (hour, title) of a server whose CPU is ``cpu(second)`` percent busy, one process per core. Its load follows as the
    kernel counts it."""
    said, at, load, stream = [], 0.0, 0.0, deque(maxlen=realtime.LIVE_SAMPLES)
    monkeypatch.setattr(alarms, "notify", lambda event, sev, title, *a, **k: said.append((round(at / 3600, 1), title.split(" on ")[0])))
    hid, start = add_host(name, last_scan_at=utcnow()), utcnow()
    with session_scope() as db:
        h = db.get(Host, hid)
        for step in range(int(hours * 720)):
            load += (cpu(step * 5) / 100 - load) * (1 - math.exp(-5 / 60))
            if step * 5 < at:
                continue
            now = start + timedelta(seconds=step * 5)
            values = {"ts": now, "cpu_pct": cpu(step * 5), "mem_pct": 40.0, "swap_pct": 0.0, "load1": round(4 * load, 2), "cpu_count": 4}
            if live:
                stream.append(SimpleNamespace(**values))
            else:
                db.add(HealthSample(host_id=hid, online=True, **values))
                db.flush()
            alarms.evaluate(db, h, {}, DEFAULTS, now=now, samples=list(stream) if live else None, parts=alarms.LIVE_PARTS)
            at += every_s
    return said


@pytest.mark.parametrize("peak,length,every", [(100, 0, 300), (100, 20, 300), (100, 55, 300), (92, 10, 540), (97, 90, 600)])
def test_short_peaks_neither_raise_nor_keep_an_alarm(monkeypatch, peak, length, every):
    def cpu(s):
        return 100.0 if 3600 <= s < 4200 or 3 * 3600 <= s < 4 * 3600 else peak if s % every < length else 8.0
    said = follow(monkeypatch, "peaks", cpu, 5)
    assert [t for _, t in said] == ["CRITICAL: CPU 100%", "Recovered: CPU"] * 2  # each of the two overloads, and its end
    assert [h for h, _ in said][::2] == [1.0, 3.0] and said[1][0] <= 1.4 and said[3][0] <= 4.2


@pytest.mark.parametrize("length", [2.1, 3, 5])
def test_an_alarm_does_not_end_as_soon_as_the_value_is_lower(monkeypatch, length):
    """What is long enough to raise it is no short peak a minute later."""
    said = follow(monkeypatch, "just-long-enough", lambda s: 100.0 if s % 600 < length * 60 else 8.0, 3)
    assert [t for _, t in said] == ["CRITICAL: CPU 100%"]


def test_the_end_of_an_alarm_says_how_long_it_lasted(monkeypatch):
    """From its beginning on, whatever level it went through."""
    texts, hid, start = [], add_host("levels"), utcnow() - timedelta(hours=2)
    monkeypatch.setattr(alarms, "notify", lambda event, sev, title, text, *a, **k: texts.append(text))
    with session_scope() as db:
        h = db.get(Host, hid)
        for minute, pct in enumerate([90] * 10 + [97] * 30 + [90] * 5 + [50]):
            alarms.evaluate(db, h, {"disks": [{"mount": "/", "pct": pct}]}, DEFAULTS, now=start + timedelta(minutes=minute), parts=("disk",))
            assert pct == 50 or h.alarm_state["disk:/"]["since"] == f"{start:%Y-%m-%dT%H:%M:%SZ}"
    assert len(texts) == 3 and texts[-1] == "Back below the warning threshold after 45 min."
    texts.clear()

    def cpu(s):  # an overload, and a short job of every 15 minutes
        return 100.0 if 3600 <= s < 6120 else 95.0 if s % 900 < 25 else 15.0
    monkeypatch.setattr(alarms, "_since", lambda entry, now, real=alarms._since: texts.append(real(entry, now)) or "")
    assert [t for _, t in follow(monkeypatch, "nightly", cpu, 3)] == ["CRITICAL: CPU 100%", "Recovered: CPU"]
    assert 42 <= int(texts[0].removesuffix(" min")) <= 55


@pytest.mark.parametrize("seconds", [20, 45, 60, 120, 150])
def test_a_job_that_meets_the_probes_is_no_overload(monkeypatch, seconds):
    """Probes measure one second each: a job of every five minutes is seen several times in a row."""
    assert follow(monkeypatch, "job", lambda s: 100.0 if s % 300 < seconds else 8.0, 12, every_s=320, live=False) == []


def test_an_overload_that_only_the_probes_see(monkeypatch):
    said = follow(monkeypatch, "probed-only", lambda s: 100.0 if s % 300 < 20 or 3600 <= s < 7200 else 8.0, 3, every_s=320, live=False)
    assert [t for _, t in said] == ["CRITICAL: CPU 100%", "Recovered: CPU"] and said[0][0] <= 1.4 and said[1][0] <= 2.3


def test_an_alarm_of_the_stream_stays_when_the_stream_is_lost(monkeypatch):
    sent = notes(monkeypatch, alarms)
    hid = add_host("stream-lost", last_scan_at=utcnow())
    w = realtime.Watcher(hid)
    _streamed(w, [99.0] * 20)
    assert [t.split(" on ")[0] for _, _, t in sent] == ["CRITICAL: Memory 99%"]
    run(hid, [{**LOW, "mem_pct": 99.0}] * 2, 310)
    assert host(hid).alarm_state["mem"]["level"] == "crit" and len(sent) == 1


# --------------------------------------------------------------------------- disks

ZFS = [{"mount": "/", "pct": 97, "fs": "rpool/ROOT/pve-1"}, {"mount": "/mnt/nas", "pct": 96, "fs": "nas:/vol1"}, {"mount": "/boot/efi", "pct": 10, "fs": "/dev/sda2"}]


def _probe(hid: int, disks: list[dict], **facts) -> None:
    with session_scope() as db:
        h = db.get(Host, hid)
        h.facts = {**(h.facts or {}), "disks_now": disks}
        alarms.evaluate(db, h, {"disks": disks, **facts}, DEFAULTS, parts=alarms.PROBE_PARTS_WITH_STREAM)


def test_a_stream_without_all_mounts_leaves_their_alarms_alone(monkeypatch):
    sent = notes(monkeypatch, alarms)
    w = realtime.Watcher(add_host("zfs", last_scan_at=utcnow()))
    for _ in range(4):
        _probe(w.host_id, ZFS)
        for _ in range(3):  # an older gate names only this one
            w._metrics(_line(40.0, "|/dev/sda2 10% /boot/efi"))
        h = host(w.host_id)
        assert set(h.alarm_state) == {"disk:/", "disk:/mnt/nas"}
        live = {**w.live(), "connected": True}
        r = alarms.resources(h, DEFAULTS, live=live)
        assert (r["disk"], r["disk_mount"], r["levels"]["disk"]) == (97, "/", "crit") and w.metrics[-1].disk_pct == 97
    assert len(sent) == 2 and all(t.startswith("CRITICAL") for _, _, t in sent)
    _probe(w.host_id, [{**ZFS[0], "pct": 60}, *ZFS[1:]])
    assert len(sent) == 3 and sent[-1][2].startswith("Recovered: Disk /")
    _probe(w.host_id, ZFS[::2])  # it is not mounted any more
    assert "disk:/mnt/nas" not in host(w.host_id).alarm_state and len(sent) == 4


def test_a_network_drive_that_does_not_answer_keeps_its_alarm(monkeypatch):
    sent = notes(monkeypatch, alarms)
    hid = add_host("nas-away")
    _probe(hid, ZFS)
    n = len(sent)
    _probe(hid, ZFS[::2], notes=["disk usage: a network mount does not answer - only local disks are listed"])
    _probe(hid, [])
    assert "disk:/mnt/nas" in host(hid).alarm_state
    _probe(hid, ZFS)
    assert len(sent) == n


def test_what_others_store_meanwhile_stays(monkeypatch):
    """The stream, a probe and the traffic statistics keep their alarms in the same place."""
    notes(monkeypatch, alarms)
    hid = add_host("shared", alarm_state={"mem": {"level": "crit"}})
    with session_scope() as db:
        h = db.get(Host, hid)
        before = dict(h.alarm_state)
        change(hid, alarm_state={**before, "web_botnet": {"level": "warn"}})
        alarms.store(db, h, before, {"disk:/": {"level": "warn"}})
    assert host(hid).alarm_state == {"web_botnet": {"level": "warn"}, "disk:/": {"level": "warn"}}


SCANNER = Path(__file__).parent.parent / "novashield" / "scanner"


@pytest.mark.parametrize("sh", [s for s in ("dash", "bash", "busybox") if shutil.which(s)])
@pytest.mark.parametrize("awk", [a for a in ("mawk", "gawk") if shutil.which(a)] or ["awk"])
def test_the_stream_names_every_real_file_system(tmp_path, sh, awk):
    text = (SCANNER / "watch.sh").read_text()
    text = text[text.index("metrics() {"):text.index("metrics &")]
    (tmp_path / "df").write_text("Filesystem 1024-blocks Used Available Capacity Mounted on\nrpool/ROOT/pve-1 100 97 3 97% /\nudev 10 0 10 0% /dev\ntmpfs 10 9 1 90% /run\n"
                                 "/dev/sda2 100 10 90 10% /boot/efi\nnas:/vol1 100 96 4 96% /mnt/my nas\n//nas/share 100 5 95 5% /mnt/smb\noverlay 100 97 3 97% /x\n")
    (tmp_path / "t.sh").write_text(f"awk() {{ command {awk} \"$@\"; }}\nlim() {{ shift; \"$@\"; }}\ndf() {{ cat '{tmp_path / 'df'}'; }}\nsleep() {{ exit 0; }}\n{text}\nmetrics\n")
    out = subprocess.run([*([sh, "sh"] if sh == "busybox" else [sh]), str(tmp_path / "t.sh")], capture_output=True, text=True, timeout=30).stdout
    sample = realtime.parse_metrics(out.strip())
    assert {d["mount"]: d["pct"] for d in sample.disks} == {"/": 97, "/boot/efi": 10, "/mnt/my nas": 96, "/mnt/smb": 5}, out
    assert "tmpfs" not in out and "overlay" not in out
    assert isinstance(sample, SimpleNamespace)
