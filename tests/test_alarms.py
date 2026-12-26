# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Per-metric resource alarms: disks, CPU, load, memory, swap and the disk-full forecast."""
import math
import random
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest

from novashield import alarms
from novashield.db import session_scope
from novashield.models import HealthSample, Host, utcnow

SETTINGS = {"health_disk_warn": 85, "health_disk_crit": 95, "health_cpu_warn": 90, "health_cpu_crit": 98, "health_mem_warn": 90,
            "health_mem_crit": 97, "health_swap_warn": 50, "health_swap_crit": 90, "health_load_warn": 2.0, "health_load_crit": 4.0,
            "health_sustain_minutes": 10, "health_disk_forecast_days": 7}


@pytest.fixture()
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(alarms, "notify", lambda *a, **k: out.append((a[1], a[2])))
    return out


def _host(db, name):
    h = Host(name=name, address="192.0.2.50")
    db.add(h)
    db.flush()
    return h


def _sample(db, h, minutes_ago, **kw):
    db.add(HealthSample(host_id=h.id, online=True, ts=utcnow() - timedelta(minutes=minutes_ago), cpu_count=4,
                        **{"cpu_pct": 10, "mem_pct": 40, "swap_pct": 0, "load1": 0.5, "disk_pct": 50, **kw}))
    db.flush()


def test_disk_alarms_escalate_and_recover(sent):
    with session_scope() as db:
        h = _host(db, "alarm-disk")
        _sample(db, h, 0)
        act = alarms.evaluate(db, h, {"disks": [{"mount": "/", "pct": 88}, {"mount": "/data", "pct": 40}]}, SETTINGS)
        assert [(a["key"], a["level"]) for a in act] == [("disk:/", "warn")]
        assert sent[-1] == ("medium", "Warning: Disk / 88% used on alarm-disk")
        alarms.evaluate(db, h, {"disks": [{"mount": "/", "pct": 96}]}, SETTINGS)
        assert sent[-1][0] == "high" and sent[-1][1].startswith("CRITICAL: Disk / 96%")
        n = len(sent)
        alarms.evaluate(db, h, {"disks": [{"mount": "/", "pct": 90}]}, SETTINGS)  # de-escalation is silent
        assert len(sent) == n and h.alarm_state["disk:/"]["level"] == "warn"
        alarms.evaluate(db, h, {"disks": [{"mount": "/", "pct": 60}]}, SETTINGS)
        assert sent[-1][0] == "low" and sent[-1][1].startswith("Recovered: Disk /") and "disk:/" not in h.alarm_state


def test_cpu_memory_swap_must_be_sustained(sent):
    with session_scope() as db:
        h = _host(db, "alarm-cpu")
        _sample(db, h, 1, cpu_pct=99, mem_pct=93, swap_pct=95, load1=9.0)  # a single spike
        assert alarms.evaluate(db, h, {}, SETTINGS) == [] and sent == []
        for m in (12, 8, 4):
            _sample(db, h, m, cpu_pct=99, mem_pct=93, swap_pct=95, load1=9.0)
        _sample(db, h, 0, cpu_pct=95, mem_pct=93, swap_pct=95, load1=9.0)
        act = {a["key"]: a["level"] for a in alarms.evaluate(db, h, {}, SETTINGS)}
        # CPU was 99 % but dropped to 95 % now: sustained level is "warn"; swap 95 % held (critical), load 2.25/core (warning)
        assert act == {"cpu": "warn", "mem": "warn", "swap": "crit", "load": "warn"}
        titles = [t for _, t in sent]
        assert any("CPU" in t for t in titles) and any(t.startswith("CRITICAL: Swap") for t in titles)
    with session_scope() as db:
        h = db.query(Host).filter(Host.name == "alarm-cpu").one()
        assert alarms.evaluate(db, h, {}, {**SETTINGS, "health_alarms": False}) == []


def test_disk_forecast(sent):
    now = utcnow()
    with session_scope() as db:
        h = _host(db, "alarm-forecast")
        for i in range(12):  # +5 % per day for the last 3 days -> from 70 % to 85 %: full in ~3 days
            db.add(HealthSample(host_id=h.id, online=True, ts=now - timedelta(hours=72 - i * 6.5), disk_pct=70 + i * 1.35, cpu_count=2))
        db.flush()
        rows = db.query(HealthSample).filter(HealthSample.host_id == h.id).order_by(HealthSample.ts).all()
        days = alarms.disk_forecast(rows, now)
        assert days is not None and 2 < days < 5
        act = {a["key"]: a for a in alarms.evaluate(db, h, {"disks": [{"mount": "/", "pct": 84}]}, SETTINGS)}
        assert act["disk_forecast"]["level"] == "warn" and any("fills up" in t for _, t in sent)
        flat = [HealthSample(host_id=h.id, ts=now - timedelta(hours=x), disk_pct=50) for x in range(0, 48, 4)]
        assert alarms.disk_forecast(sorted(flat, key=lambda s: s.ts), now) is None


def _forecasts(sent, pct, days: float, history: float = 8) -> list[tuple[float, str]]:
    """(day, message) while a disk is as full as pct(day) says, looked at every half hour. The first days are history."""
    rng, out, start = random.Random(4), [], datetime(2026, 12, 1)
    samples = []
    with session_scope() as db:
        h = _host(db, f"forecast-{id(out)}")
        for i in range(int((history + days) * 48)):
            at = i / 48 - history
            now = start + timedelta(days=at)
            samples = [x for x in samples if x.ts >= now - timedelta(days=7)]
            samples.append(SimpleNamespace(ts=now, disk_pct=math.ceil(min(100, max(0, pct(at) + rng.gauss(0, 0.5))))))  # (df rounds up)
            if at >= 0:
                before = len(sent)
                alarms.evaluate(db, h, {}, SETTINGS, now, samples, ("forecast",))
                out += [(round(at, 1), "over" if "Recovered" in title else "fills up") for _, title in sent[before:]]
        db.rollback()
    return out


# percent at the beginning, growth a day, what the logs of a day add until they are rotated at night
@pytest.mark.parametrize("begin,growth,logs", [(80, 1.5, 0), (85, 1, 4), (85, 1, 10), (90, 0.5, 6), (92, 0.3, 4), (90, 0.3, 10), (93, 0, 6), (97, 0.3, 2)])
@pytest.mark.parametrize("history", [8, 0])
def test_a_disk_around_the_limit_of_the_forecast_is_told_once(sent, begin, growth, logs, history):
    told = _forecasts(sent, lambda day: begin + growth * day + logs * ((day - 0.125) % 1 - 0.5), 8, history)
    assert [what for _, what in told] in ([], ["fills up"], ["fills up", "over"])


def test_a_disk_that_fills_up_is_told_in_time_and_the_end_as_well(sent):
    assert _forecasts(sent, lambda day: 60 + 3 * day, 13) == [(pytest.approx(6.3, abs=0.5), "fills up")]  # 7 days before it is full
    # cleaned up in the third day after the message; later it fills up again
    told = _forecasts(sent, lambda day: 60 + 3 * day - 30 * (day > 9) + 4 * max(0, day - 18), 24)
    assert [what for _, what in told] == ["fills up", "over", "fills up"] and 9.9 < told[1][0] < 10.6


def test_resources_overview_of_a_server():
    from novashield.alarms import resources

    now = datetime(2026, 12, 18, 12, 0)
    s = {"health_cpu_warn": 90, "health_cpu_crit": 98, "health_mem_warn": 90, "health_mem_crit": 97,
         "health_swap_warn": 50, "health_swap_crit": 90, "health_disk_warn": 85, "health_disk_crit": 95,
         "health_load_warn": 2.0, "health_load_crit": 4.0, "probe_interval_minutes": 5}
    host = Host(name="r1", address="192.0.2.1", alarm_state={"disk:/var": {"level": "warn", "value": 91}, "mem": {"level": "crit"}})
    assert resources(host, s, now=now) is None  # never measured
    sample = SimpleNamespace(ts=now - timedelta(minutes=4), cpu_pct=12.0, mem_pct=93.0, swap_pct=0.0, disk_pct=91.0, load1=2.6, cpu_count=1)
    r = resources(host, s, sample=sample, summary={"mem_total_mb": 2048, "uptime_s": 3600}, now=now)
    assert r["source"] == "probe" and not r["stale"] and r["disk_mount"] == "/var" and r["mem_total_mb"] == 2048
    assert r["load_per_core"] == 2.6 and r["levels"] == {"cpu": "ok", "mem": "crit", "swap": "ok", "disk": "warn", "load": "warn"}
    assert r["worst"] == "crit"  # the sustained memory alarm outranks the single sample
    old = SimpleNamespace(**{**sample.__dict__, "ts": now - timedelta(hours=2)})
    assert resources(Host(name="r2", address="x"), s, sample=old, now=now)["stale"]
    live = {"connected": True, "cpus": 4, "points": [{"t": "2026-12-18T11:59:50Z", "cpu": 99.0, "mem": 40.0, "swap": 1.0, "load": 1.0, "disk": 50}],
            "disks": [{"mount": "/", "pct": 50}, {"mount": "/srv", "pct": 96}]}
    r = resources(Host(name="r3", address="x"), s, sample=sample, live=live, now=now)
    assert r["source"] == "live" and r["cpu"] == 99.0 and r["disk"] == 96 and r["disk_mount"] == "/srv"
    assert r["levels"]["cpu"] == "crit" and r["levels"]["disk"] == "crit" and r["load_per_core"] == 0.25
