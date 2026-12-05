# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Per-metric resource alarms: disks, CPU, load, memory, swap and the disk-full forecast."""
from datetime import timedelta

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
