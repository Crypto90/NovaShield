# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Per-drive disk alarms: global thresholds, own thresholds, or none (cold storage that is always full)."""
import time
from datetime import timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from novashield import alarms
from novashield.api import host_routes
from novashield.db import session_scope
from novashield.models import Host, utcnow
from novashield.scanner import checks
from novashield.settings_store import DEFAULTS

DISKS = [{"mount": "/", "pct": 61, "fs": "/dev/sda1"}, {"mount": "/media/hdd_intern", "pct": 99, "fs": "/dev/sdb1"},
         {"mount": "/media/usbshare1", "pct": 96, "fs": "/dev/sdc1"}, {"mount": "/var", "pct": 88, "fs": "/dev/sda2"}]
P = SimpleNamespace(username="alice", ip="192.0.2.1")


@pytest.fixture()
def host(monkeypatch):
    sent = []
    monkeypatch.setattr(alarms, "notify", lambda *a, **k: sent.append(a))
    with session_scope() as db:
        h = Host(name=f"disk-{time.time_ns()}", address="192.0.2.80", kind="linux")
        db.add(h)
        db.flush()
        hid = h.id
    yield hid, sent
    with session_scope() as db:
        db.delete(db.get(Host, hid))


def evaluate(hid, disks=DISKS):
    with session_scope() as db:
        h = db.get(Host, hid)
        alarms.evaluate(db, h, {"disks": disks}, DEFAULTS, samples=[], parts=("disk",))
        return dict(h.alarm_state)


def put(hid, **body):
    with session_scope() as db:
        return host_routes.set_disk_rule(hid, host_routes.DiskRuleIn(**body), P, db)


def test_cold_storage_stops_alarming_without_a_recovery_message(host):
    hid, sent = host
    state = evaluate(hid)
    assert {k: v["level"] for k, v in state.items()} == {"disk:/media/hdd_intern": "crit", "disk:/media/usbshare1": "crit", "disk:/var": "warn"}
    sent.clear()
    put(hid, mount="/media/hdd_intern", mode="off")
    put(hid, mount="/media/usbshare1", mode="custom", warn=97, crit=99.5)
    state = evaluate(hid)
    assert set(state) == {"disk:/var"}  # usbshare1 at 96 % is under its own warning level now
    assert not [a for a in sent if "Recovered" in a[2]]  # both alarms ended quietly
    state = evaluate(hid, [*DISKS[:2], {"mount": "/media/usbshare1", "pct": 99.6}, DISKS[3]])
    assert state["disk:/media/usbshare1"]["level"] == "crit"  # its own critical level still counts
    assert "disk:/media/hdd_intern" not in evaluate(hid, [{"mount": "/media/hdd_intern", "pct": 100}])
    put(hid, mount="/media/hdd_intern", mode="default")
    assert evaluate(hid)["disk:/media/hdd_intern"]["level"] == "crit"  # back to the global thresholds


def test_fullest_disk_and_overview_ignore_drives_without_alarm(host):
    hid, _ = host
    put(hid, mount="/media/hdd_intern", mode="off")
    put(hid, mount="/media/usbshare1", mode="custom", warn=97, crit=99.5)
    with session_scope() as db:
        h = db.get(Host, hid)
        assert alarms.fullest(h, DISKS) == 88  # /var, not the 99 % cold storage
        live = {"connected": True, "points": [{"t": "2026-12-19T03:00:00Z", "cpu": 5, "mem": 20, "swap": 0, "load": 0.1, "disk": 88}],
                "disks": DISKS, "cpus": 4}
        r = alarms.resources(h, DEFAULTS, live=live)
        assert (r["disk"], r["disk_mount"], r["levels"]["disk"]) == (88, "/var", "warn")
        state = dict(h.alarm_state or {})
        state["disk:/media/usbshare1"] = {"level": "crit", "value": 99.7}
        h.alarm_state = state
        assert alarms.resources(h, DEFAULTS, live=live)["levels"]["disk"] == "crit"  # its own alarm still shows


def test_scan_health_check_follows_the_rules():
    s = {**DEFAULTS, "_disk_alarms": {"/media/hdd_intern": {"mode": "off"}, "/media/usbshare1": {"mode": "custom", "warn": 97, "crit": 99.5}}}
    facts = {"health": {"load1": 0.1}, "disks": DISKS, "inodes": [{"mount": "/media/hdd_intern", "pct": 100, "size": 10}]}
    r = {x.check_id: x for x in checks.health_results(facts, s)}
    assert r["HLT-001"].severity == "medium" and r["HLT-001"].evidence == "/var 88%"
    assert "HLT-002" not in r or r["HLT-002"].status == "pass"  # no alarm covers the inodes of that drive too
    plain = {x.check_id: x for x in checks.health_results(facts, DEFAULTS)}
    assert plain["HLT-001"].severity == "high" and "/media/hdd_intern 99%" in plain["HLT-001"].evidence


def test_api_validates_and_lists(host, monkeypatch):
    hid, _ = host
    for bad in ({"mount": "media", "mode": "off"}, {"mount": "/x\ty", "mode": "off"}, {"mount": "/x", "mode": "loud"},
                {"mount": "/x", "mode": "custom", "warn": 99, "crit": 98}, {"mount": "/x", "mode": "custom", "warn": 0, "crit": 50},
                {"mount": "/x", "mode": "custom"}):
        with pytest.raises(HTTPException):
            put(hid, **bad)
    monkeypatch.setattr(host_routes.realtime, "live_fresh", lambda h: True)
    monkeypatch.setattr(host_routes.realtime, "live", lambda h: {"disks": DISKS})
    put(hid, mount="/media/gone", mode="off")
    view = put(hid, mount="/media/usbshare1", mode="custom", warn=97, crit=99.5)
    rows = {r["mount"]: r for r in view["disks"]}
    assert view["source"] == "live" and rows["/media/usbshare1"]["rule"] == {"mode": "custom", "warn": 97.0, "crit": 99.5}
    assert rows["/media/gone"]["missing"] and rows["/"]["rule"] == {"mode": "default"}
    put(hid, mount="/media/gone", mode="default")
    with session_scope() as db:
        assert "/media/gone" not in db.get(Host, hid).options["disk_alarms"]


def test_samples_store_the_fullest_watched_disk(host):
    from novashield import realtime

    hid, _ = host
    put(hid, mount="/media/hdd_intern", mode="off")
    w = realtime.Watcher(hid)
    w._metrics("M 1797650000 0.10 4 5.0 20.0 0.0|/dev/sda1 61% /|/dev/sdb1 99% /media/hdd_intern|/dev/sda2 70% /var")
    assert w.metrics[-1].disk_pct == 70
