# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Scans, probes and the check for silent agents keep their rhythm whatever else the scheduler has to do."""
import asyncio
import threading
import time

import pytest
from fastapi.testclient import TestClient

from novashield import backup, engine, geo, notify, realtime, scheduler, shield
from novashield.main import create_app
from scan_helpers import add_host, quiet_scheduler


def _fresh(monkeypatch, *due: str) -> list:
    """A scheduler with only the given timers due. Returns the times of the probes it starts."""
    probes = []

    async def probe(host_id, pushed=None):
        probes.append(host_id)

    quiet_scheduler(monkeypatch, *due)
    monkeypatch.setattr(engine, "scan_due", lambda *a: False)
    monkeypatch.setattr(engine, "probe_host", probe)
    return probes


def test_a_slow_geoip_download_holds_nothing_up(monkeypatch):
    probes, stopped = _fresh(monkeypatch, "geo", "realtime"), []

    async def slow(force=False):
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            stopped.append(True)
            raise

    monkeypatch.setattr(geo, "refresh", slow)
    monkeypatch.setattr(scheduler, "GEO_LIMIT_S", 0.3)
    reconciled = []
    monkeypatch.setattr(realtime, "reconcile", lambda: reconciled.append(True))
    hid = add_host("due")

    async def run():
        for _ in range(3):
            await asyncio.wait_for(scheduler.tick(), 5)
            await asyncio.sleep(0.2)

    asyncio.run(run())
    assert probes.count(hid) == 3 and reconciled and stopped == [True]


@pytest.mark.parametrize("loaded,stamps,again", [(True, ["old", "new"], [True]), (True, ["old", "old"], []), (False, ["old", "old"], [True]), (False, [None, "new"], [True])])
def test_network_blocks_follow_a_new_geoip_dataset(monkeypatch, loaded, stamps, again):
    """... and the first one that could be loaded."""
    calls, stamps = [], iter(stamps)
    monkeypatch.setattr(geo, "status", lambda: {"updated": next(stamps)})
    monkeypatch.setattr(geo, "get", lambda: geo.GeoDB() if loaded else None)

    async def refresh(force=False):
        return geo.status()

    async def feeds(network_only=False):
        calls.append(network_only)

    monkeypatch.setattr(geo, "refresh", refresh)
    monkeypatch.setattr(scheduler, "refresh_feeds", feeds)
    asyncio.run(scheduler.refresh_geo())
    assert calls == again


def test_the_scheduler_starts_with_the_geoip_dataset_loaded(monkeypatch):
    order = []

    async def loop():
        order.append("scheduler")

    def load():
        time.sleep(0.3)
        order.append("dataset")

    monkeypatch.setattr(scheduler, "loop", loop)
    monkeypatch.setattr(geo, "load_local", load)
    with TestClient(create_app(), base_url="https://testserver") as c:
        assert c.get("/healthz").status_code == 200
    assert order == ["dataset", "scheduler"]


def test_an_error_in_one_part_does_not_stop_the_others(monkeypatch):
    probes, ran = _fresh(monkeypatch, "realtime", "retention"), []

    def broken(*a, **k):
        raise RuntimeError("unit")

    for mod, name in ((shield, "evaluate"), (scheduler, "intel_tick"), (notify, "flush_summaries"), (scheduler, "_offsite_tick")):
        monkeypatch.setattr(mod, name, broken)
        broken.__name__ = name
    monkeypatch.setattr(realtime, "reconcile", lambda: ran.append("realtime"))
    monkeypatch.setattr(scheduler, "retention", lambda s: ran.append("retention"))
    hid = add_host("due-too")

    async def run():
        await scheduler.tick()
        await asyncio.sleep(0.2)

    asyncio.run(run())
    assert hid in probes and ran == ["realtime", "retention"]


def test_backup_and_clean_up_run_beside_the_ticks(monkeypatch):
    probes, done, go = _fresh(monkeypatch, "backup", "retention"), [], threading.Event()
    monkeypatch.setattr(scheduler, "in_window", lambda *a: True)
    monkeypatch.setattr(scheduler, "automation", lambda settings: None)

    def slow(what):
        go.wait(20)
        done.append(what)
        return type("P", (), {"name": what})()

    monkeypatch.setattr(backup, "auto_backup", lambda keep: slow("backup"))
    monkeypatch.setattr(backup, "last_try", lambda: 1.0)
    monkeypatch.setattr(scheduler, "retention", lambda settings: slow("retention"))
    hid = add_host("due-as-well")

    async def run():
        for _ in range(2):
            await asyncio.wait_for(scheduler.tick(), 5)
            await asyncio.sleep(0.05)
        before = list(done)
        go.set()
        await asyncio.sleep(0.5)
        return before

    assert asyncio.run(run()) == [] and sorted(done) == ["backup", "retention"] and probes.count(hid) == 2
