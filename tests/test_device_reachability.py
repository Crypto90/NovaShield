# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Windows servers, routers and other devices: between two scans a connection to a known port tells whether they are there."""
import asyncio
import time
from datetime import timedelta

import pytest

from novashield import engine, monitors, scheduler
from novashield.db import session_scope
from novashield.models import Host, Scan, utcnow
from scan_helpers import NO_NETWORK, add_host, change, host, notes, quiet_scheduler


@pytest.fixture
def net(monkeypatch):
    """What answers: a set of (address, port). `net.asked` are the attempts."""
    class Net:
        up, asked = set(), []

        async def tcp(self, target, timeout):
            address, _, port = target.rpartition(":")
            self.asked.append((address, int(port)))
            return ((True, 1, None, "") if (address, int(port)) in self.up else (False, None, None, "Connection refused"))
    n = Net()
    n.up, n.asked = set(), []
    monkeypatch.setattr(monitors, "check_tcp", n.tcp)
    monkeypatch.setattr(engine, "REACH_AGAIN_S", 0)
    return n


def reach(hid: int, times: int = 1) -> None:
    for _ in range(times):
        asyncio.run(engine.reach_host(hid))


KINDS = [("windows", {"port": 2222}, 2222), ("windows", {}, 22), ("fritzbox", {"port": 0}, 49443), ("portainer", {"port": 9443}, 9443),
         ("opnsense", {"port": 0, "options": {"port": "8443"}}, 8443), ("mikrotik", {"port": 0}, 443)]  # (0: the usual one)


@pytest.mark.parametrize("kind,fields,port", KINDS, ids=[f"{k}-{p}" for k, _, p in KINDS])
def test_away_and_back(monkeypatch, net, kind, fields, port):
    sent = notes(monkeypatch)
    hid = add_host(kind, kind=kind, status="online", last_seen=utcnow(), last_scan_at=utcnow())
    change(hid, **fields)
    monkeypatch.setattr(engine, "open_host", lambda *a, **k: pytest.fail("signs in"))
    net.up = {("192.0.2.10", port)}
    reach(hid, 3)
    assert net.asked == [("192.0.2.10", port)] * 3 and host(hid).status == "online" and sent == []
    net.up = set()
    reach(hid, 3)
    assert net.asked[3:] == [("192.0.2.10", port)] * 4  # two attempts, then one at a time
    assert host(hid).status == "offline" and f"port {port}: Connection refused" in host(hid).status_detail
    net.up = {("192.0.2.10", port)}
    reach(hid, 3)
    assert host(hid).status == "online" and host(hid).status_detail == "" and [(e, s) for e, s, _ in sent] == [("host_down", "high"), ("host_up", "low")]


def test_one_lost_attempt_is_no_outage(monkeypatch, net):
    sent = notes(monkeypatch)
    hid = add_host("blip", kind="windows", status="online")

    async def second(target, timeout):
        net.asked.append(target)
        return (len(net.asked) % 2 == 0, 1, None, "timeout")
    monkeypatch.setattr(monitors, "check_tcp", second)
    reach(hid, 3)
    assert len(net.asked) == 6 and host(hid).status == "online" and sent == []


def test_a_login_that_fails_is_up_to_the_scans(monkeypatch, net):
    """The device answers, but its scan could not sign in: an open port does not make it online."""
    sent = notes(monkeypatch)
    hid = add_host("wrong-password", kind="portainer", port=9443, status="offline", status_detail="401", last_seen=utcnow())
    net.up = {("192.0.2.10", 9443)}
    reach(hid, 3)
    assert host(hid).status == "offline" and host(hid).status_detail == "401" and sent == []


def test_a_device_whose_last_scan_failed_is_back_when_the_next_one_says_so(monkeypatch, net):
    """After a short outage it is scanned at once: that shows whether the login works."""
    quiet_scheduler(monkeypatch)
    sent, login, hour = notes(monkeypatch), ["401"], timedelta(hours=1)
    asked = []

    async def collect(kind, api):
        asked.append(kind)
        if ("192.0.2.10", 9443) not in net.up:
            raise OSError("timeout")
        if login:
            raise RuntimeError(login[0])
        return {"os": {"pretty": "unit"}}

    async def pinned(*a):
        return None
    real = engine.all_settings
    monkeypatch.setattr(engine, "all_settings", lambda db: {**real(db), **NO_NETWORK})
    monkeypatch.setattr(engine.integrations, "collect", collect)
    monkeypatch.setattr(engine, "pin_on_first_use", pinned)
    monkeypatch.setattr(engine, "build_api_target", lambda h: None)
    hid = add_host("expired-token", kind="portainer", port=9443, status="online", last_seen=utcnow(), last_scan_at=utcnow() - hour)

    async def ticks(times: int = 1):
        """Time for the next check has come, and only this system is there."""
        with session_scope() as db:
            db.query(Host).filter(Host.id != hid).update({"enabled": False})
        for _ in range(times):
            change(hid, last_probe_at=None)
            await scheduler.tick()
            while busy := [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]:
                await asyncio.wait(busy, timeout=10)
    try:
        net.up = {("192.0.2.10", 9443)}
        asyncio.run(engine.scan_host(hid))
        assert host(hid).status == "offline" and [e for e, _, _ in sent] == ["host_down"] and len(asked) == 1
        asyncio.run(ticks(3))
        assert len(asked) == 1  # nobody signs in because the port answers
        for n in (2, 3):  # a short outage
            net.up = set()
            asyncio.run(ticks(2))
            assert len(asked) == n - 1
            net.up = {("192.0.2.10", 9443)}
            asyncio.run(ticks(4))
            assert len(asked) == n and len(sent) == 1 and host(hid).status == "offline" and "401" in host(hid).status_detail
        login.clear()
        net.up = set()
        asyncio.run(ticks())
        net.up = {("192.0.2.10", 9443)}
        asyncio.run(ticks(3))
        assert len(asked) == 4 and host(hid).status == "online" and [e for e, _, _ in sent] == ["host_down", "host_up"]
    finally:
        with session_scope() as db:
            db.query(Host).update({"enabled": True})


def test_a_failed_login_and_one_lost_attempt(monkeypatch, net):
    """One lost attempt is no outage here either: no login follows from it."""
    notes(monkeypatch)
    hid, tried = add_host("lossy", kind="windows", status="offline", scan_fails=1, last_scan_try=utcnow(), last_seen=utcnow()), utcnow()

    async def second(target, timeout):
        net.asked.append(target)
        return (len(net.asked) % 2 == 0, 1, None, "timeout")
    monkeypatch.setattr(monitors, "check_tcp", second)
    change(hid, last_scan_try=tried)
    reach(hid, 3)
    assert len(net.asked) == 6 and host(hid).last_scan_try == tried and not (host(hid).log_cursors or {}).get("away")


def test_a_system_that_was_down_while_novashield_was_restarted(monkeypatch, net):
    sent = notes(monkeypatch)
    hid = add_host("down-before", kind="windows", status="offline", last_seen=utcnow())
    reach(hid)
    net.up = {("192.0.2.10", 22)}
    reach(hid, 2)
    assert host(hid).status == "online" and [e for e, _, _ in sent] == ["host_up"]


def test_a_planned_restart_is_no_outage(monkeypatch, net):
    sent = notes(monkeypatch)
    hid = add_host("reboots", kind="windows", status="online", log_cursors={"reboot_until": time.time() + 600})
    reach(hid, 2)
    net.up = {("192.0.2.10", 22)}
    reach(hid)
    assert host(hid).status == "online" and sent == []


def test_devices_are_asked_at_the_port_a_scan_found(monkeypatch, net):
    notes(monkeypatch)
    hid = add_host("printer", kind="endpoint", status="online", last_scan_at=utcnow())
    reach(hid)
    assert net.asked == []  # nothing is known yet
    with session_scope() as db:
        db.add(Scan(host_id=hid, status="done", summary={"open_ports": [22, 9100, 80, 631]}))
        db.flush()
        db.add(Scan(host_id=hid, status="done", summary={"open_ports": []}))  # it was off
    net.up = {("192.0.2.10", 9100)}
    reach(hid)
    assert net.asked == [("192.0.2.10", 80), ("192.0.2.10", 631), ("192.0.2.10", 9100)] and host(hid).status == "online"


def test_a_device_that_was_away_while_it_was_scanned(monkeypatch, net):
    """The scan found it away: it is back with the next answer, not with the next scan."""
    sent = notes(monkeypatch)
    hid = add_host("camera", kind="endpoint", status="online", last_scan_at=utcnow())
    with session_scope() as db:
        db.add(Scan(host_id=hid, status="done", summary={"open_ports": [80]}))
    found = {"open_ports": []}

    async def external(*a, **k):
        return found
    real = engine.all_settings
    monkeypatch.setattr(engine, "all_settings", lambda db: {**real(db), "osv_enabled": False, "exposure_check_enabled": False})
    monkeypatch.setattr(engine, "_external", external)
    asyncio.run(engine.scan_host(hid))
    assert host(hid).status == "offline" and [e for e, _, _ in sent] == ["host_down"]
    reach(hid, 2)
    assert host(hid).status == "offline" and len(sent) == 1
    net.up = {("192.0.2.10", 80)}
    reach(hid, 3)
    assert host(hid).status == "online" and [e for e, _, _ in sent] == ["host_down", "host_up"]


def test_cloud_accounts_have_no_address(monkeypatch, net):
    notes(monkeypatch)
    hid = add_host("cloud", kind="aws", address="eu-central-1", status="online")
    reach(hid)
    assert net.asked == [] and host(hid).status == "online"


def test_the_scheduler_asks_at_the_interval_of_the_probes(monkeypatch, net):
    quiet_scheduler(monkeypatch)
    monkeypatch.setattr(engine, "scan_due", lambda *a: False)
    asked = []

    async def seen(what, host_id):
        asked.append((what, host_id))
    monkeypatch.setattr(engine, "probe_host", lambda h, *a: seen("probe", h))
    monkeypatch.setattr(engine, "reach_host", lambda h: seen("reach", h))
    ago = lambda m: utcnow() - timedelta(minutes=m)  # noqa: E731
    new = {n: add_host(n, kind=k, status="online", last_scan_at=utcnow(), last_probe_at=t) for n, k, t in
           (("win", "windows", ago(6)), ("router", "fritzbox", None), ("early", "windows", ago(2)), ("server", "linux", ago(6)))}
    asyncio.run(scheduler.tick())
    assert {(w, h) for w, h in asked if h in new.values()} == {("reach", new["win"]), ("reach", new["router"]), ("probe", new["server"])}
