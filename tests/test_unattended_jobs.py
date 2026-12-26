# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Automatic updates, hardening and reboots of one server work together: one job at a time, the reboot last."""
import pytest

from novashield import scheduler
from novashield.db import session_scope
from novashield.models import Finding, Host, Job, Scan
from novashield.remediation import playbooks, runner
from novashield.settings_store import DEFAULTS
from scan_helpers import add_host

SAFE = next(pb.id for pb in playbooks.PLAYBOOKS.values() if pb.auto_safe and pb.id != "security_updates")


@pytest.fixture
def jobs(monkeypatch):
    out = []
    monkeypatch.setattr(runner, "start_job", lambda hid, pb, params, actor: out.append((hid, pb)))
    yield out
    with session_scope() as db:
        db.query(Host).update({"auto_security_updates": False, "auto_harden": False, "auto_reboot": False})


def server(failing: dict[str, str], updates=False, harden=False, reboot=False) -> int:
    hid = add_host("auto", status="online", auto_security_updates=updates, auto_harden=harden, auto_reboot=reboot,
                   options={"access": {"mode": "gate", "tier": "manage"}})
    with session_scope() as db:
        scan = Scan(host_id=hid, status="done")
        db.add(scan)
        db.flush()
        for check, playbook in failing.items():
            db.add(Finding(scan_id=scan.id, host_id=hid, check_id=check, category="updates", title=check, severity="medium", status="fail", playbook=playbook or None))
    return hid


@pytest.mark.parametrize("updates,harden", [(False, False), (False, True), (True, False), (True, True)])
def test_a_reboot_does_not_depend_on_the_other_options(jobs, updates, harden):
    hid = server({"UPD-004": ""}, updates, harden, reboot=True)
    for _ in range(4):
        scheduler.automation(DEFAULTS)
    assert [pb for h, pb in jobs if h == hid] == ["reboot"]


def test_the_reboot_comes_last(jobs):
    hid = server({"UPD-001": "", "XYZ-001": SAFE, "UPD-004": ""}, True, True, True)
    order = []
    for _ in range(6):
        scheduler.automation(DEFAULTS)
        order.append([pb for h, pb in jobs if h == hid])
    assert order[0] == ["security_updates"] and order[2] == order[-1] == ["security_updates", SAFE, "reboot"]


def test_no_reboot_while_a_job_runs_or_without_the_option(jobs):
    hid, other = server({"XYZ-001": SAFE, "UPD-004": ""}, harden=True, reboot=True), server({"UPD-004": ""}, updates=True, harden=True)
    scheduler.automation(DEFAULTS)
    with session_scope() as db:
        job = Job(host_id=hid, playbook=SAFE, status="running")
        db.add(job)
        db.flush()
        jid = job.id
    scheduler.automation(DEFAULTS)
    assert [pb for h, pb in jobs if h == hid] == [SAFE] and not [j for j in jobs if j[0] == other]
    with session_scope() as db:
        db.get(Job, jid).status = "success"
    scheduler.automation(DEFAULTS)
    assert [pb for h, pb in jobs if h == hid] == [SAFE, "reboot"]
