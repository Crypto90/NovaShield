# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""OS release upgrades, reboot-required state and the reboot watcher."""
import asyncio
from datetime import date

import httpx
import pytest

from novashield import engine, releases
from novashield.remediation import playbooks as pbs
from novashield.scanner import checks
from novashield.scanner.parse import parse_health

CYCLES = {
    "debian": [{"cycle": "13", "releaseDate": "2025-08-09", "eol": "2028-08-09"}, {"cycle": "12", "releaseDate": "2023-06-10", "eol": "2026-06-10"}],
    "ubuntu": [{"cycle": "26.04", "releaseDate": "2026-04-23", "eol": "2031-05-29", "lts": True, "latest": "26.04.1"},
               {"cycle": "25.10", "releaseDate": "2025-10-09", "eol": "2026-07-09", "lts": False, "latest": "25.10"},
               {"cycle": "24.04", "releaseDate": "2024-04-25", "eol": "2029-05-31", "lts": True, "latest": "24.04.3"}],
    "proxmox-ve": [{"cycle": "9", "releaseDate": "2025-08-05", "eol": False, "latest": "9.3"}, {"cycle": "8", "releaseDate": "2023-06-22", "eol": "2026-08-31", "latest": "8.4"}],
}


@pytest.fixture()
def eol_data(monkeypatch):
    def handler(req):
        product = req.url.path.rsplit("/", 1)[-1].replace(".json", "")
        return httpx.Response(200, json=CYCLES[product]) if product in CYCLES else httpx.Response(404)
    monkeypatch.setattr(releases, "TRANSPORT", httpx.MockTransport(handler))
    releases._cache.clear()
    asyncio.run(releases.refresh(["debian", "ubuntu", "rocky", "proxmox-ve"]))
    yield
    releases._cache.clear()


def test_newer_release_and_eol(eol_data):
    today = date(2026, 12, 5)
    assert releases.newer_release("debian", "12", today=today) == "13" and releases.newer_release("debian", "13", today=today) is None
    assert releases.newer_release("ubuntu", "24.04", today=today) == "26.04"  # LTS -> LTS
    assert releases.newer_release("ubuntu", "25.10", today=today) == "26.04"
    assert releases.newer_release("ubuntu", "24.04", live="26.04.1 LTS") == "26.04.1 LTS"  # the server's own upgrader wins
    assert releases.eol("debian", "12.8") == date(2026, 6, 10) and releases.eol("ubuntu", "24.04") == date(2029, 5, 31)
    # no live data: built-in fallback
    assert releases.newer_release("rocky", "9.4", today=today) == "10" and releases.eol("rocky", "9") is None


def _ctx(os_, release=None, today=date(2026, 12, 5)):
    facts = {"sshd": {}, "os": os_, "release": release or {}}
    return checks.Context(kind="linux", facts=facts, settings={}, threat_stats={}, vulns=[], osv_status="ok", external=None,
                          shield_enabled=False, previous=None, today=today)


def test_release_check(eol_data):
    r = {x.check_id: x for x in checks.run_checks(_ctx({"id": "debian", "version_id": "12", "pretty": "Debian GNU/Linux 12 (bookworm)", "name": "Debian GNU/Linux"}))}
    assert r["UPD-006"].status == "warn" and r["UPD-006"].severity == "medium" and r["UPD-006"].playbook == "release_upgrade"
    assert "13" in r["UPD-006"].detail and "lost security support on 2026-06-10" in r["UPD-006"].detail
    assert r["UPD-005"].status == "fail"  # end of life according to the live data
    r = {x.check_id: x for x in checks.run_checks(_ctx({"id": "ubuntu", "version_id": "24.04", "pretty": "Ubuntu 24.04.3 LTS", "name": "Ubuntu"},
                                                       {"new": "26.04.1 LTS"}))}
    assert r["UPD-006"].severity == "low" and "26.04.1 LTS" in r["UPD-006"].detail and "loses security support on 2029-05-31" in r["UPD-006"].detail
    r = {x.check_id: x for x in checks.run_checks(_ctx({"id": "debian", "version_id": "13", "pretty": "Debian 13", "name": "Debian"}))}
    assert r["UPD-006"].status == "pass"


@pytest.mark.parametrize("live", [True, False])
def test_proxmox_is_supported_as_long_as_proxmox_says(live, request):
    if live:
        request.getfixturevalue("eol_data")
    else:
        releases._cache.clear()  # no internet access: the built-in table

    def check(version, debian, today=date(2026, 12, 22)):
        ctx = _ctx({"id": "debian", "version_id": debian, "pretty": f"Debian GNU/Linux {debian}", "name": "Debian GNU/Linux"}, today=today)
        ctx.facts["proxmox"] = {"version": version}
        r = {x.check_id: x for x in checks.run_checks(ctx)}
        return r["UPD-005"], r["UPD-006"], engine._release_upgrade(ctx.facts)
    support, upgrade, pill = check("pve-manager/8.4.14/b502d23c55afcba1 (running kernel: 6.8.12-15-pve)", "12")
    assert (support.status, support.severity) == ("fail", "critical") and "Proxmox VE 8.4.14 reached end of life on 2026-08-31" in support.detail
    assert upgrade.status == "warn" and "Proxmox 9" in upgrade.detail and upgrade.playbook is None and "pve8to9" in upgrade.remediation and pill == "9"
    assert check("pve-manager/8.4.14/b502d23c55afcba1", "12", date(2026, 6, 1))[0].status == "warn"  # three months before
    support, upgrade, pill = check("pve-manager/9.3.1/abc", "13")
    assert support.status == ("pass" if live else "info") and "Proxmox VE 9.3.1" in support.detail and upgrade.status == "pass" and pill == ""
    for version, debian, end in (("7.4-17", "11", "2024-07-31"), ("5.4-15", "9", "2020-07-31"), ("4.4-24", "8", "2018-06-30")):
        support = check(f"pve-manager/{version}/abc", debian)[0]
        assert (support.status, support.severity) == ("fail", "critical") and end in support.detail, version
    assert "Debian" in check("", "12")[0].detail


def test_release_upgrade_playbook():
    deb = {"os": {"id": "debian", "version_id": "12", "pretty": "Debian 12"}, "facts": {}}
    s = pbs.build_release_upgrade(deb, {"confirm": "UPGRADE", "reboot": True})
    assert "CUR=bookworm; NEXT=trixie" in s and "systemd-run" in s and "--force-confold" in s and "5 GB" in s
    assert "$(ORIGIN)" in s  # only the sources that are Debian's own are switched
    import shutil
    import subprocess

    for sh in ("sh", "bash"):
        if shutil.which(sh):
            subprocess.run([sh, "-n"], input="NS_TOKEN=t1\n" + s, text=True, check=True)
    ub = pbs.build_release_upgrade({"os": {"id": "ubuntu", "version_id": "24.04"}, "facts": {}}, {"confirm": "UPGRADE"})
    assert "do-release-upgrade -f DistUpgradeViewNonInteractive" in ub and "Prompt=never" in ub
    for info, params, msg in ((deb, {"confirm": "yes"}, "UPGRADE"), ({"os": {"id": "rocky", "version_id": "9"}, "facts": {}}, {"confirm": "UPGRADE"}, "vendor"),
                              ({"os": {"id": "debian", "version_id": "12"}, "facts": {"proxmox": {"version": "8"}}}, {"confirm": "UPGRADE"}, "Proxmox")):
        with pytest.raises(pbs.PlaybookError, match=msg):
            pbs.build_release_upgrade(info, params)


def test_reboot_required_is_probed():
    assert parse_health(["reboot_required=1", "loadavg=0.1 0.2 0.3 1/100 5"])["reboot_required"] is True
    assert parse_health(["reboot_required=0"])["reboot_required"] is False
    assert engine._summary_facts({"health": {"reboot_required": True}})["reboot_required"] is True
    assert engine._summary_facts({"windows": {"rebootPending": True}, "health": {}})["reboot_required"] is True


def test_watch_reboot_reports_back(monkeypatch):
    from novashield.db import session_scope
    from novashield.models import Host

    sent = []
    monkeypatch.setattr(engine, "notify", lambda *a, **k: sent.append(a[2]))
    real_sleep = asyncio.sleep
    monkeypatch.setattr(asyncio, "sleep", lambda s: real_sleep(0))
    scans = []

    async def fake_scan(hid, trigger=""):
        scans.append(trigger)
    monkeypatch.setattr(engine, "scan_host", fake_scan)
    attempts = {"n": 0}

    class Conn:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return None

        async def run(self, cmd, timeout=30):
            return type("R", (), {"stdout": "42\n", "exit_status": 0})()

    async def fake_open(hid, purpose=""):
        attempts["n"] += 1
        if attempts["n"] < 3:
            raise engine.SSHError("connection refused")  # still rebooting
        return Conn()
    monkeypatch.setattr(engine, "open_host", fake_open)
    with session_scope() as db:
        h = Host(name="reboot-me", address="192.0.2.60", facts={"reboot_required": True})
        db.add(h)
        db.flush()
        hid = h.id

    async def run():
        await engine.watch_reboot(hid)
        await asyncio.sleep(0)
    asyncio.run(run())
    assert attempts["n"] == 3 and sent == ["reboot-me is back online after the reboot"] and scans == ["after:reboot"]
    with session_scope() as db:
        f = db.get(Host, hid).facts
        assert f["reboot_required"] is False and "rebooting_since" not in f
