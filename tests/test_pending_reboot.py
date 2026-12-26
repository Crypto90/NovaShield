# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""When a server needs a restart: something was installed since it started. What a restart does not change asks for none, and the
automatic one never comes twice for the same thing."""
import re
import subprocess
import time
from datetime import timedelta

import pytest

from gate_lab import SHELLS
from novashield import gate, notify, scheduler
from novashield.db import session_scope
from novashield.models import Finding, Host, Scan, utcnow
from novashield.remediation import runner
from novashield.scanner import checks, parse
from novashield.settings_store import DEFAULTS
from playbook_lab import Lab
from scan_helpers import add_host

PI, PI_OTHER, PI_NEW = "6.12.25+rpt-rpi-2712", "6.12.25+rpt-rpi-v8", "6.12.34+rpt-rpi-2712"
EL, EL_FIRST, EL_NEW = "4.18.0-553.89.1.el8_10.x86_64", "4.18.0-553.el8_10.x86_64", "4.18.0-553.92.1.el8_10.x86_64"
PVE, PVE_NEW = "6.8.12-9-pve", "6.14.8-2-pve"
SAYS = "echo 'Reboot is required to fully utilize these updates.'; exit 1"


def server(tmp_path, shell, running, before=(), since=(), tool=None):
    """A server that runs this kernel, with others that were installed before and since it started."""
    lab = Lab(tmp_path, shell)
    lab.tool("uname", f"echo {running}")
    if tool:
        lab.tool("needs-restarting", tool)
    for k in (running, *before, *since):
        (tmp_path / "lib/modules" / k / "kernel").mkdir(parents=True)
    now, new = int(time.time()), "|".join(f"*/{k}/kernel" for k in since) or "-"
    lab.tool("stat", f'case "$3" in {new}) echo {now - 60} ;; *) echo {now - 9000} ;; esac')
    lab.file("proc/uptime", "3600.55 7000.10\n")
    return lab


def look(lab, os_id="debian"):
    """(status, evidence, detail) of UPD-004 and the mark of the probe, from what the collector prints on this server."""
    text = gate.files()["collect.sh"]
    part = lambda a, b: text[text.index(a):text.index(b, text.index(a))]  # noqa: E731
    r = lab.sh("export PATH=/bin\nhas() { command -v \"$1\" >/dev/null 2>&1; }\nlim() { shift; \"$@\"; }\nsec() { echo \"@@NS:$1\"; }\n"
               f"sec meta\necho uid=0\nsec os_release\necho ID={os_id}\nsec sshd\nsec health\n" + part('echo "rootfs_opts=', "if [ \"$SYSTEMD\" = 1 ]")
               + part("sec reboot\n", "sec autoupdates") + "sec kernel\necho running=$(uname -r)\n" + part('echo "installed=', 'echo "cpu_model='))
    facts, _ = parse.parse_all(r.stdout)
    res = checks.reboot_required(checks.Context(kind="linux", facts=facts))[0]
    return res.status, res.evidence, res.detail, facts["health"]["reboot_required"]


def reboots(lab, only=True):
    lab.tool("reboot", f"touch {lab.root}/rebooted")
    r = lab.run("reboot", {}, {"only_if_required": only})
    assert r.returncode == 0, r.stdout
    return "rebooting in" in r.stdout


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("running,before,since,required", [
    (PI, [PI_OTHER], [], False), (PI, [PI_OTHER], [PI_NEW, "6.12.34+rpt-rpi-v8"], True),
    ("6.1.0-30-amd64", ["6.1.0-30-rt-amd64"], [], False), ("6.1.0-30-amd64", ["6.1.0-29-amd64"], ["6.1.0-31-amd64"], True),
    (EL, [EL_FIRST], [], False), (EL, [EL_FIRST], [EL_NEW], True),
    (PVE, [PVE_NEW], [], False), (PVE, [], [PVE_NEW], True), (PVE_NEW, [PVE], [], False),
])
def test_a_kernel_counts_when_it_was_installed_since_the_start(tmp_path, shell, running, before, since, required):
    lab = server(tmp_path, shell, running, before, since)
    status, evidence, detail, probe = look(lab)
    assert (status, probe, reboots(lab)) == (("fail", True, True) if required else ("pass", False, False))
    if required:
        assert running in evidence and all(k in evidence for k in since)
    else:  # the other one is named, unless it is the older of the two
        assert (before[0] in detail) == (running != PVE_NEW)


@pytest.mark.parametrize("tool,status", [
    (SAYS, "fail"), ("echo 'Reboot is suggested to ensure that your system benefits from these updates.'; exit 1", "fail"),
    ("echo 'Reboot should not be necessary.'", "pass"), ("echo 'Error: Failed to load the plugin' >&2; exit 1", "na"), ("exit 2", "na"),
])
def test_an_error_of_the_package_manager_is_no_pending_reboot(tmp_path, tool, status):
    lab = server(tmp_path, "sh", EL, tool=tool)
    found = look(lab, "rocky")
    assert found[0] == status and found[3] is (status == "fail") and reboots(lab) is (status == "fail")
    assert reboots(lab, only=False)


def test_the_playbook_asks_like_the_collector():
    from novashield.remediation import playbooks
    find = lambda text: re.search(r"^new_kernels\(\) \{.*?^\}$", text, re.M | re.S)[0]  # noqa: E731
    assert find(playbooks.render(playbooks.get("reboot"), {"ssh_ports": [22], "facts": {}}, {}, "t")) == find(gate.files()["collect.sh"])


def test_the_time_of_a_directory_is_when_it_was_made(tmp_path):
    """No package manager can set it back: the real stat."""
    (tmp_path / "kernel").mkdir()
    subprocess.run(["touch", "-d", "2001-01-01", tmp_path / "kernel"], check=True)
    assert abs(int(subprocess.run(["stat", "-c", "%Z", tmp_path / "kernel"], capture_output=True, text=True).stdout) - time.time()) < 60


def test_reports_of_an_older_collector(tmp_path):
    def result(**reboot):
        return checks.reboot_required(checks.Context(kind="linux", facts={"reboot": {k: [v] for k, v in reboot.items()}}))[0]
    assert result(running=PVE, newest_module=PVE_NEW).status == "fail"
    assert result(running=PVE, newest_module=PVE, needs_restarting="0").status == "pass"
    assert result(running=PVE, newest_module=PVE, needs_restarting="1").status == "fail"
    assert result(running=PVE, newest_module=PVE, needs_restarting="124").status == "na"


# ----------------------------------------------------------------------------------- the automatic one


class Nights:
    """One server with auto-reboot: a night, what the restart did, and what the scan after it says."""

    def __init__(self, monkeypatch):
        self.jobs, self.sent, self.now = [], [], time.time() - 40 * 86400
        monkeypatch.setattr(runner, "start_job", lambda hid, pb, params, actor: self.jobs.append((hid, pb)))
        monkeypatch.setattr(notify, "notify", lambda event, sev, title, *a, **k: self.sent.append((k["host"], title)))
        monkeypatch.setattr(scheduler.time, "time", lambda: self.now)
        self.hid = add_host("nights", status="online", auto_reboot=True, options={"access": {"mode": "gate", "tier": "manage"}})
        with session_scope() as db:
            self.name = db.get(Host, self.hid).name
        self.booted = self.now - 9 * 86400
        self.scan("fail")

    def scan(self, status):
        at = utcnow() - timedelta(seconds=REAL() - self.now)
        with session_scope() as db:
            s = Scan(host_id=self.hid, status="done", started_at=at, finished_at=at, facts={"meta": {"uptime": str(self.now - self.booted)}})
            db.add(s)
            db.flush()
            db.add(Finding(scan_id=s.id, host_id=self.hid, check_id="UPD-004", category="updates", title="Reboot required", severity="medium", status=status))

    def night(self, after: str | None = "fail", restarts=True):
        """How many reboots this night has. ``after``: what the scan after it says (None: it fails)."""
        before = len(self.mine())
        for _ in range(3):
            scheduler.automation(DEFAULTS)
            self.now += 20
        n = len(self.mine()) - before
        if n and restarts:
            self.booted = self.now
        self.now += 90
        if after:
            self.scan(after)
        self.now += 86400
        return n

    def mine(self):
        return [j for j in self.jobs if j[0] == self.hid]


REAL = time.time


@pytest.fixture
def nights(monkeypatch):
    n = Nights(monkeypatch)
    yield n
    with session_scope() as db:
        db.query(Host).update({"auto_reboot": False})


def test_a_reboot_that_did_not_help_is_not_repeated(nights):
    assert [nights.night() for _ in range(6)] == [1, 0, 0, 0, 0, 0]
    assert [t for h, t in nights.sent if h == nights.name] == [f"{nights.name}: the automatic reboot did not help"]


def test_the_next_update_is_rebooted_for(nights):
    assert nights.night(after="pass") == 1 and nights.night(after="pass") == 0
    nights.scan("fail")
    assert nights.night(after="pass") == 1 and nights.sent == []
    # after one that did not help: when a scan has found none pending
    nights.scan("fail")
    assert [nights.night() for _ in range(3)] == [1, 0, 0]
    nights.scan("na")
    nights.scan("fail")
    assert nights.night() == 0
    nights.scan("pass")
    nights.scan("fail")
    assert nights.night(after="pass") == 1


def test_a_reboot_that_never_took_place_is_tried_again(nights):
    assert [nights.night(restarts=False) for _ in range(3)] == [1, 1, 1] and nights.sent == []


def test_nobody_knows_whether_it_helped_before_the_next_scan(nights):
    assert [nights.night(after=None) for _ in range(3)] == [1, 0, 0] and nights.sent == []
    nights.scan("fail")
    assert nights.night() == 0 and len(nights.sent) == 1
