# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""set-tier, shield-off and uninstall on the server count for sessions of NovaShield that are open already."""
import os
import re
import signal
import subprocess
import time

import pytest

from gate_lab import SHELLS, Lab
from novashield import gate

DATA = gate.shield_data({"allow4": [], "allow6": [], "block4": ["203.0.113.0/24"], "block6": []}, [22], False, False)
TOKEN = re.compile(r"token=([a-z0-9]+)")


@pytest.fixture(params=SHELLS)
def lab(request, tmp_path):
    lab = Lab(tmp_path, request.param)
    lab.conf(TIER="protect")
    return lab


def _waiting(lab, *args):
    p = lab.open(*args)
    time.sleep(0.6)  # it has read the settings and waits for its data
    assert p.poll() is None, p.communicate()
    return p


def test_a_sync_is_loaded_and_confirmed(lab):
    r = lab.ssh("shield-sync", data=DATA)
    assert r.returncode == 0 and "203.0.113.0/24" in lab.table.read_text(), r.stderr
    assert (lab.etc / "shield.pending").stat().st_mode & 0o777 == 0o600  # for root only, like the rules themselves
    r = lab.ssh("shield-confirm", TOKEN.search(r.stdout).group(1))
    assert r.returncode == 0 and "shield confirmed" in r.stdout and (lab.etc / "shield.nft").read_text() == lab.table.read_text()
    assert (lab.etc / "shield.nft").stat().st_mode & 0o777 == 0o600
    assert (lab.etc / "shield.gate").stat().st_mode & 0o777 == 0o644  # NovaShield's account asks which gate has made them
    assert not [f.name for f in lab.etc.iterdir() if f.name.startswith(".")]


def test_data_that_waits_has_limits(lab):
    waiting = [_waiting(lab, "shield-sync") for _ in range(4)]
    try:
        r = lab.ssh("shield-sync", data=DATA)
        assert r.returncode == 5 and "other sessions are sending" in r.stderr and not lab.table.exists()
        waiting[0].communicate("", timeout=20)
        assert lab.ssh("shield-sync", data=DATA).returncode == 0
    finally:
        for p in waiting[1:]:
            p.communicate("", timeout=20)
    old = lab.etc / ".shield.abcdef"  # its session was killed
    old.write_text("mode drop\n")
    os.utime(old, (time.time() - 7200,) * 2)
    lab.install("gate", gate.files()["gate"].replace('receive "$D" 80000000', f'receive "$D" {len(DATA)}'))
    assert lab.ssh("shield-sync", data=DATA).returncode == 0 and not old.exists()
    r = lab.ssh("shield-sync", data=DATA + "\n")
    assert r.returncode == 4 and "MB of data" in r.stderr
    assert not [f.name for f in lab.etc.iterdir() if f.name.startswith(".")]


def test_shield_off_counts_for_an_open_sync(lab):
    p = _waiting(lab, "shield-sync")
    assert lab.run("shield-off").returncode == 0
    out, err = p.communicate(DATA, timeout=20)
    assert p.returncode == 7 and "switched off on this server" in err and "token=" not in out and not lab.table.exists()
    assert sorted(f.name for f in lab.etc.iterdir()) == ["gate.conf", "shield.disabled"]


def test_shield_off_counts_for_the_confirmation(lab):
    token = TOKEN.search(lab.ssh("shield-sync", data=DATA).stdout).group(1)
    (lab.etc / "shield.disabled").write_text("")
    r = lab.ssh("shield-confirm", token)
    assert r.returncode == 7 and not (lab.etc / "shield.nft").exists()
    assert lab.ssh("block", "60", "203.0.113.9").returncode == 7


def test_switched_off_while_the_rules_are_loaded(lab):
    lab.hook.write_text(f"touch {lab.etc}/shield.disabled\n")
    r = lab.ssh("shield-sync", data=DATA)
    assert r.returncode == 7 and "token=" not in r.stdout and not lab.table.exists() and not (lab.etc / "shield.pending").exists()


def test_a_lower_tier_counts_for_open_sessions(lab):
    first = lab.ssh("shield-sync", data=DATA)
    assert lab.ssh("shield-confirm", TOKEN.search(first.stdout).group(1)).returncode == 0
    confirmed = lab.table.read_text()
    p = _waiting(lab, "shield-sync")
    assert lab.run("set-tier", "monitor").returncode == 0
    out, err = p.communicate(DATA.replace("203.0.113.0", "198.51.100.0"), timeout=20)
    assert p.returncode == 77 and "needs access tier 'protect'" in err and lab.table.read_text() == confirmed
    # lowered while the rules are being loaded: the confirmed rules come back
    lab.conf(TIER="protect")
    lab.hook.write_text(f"echo TIER=monitor > {lab.etc}/gate.conf; rm -f {lab.hook}\n")
    r = lab.ssh("shield-sync", data=DATA.replace("203.0.113.0", "198.51.100.0"))
    assert r.returncode == 7 and lab.table.read_text() == confirmed and not (lab.etc / "shield.token").exists()


def test_a_script_is_not_started_after_the_tier_was_lowered(lab):
    lab.conf(TIER="manage")
    mark = lab.root / "ran"
    assert lab.ssh("run", data=f"echo ran > {mark}\nexit 3\n").returncode == 3 and mark.exists()
    mark.unlink()
    p = _waiting(lab, "run")
    assert lab.run("set-tier", "monitor").returncode == 0
    out, err = p.communicate(f"echo ran > {mark}\n", timeout=20)
    assert p.returncode == 77 and "needs access tier 'manage'" in err and not mark.exists()


def test_removal_counts_for_open_sessions(lab):
    lab.conf(TIER="manage")
    mark = lab.root / "ran"
    sync, run = _waiting(lab, "shield-sync"), _waiting(lab, "run")
    assert lab.run("uninstall").returncode == 0
    _, err = sync.communicate(DATA, timeout=20)
    assert sync.returncode == 126 and "was removed from this server" in err and not lab.table.exists()
    _, err = run.communicate(f"echo ran > {mark}\n", timeout=20)
    assert run.returncode == 126 and not mark.exists() and not lab.etc.exists() and not lab.lib.exists()


def test_the_log_stream_ends_when_novashield_is_removed(lab):
    lab.conf(TIER="monitor")
    p = lab.open("watch")
    try:
        assert p.stdout.readline().strip() in ("H", "READY") or p.stdout.readline()
        assert lab.run("uninstall").returncode == 0
        p.wait(timeout=20)
        end = time.time() + 5
        while time.time() < end and subprocess.run(["pgrep", "-g", str(p.pid)], capture_output=True).returncode == 0:
            time.sleep(0.2)
        assert subprocess.run(["pgrep", "-g", str(p.pid)], capture_output=True).returncode != 0  # nothing of it stays behind
    finally:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.communicate()


def test_a_configuration_edited_by_hand_can_be_changed(lab):
    conf = lab.etc / "gate.conf"
    start = "TIER=protect\nCOVER4=4\n# my networks\nPROTECT=192.0.2.0/24"  # an editor left no newline at the end
    for args, value in ((("set-tier", "monitor"), "TIER=monitor"), (("set-updates", "off"), "UPDATES=off"), (("set-cover", "2", "12"), "COVER6=12"),
                        (("set-pg-min", "3", "20", "200"), "PG_MIN=3,20,200")):
        conf.write_text(start)
        r = lab.run(*args)
        lines = conf.read_text().splitlines()
        assert r.returncode == 0 and lines[-1] == value and "PROTECT=192.0.2.0/24" in lines and "# my networks" in lines, r.stderr
        assert len([l for l in lines if l.startswith("TIER=")]) == 1 and conf.read_text().endswith("\n")
    conf.write_text(start)
    assert lab.ssh("lower", "monitor").returncode == 0
    assert conf.read_text() == start.replace("TIER=protect\n", "") + "\nTIER=monitor\n"
