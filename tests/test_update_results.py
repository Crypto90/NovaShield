# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What the update playbooks report is what happened."""
import pytest

from novashield.remediation import playbooks as pbs
from playbook_lab import Lab

HIT = ("Hit:1 http://deb.example.test/debian trixie InRelease\nHit:2 http://security.example.test/debian-security trixie-security InRelease\n")


def apt(tmp_path, update=HIT, status=0, unattended=0, pending="", simulation=0, busy=0):
    lab = Lab(tmp_path)
    lab.file("update.txt", update)
    lab.file("pending.txt", pending)
    lab.tool("apt-get", f"""echo "$*" >> {tmp_path}/calls
case "$*" in
  check) n=$(cat {tmp_path}/n 2>/dev/null || echo 0); [ $n -ge {busy} ] || {{ echo $((n + 1)) > {tmp_path}/n; echo "E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 1"; exit 100; }} ;;
  update*) cat {tmp_path}/update.txt; exit {status} ;;
  *"-s "*) cat {tmp_path}/pending.txt; exit {simulation} ;;
  *) echo upgraded ;;
esac""")
    lab.tool("unattended-upgrade", f'echo "All upgrades installed"; echo unattended >> {tmp_path}/calls; exit {unattended}')
    return lab


@pytest.mark.parametrize("kw,code,text", [
    ({}, 0, "remaining security updates: 0"),
    ({"pending": "Inst openssl [1] (2 Debian-Security:13/stable-security [amd64])\nInst vim [1] (2 Debian:13/stable [amd64])\n"}, 0, "remaining security updates: 1"),
    ({"unattended": 1}, 1, "not everything could be updated"),
    ({"simulation": 100}, 1, "remaining security updates: unknown"),
    ({"update": "Err:1 http://security.example.test/debian-security trixie-security InRelease\nW: Failed to fetch http://security.example.test/x\n"}, 1, "could not be read"),
    ({"update": "E: The repository is broken\n", "status": 100}, 1, "could not be read"),
    ({"update": HIT + "Err:3 http://apps.example.test/debian stable InRelease\nW: Failed to fetch http://apps.example.test/debian/x\n"}, 0, "security updates are not among them"),
    ({"update": HIT + "E: The repository 'http://apps.example.test/debian stable Release' does not have a Release file.\n", "status": 100}, 0, "not among them"),
])
def test_security_updates_on_debian(tmp_path, kw, code, text):
    lab = apt(tmp_path, **kw)
    r = lab.run("security_updates", {})
    assert r.returncode == code and text in r.stdout and "unattended" in lab.file("calls"), r.stdout


def test_all_updates_say_when_a_source_is_missing(tmp_path):
    lab = apt(tmp_path, update=HIT + "Err:3 http://apps.example.test/debian stable InRelease\n")
    r = lab.run("all_updates", {})
    assert r.returncode == 1 and "upgraded" in r.stdout  # the others are up to date
    assert apt(tmp_path / "b").run("all_updates", {}).returncode == 0


def test_another_package_manager_may_finish_first(tmp_path):
    lab = apt(tmp_path, busy=3)
    r = lab.run("security_updates", {})
    assert r.returncode == 0 and r.stdout.count("waiting for it") == 1, r.stdout


@pytest.mark.parametrize("playbook", ["security_updates", "all_updates"])
@pytest.mark.parametrize("tool,status,code", [
    ("dnf", 1, 1), ("dnf", 0, 0), ("yum", 1, 1), ("apk", 99, 99), ("pacman", 1, 1), ("pacman", 10, 1),  # (10: not for this system)
    ("zypper", 0, 0), ("zypper", 102, 0), ("zypper", 103, 0), ("zypper", 106, 106), ("zypper", 4, 4),
])
def test_other_package_managers(tmp_path, playbook, tool, status, code):
    lab = Lab(tmp_path)
    lab.tool(tool, f"echo run >> {tmp_path}/runs; exit {status}")
    r = lab.run(playbook, {})
    assert r.returncode == code and len(lab.file("runs").splitlines()) == (2 if status == 103 else 1), r.stdout


@pytest.mark.parametrize("answer,code", [("echo enabled 1; echo pid 512", 0), ('echo "AUDIT_STATUS: enabled=1 flag=1 pid=512 rate_limit=0"', 0),
                                         ("echo enabled 1; echo pid 0", 1), ("exit 1", 10)])
def test_auditd_has_to_run(tmp_path, answer, code):
    lab = Lab(tmp_path)
    lab.file("proc/self/loginuid", "0")
    for t in ("dnf", "service", "augenrules"):
        lab.tool(t)
    lab.tool("auditctl", f'case "$1" in -s) {answer} ;; -l) echo "-w /etc/passwd -p wa -k identity" ;; esac')
    r = lab.run("auditd", {})
    assert r.returncode == code and ("active with 1 rules" in r.stdout) is (code == 0), r.stdout
    assert pbs.get("auditd").auto_safe


@pytest.mark.parametrize("ns,loginuid,cmdline,why", [
    ("pid:[4026531836]", True, "ro quiet", ""), (None, True, "ro audit=1", ""),
    ("pid:[4026532561]", True, "ro quiet", "this is a container"), ("pid:[4026531836]", False, "ro", "it was built without it"), ("pid:[4026531836]", True, "ro audit=0", "it was started with audit=0"),
])
def test_auditd_is_not_installed_where_the_kernel_does_not_audit(tmp_path, ns, loginuid, cmdline, why):
    """The package starts its service, and that it does not run was the next message."""
    lab = Lab(tmp_path)
    lab.file("proc/cmdline", cmdline + "\n")
    (tmp_path / "proc/self/ns").mkdir(parents=True)
    if ns:
        (tmp_path / "proc/self/ns/pid").symlink_to(ns)
    if loginuid:
        lab.file("proc/self/loginuid", "0")
    lab.tool("apt-get", f'echo "$*" >> {tmp_path}/apt; ! case "$*" in *auditd*) printf "#!/bin/sh\\necho enabled 1; echo pid 5\\n" > {lab.bin}/auditctl; chmod 755 {lab.bin}/auditctl; false ;; esac')
    for t in ("service", "augenrules"):
        lab.tool(t)
    r = lab.run("auditd", {})
    assert r.returncode == (10 if why else 0) and ("auditd" in lab.file("apt")) is not bool(why) and bool(lab.file("etc/audit/rules.d/50-novashield.rules")) is not bool(why), r.stdout
    assert not why or f"offers no auditing ({why}) - nothing was changed" in r.stdout
