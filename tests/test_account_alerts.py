# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Alerts about accounts: failed sudo and su of anybody, changed passwords, and what gives an account the rights of root."""
import subprocess

import pytest

from gate_lab import SHELLS, Lab
from novashield import gate, realtime, shield
from test_collector_limits import _end, _read_lines
from test_live_stream_limits import host  # noqa: F401

AT = "2026-12-22T12:00:00+00:00 server1 "


def _told(host, monkeypatch, *lines):  # noqa: F811
    """(severity, title, message) of the alerts these lines of the stream lead to."""
    got = []
    monkeypatch.setattr(realtime, "notify", lambda event, sev, title, msg="", **k: got.append((sev, title.partition(" on live-")[0], msg)))
    realtime.agent_push(host.id, "\n".join(lines))
    return got


@pytest.mark.parametrize("line,severity,title", [
    ("useradd[9]: new user: name=eve, UID=1002, GID=1002, home=/home/eve", "high", "New user account created: eve"),
    ("useradd[9]: new user: name=eve, UID=0, GID=0, home=/root", "critical", "User eve was given the rights of root (UID 0)"),
    ("usermod[9]: change user 'eve' UID from '1002' to '0'", "critical", "User eve was given the rights of root (UID 0)"),
    ("usermod[9]: add 'eve' to group 'sudo'", "high", "User eve added to privileged group sudo"),
    ("usermod[9]: add 'eve' to group 'disk'", "high", "User eve added to privileged group disk"),
    ("gpasswd[9]: user eve added by root to group sudo", "high", "User eve added to privileged group sudo"),
    ("gpasswd[9]: members of group docker set by root to bob,eve", "high", "Members of privileged group docker are now bob,eve"),
    ("usermod[9]: change user 'backup' shell from '/usr/sbin/nologin' to '/bin/bash'", "medium", "Account backup can sign in now (shell /bin/bash)"),
    ("usermod[9]: change user 'backup' password", "medium", "Password changed for backup"),
    ("chpasswd[9]: pam_unix(chpasswd:chauthtok): password changed for backup", "medium", "Password changed for backup"),
    ("sudo[191]:      bob : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id", "medium", "Failed sudo password for bob"),
    ("sudo:      bob : 1 incorrect password attempt ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id", "medium", "Failed sudo password for bob"),
    ("sudo[191]:      bob : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root", "medium", "bob tried sudo without the right to use it"),
    ("su[9]: FAILED SU (to root) bob on pts/0", "medium", "Failed su to root by bob"),
])
def test_what_is_told(host, monkeypatch, line, severity, title):  # noqa: F811
    assert [t[:2] for t in _told(host, monkeypatch, f"S {AT}{line}")] == [(severity, title)]


@pytest.mark.parametrize("line", [
    "usermod[9]: change user 'bob' UID from '1002' to '1003'", "usermod[9]: change user 'bob' shell from '/bin/sh' to '/bin/bash'",
    "usermod[9]: change user 'bob' shell from '/usr/sbin/nologin' to '/bin/false'", "gpasswd[9]: user bob added by root to group games",
    "sudo[9]:      bob : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/true",
    "sudo[9]: pam_unix(sudo:auth): authentication failure; logname= uid=1000 euid=0 tty=/dev/pts/0 ruser=bob rhost=  user=bob",  # typed wrong once
    # sudo writes what somebody typed into its line: only its own words count
    "sudo[9]:      bob : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/echo new user: name=eve, UID=0,",
    "sudo[9]:      bob : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/echo x : 3 incorrect password attempts",
    "su[9]: useradd[9]: new user: name=eve, UID=0,",
])
def test_what_is_not_told(host, monkeypatch, line):  # noqa: F811
    assert _told(host, monkeypatch, f"S {AT}{line}") == []


def test_lines_anybody_can_write_say_nothing_else(host, monkeypatch):  # noqa: F811
    """They come with a letter of their own: they never count as an attack, and only su, sudo and passwd are believed."""
    scored = []
    monkeypatch.setattr(shield, "ingest", lambda db, h, events, *a: scored.extend(events) or shield.IngestResult())
    got = _told(host, monkeypatch, f"P {AT}su[9]: FAILED SU (to root) bob on pts/0", f"P {AT}sudo[9]:      bob : user NOT in sudoers ; TTY=pts/0",
                f"P {AT}passwd[9]: pam_unix(passwd:chauthtok): password changed for bob",
                f"P {AT}sudo[9]: pam_unix(sudo:auth): authentication failure; logname= uid=1000 euid=0 tty=/dev/pts/0 ruser=carl rhost=  user=carl",
                f"P {AT}sshd[9]: Failed password for root from 203.0.113.9 port 4711 ssh2", f"P {AT}useradd[9]: new user: name=eve, UID=0,",
                f"P {AT}usermod[9]: change user 'eve' UID from '1' to '0'", f"P {AT}kernel: Out of memory: Killed process 77 (mysqld)")
    assert [t[1] for t in got] == ["Failed su to root by bob", "bob tried sudo without the right to use it", "Password changed for bob", "Failed sudo password for carl"]
    assert scored == []


def test_one_event_is_one_alert(host, monkeypatch):  # noqa: F811
    """usermod writes a line for each of its files, and what root does with sudo, su and passwd is in both parts of the stream."""
    got = _told(host, monkeypatch, f"S {AT}usermod[9]: add 'eve' to group 'sudo'", f"S {AT}usermod[9]: add 'eve' to shadow group 'sudo'",
                f"S {AT}passwd[9]: pam_unix(passwd:chauthtok): password changed for bob", f"P {AT}passwd[9]: pam_unix(passwd:chauthtok): password changed for bob")
    assert [t[1] for t in got] == ["User eve added to privileged group sudo", "Password changed for bob"]


def test_a_command_that_was_typed_is_not_passed_on(host, monkeypatch):  # noqa: F811
    ((_, _, message),) = _told(host, monkeypatch, f"S {AT}sudo[9]:      bob : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/mysql -psecret -e x")
    assert message.endswith("COMMAND=/usr/bin/mysql")


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("rs", [False, True], ids=["sudo", "sudo-rs"])
def test_failed_attempts_of_every_account_are_in_the_stream(tmp_path, shell, rs):
    """journald notes the account that started sudo, not root: the filter for root's lines never matches them."""
    lab = Lab(tmp_path, shell)
    lab.conf(TIER="monitor")
    lines = [f"{AT}su[9]: FAILED SU (to root) bob on pts/0", f"{AT}sudo[9]:      bob : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id secret",
             f"{AT}sudo[9]: pam_unix(sudo:auth): authentication failure; logname= uid=1000 euid=0 tty=/dev/pts/0 ruser=carl rhost=  user=carl",
             f"{AT}sudo[9]:     carl : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/mysql -psecret", f"{AT}sudo[9]: pam_unix(sudo:session): session opened for user root",
             f"{AT}passwd[9]: pam_unix(passwd:chauthtok): password changed for bob"]
    (tmp_path / "lines").write_text("".join(l + "\n" for l in lines))
    lab.tool("journalctl", f'case "$*" in "-n 1 "*) ;; *_UID=0*) echo "root only"; exec sleep 600 ;; '
                           f'*"SYSLOG_IDENTIFIER=su SYSLOG_IDENTIFIER=sudo SYSLOG_IDENTIFIER=passwd"*) cat {tmp_path}/lines; exec sleep 600 ;; *) exec sleep 600 ;; esac', log=False)
    if rs:  # Ubuntu since 25.10: /usr/bin/sudo leads to /usr/lib/cargo/bin/sudo
        (tmp_path / "cargo").mkdir()
        (lab.bin / "sudo").rename(tmp_path / "cargo/sudo")
        (lab.bin / "sudo").symlink_to(tmp_path / "cargo/sudo")
    lab.install("watch.sh", gate.files()["watch.sh"])
    p = subprocess.Popen(lab.argv("watch"), env=lab.env(), stdout=subprocess.PIPE, text=True, start_new_session=True)
    try:
        want = [f"P {lines[0]}", f"P {lines[1].partition(' ; COMMAND')[0]}", *([f"P {lines[2]}"] if rs else []), f"P {lines[5]}"]
        assert _read_lines(p, "P ", len(want)) == want
    finally:
        _end(p)
