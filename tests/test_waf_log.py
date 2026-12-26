# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The WAF's log on a server: whose it is, how large it gets, and that it goes with the WAF."""
import os
import shutil
import stat
import subprocess
import sys

import pytest
from novashield.remediation import playbooks as pbs
from waf_lab import LOG, NGINX_ON, Server

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="the playbook is for Linux servers")
FOLDER = "var/log/novashield-waf"


def mode(p):
    return stat.S_IMODE(os.lstat(p).st_mode)


@pytest.mark.parametrize("web", ["nginx", "apache"])
def test_the_folder_belongs_to_root_alone(tmp_path, web):
    s = Server(tmp_path, web)
    assert s.run().returncode == 0
    assert mode(s.root / FOLDER) == 0o750 and mode(s.root / LOG) == 0o640 and (s.root / LOG).is_file()
    owners = [c for c in s.called if c.startswith("chown")]
    assert owners and all(c.startswith("chown 0:0 ") for c in owners)


def test_hits_do_not_go_to_the_error_log_of_apache_as_well():
    """Nothing limits the size of that one. In the Location it counts for sites with a LogLevel of their own, too."""
    files = {web: pbs._waf_base("On", 1, 5, [], server=web) for web in ("nginx", "apache")}
    assert pbs.WAF_APACHE_LOG in files["apache"] and "LogLevel" not in files["nginx"]
    assert pbs.WAF_APACHE_LOG.splitlines() == ["LogLevel security2:crit", '<Location "/">', "  LogLevel security2:crit", "</Location>"]


def test_only_plain_files_stay_in_the_folder(tmp_path):
    s = Server(tmp_path, "nginx")
    other, second = s.write("etc/other", "other\n"), s.write("etc/second", "second\n")
    s.write(FOLDER + "/kept", "text\n")
    (s.root / LOG).symlink_to(other)
    os.link(second, s.root / FOLDER / "audit.log.1")
    assert s.run().returncode == 0
    assert not (s.root / LOG).is_symlink() and s.text(LOG) == "" and other.read_text() == "other\n" and mode(other) != 0o640
    assert sorted(os.listdir(s.root / FOLDER)) == ["audit.log", "kept"] and mode(second) != 0o640
    # the folder itself as a link
    s = Server(tmp_path / "2", "nginx")
    (tmp_path / "2" / FOLDER).symlink_to(tmp_path / "2" / "etc", target_is_directory=True)
    assert s.run().returncode == 0 and not (s.root / FOLDER).is_symlink() and not (s.root / "etc/audit.log").exists()


def test_nginx_starts_again_when_it_writes_to_another_file(tmp_path):
    s = Server(tmp_path, "nginx")
    s.run()
    assert not [c for c in s.called if c.startswith("service")]  # a reload is enough
    link = s.root / "proc/11/fd/5"
    link.unlink()
    link.symlink_to(s.write("etc/other", ""))
    s.run()
    assert "service nginx restart" in s.called and os.readlink(link) == str(s.root / LOG)


def test_what_is_in_the_log_already_stays(tmp_path):
    s = Server(tmp_path, "nginx")
    s.write(LOG, "one\n")
    s.run()
    assert s.text(LOG) == "one\n"


def test_the_log_has_an_upper_size(tmp_path):
    s = Server(tmp_path, "nginx")
    s.run()
    assert s.text("etc/cron.d/novashield-waf-log").startswith("* * * * * root ")
    log, tool = s.root / LOG, s.text("usr/local/sbin/novashield-waf-log")
    with open(log, "a") as f:  # what the web server does: it goes on in the file it has open
        os.truncate(log, 50 * 1024 * 1024)
        assert s.shell(tool).returncode == 0 and log.stat().st_size == 50 * 1024 * 1024
        f.write("newest line\n")
        f.flush()
        assert s.shell(tool).returncode == 0 and log.stat().st_size == 0
        f.write("next line\n")
    old = s.root / (LOG + ".1")
    assert log.read_text() == "next line\n" and old.stat().st_size == 10 * 1024 * 1024 and mode(old) == 0o600
    assert old.read_bytes().endswith(b"newest line\n")


def test_with_systemd_a_service_watches_the_size(tmp_path):
    s = Server(tmp_path, "nginx")
    (s.root / "run/systemd/system").mkdir(parents=True)
    (s.root / "etc/systemd/system").mkdir(parents=True)
    s.write("bin/systemctl", f'#!/bin/sh\necho "systemctl $*" >> {s.calls}\n').chmod(0o755)
    s.run()
    assert "novashield-waf-log watch" in s.text("etc/systemd/system/novashield-waf-log.service")
    assert "systemctl restart novashield-waf-log" in s.called and not (s.root / "etc/cron.d/novashield-waf-log").exists()
    s.run(action="remove")
    assert "systemctl disable --now novashield-waf-log" in s.called and not (s.root / "etc/systemd/system/novashield-waf-log.service").exists()


@pytest.mark.parametrize("web", ["nginx", "apache"])
def test_removing_the_waf_removes_its_log(tmp_path, web):
    s = Server(tmp_path, web)
    s.run()
    s.write(LOG + ".1", "older\n")
    r = s.run(action="remove")
    assert r.returncode == 0, r.stderr
    left = [str(p) for p in s.root.rglob("*") if "novashield" in p.name and "backups" not in str(p)]
    assert [p for p in left if not p.endswith("/novashield")] == []


def test_two_web_servers_share_the_log(tmp_path):
    s = Server(tmp_path, "nginx", "apache")
    assert s.run(server="apache").returncode == 0
    s.write("etc/nginx/conf.d/site.conf", "nonsense\n")
    assert s.run(server="nginx").returncode == 1 and (s.root / LOG).exists()  # Apache still writes to it
    assert (s.root / "etc/cron.d/novashield-waf-log").exists()


@pytest.mark.skipif(not shutil.which("cksum"), reason="no cksum")
def test_the_size_check_is_no_new_autostart(tmp_path):
    """The next scan names a new cron job or service, but not the one that came with the WAF."""
    from novashield.scanner import checks

    s = Server(tmp_path, "nginx")
    s.run()
    path = "/etc/cron.d/novashield-waf-log"
    job = s.text(path[1:]).replace(str(s.root), "")
    entry = lambda text: f"{path}|{subprocess.run(['cksum'], input=text, capture_output=True, text=True).stdout.split()[0]}"  # noqa: E731

    def found(**persistence):
        ctx = checks.Context(kind="linux", facts={"persistence": persistence}, previous={"sshd": {}, "persistence": {}})
        return next(r.status for r in checks.drift(ctx) if r.check_id == "CHG-004")
    assert found(cron=[entry(job)]) == "pass" and found(enabled_units=["novashield-waf-log.service"]) == "pass"
    assert found(cron=[entry(job + "* * * * * root /srv/other\n")]) == found(cron=["/etc/cron.d/other|1"]) == found(enabled_units=["other.service"]) == "warn"


def test_a_first_installation_that_fails_leaves_nothing(tmp_path):
    s = Server(tmp_path, "nginx")
    s.write("etc/nginx/conf.d/site.conf", "nonsense\n")
    r = s.run()
    assert r.returncode == 1 and "restoring the previous state" in r.stdout
    assert not (s.root / NGINX_ON).exists() and not (s.root / "etc/nginx/novashield-waf").exists() and not (s.root / FOLDER).exists()
