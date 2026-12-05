# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
import shutil
import subprocess

import pytest

from novashield.remediation import playbooks as pbs

INFO = {"ssh_ports": [22, 2222], "user": "root", "cred_kind": "ssh_key", "ns_ip": "198.51.100.250",
        "facts": {"listening": [{"proto": "tcp", "port": 443, "exposed": True}, {"proto": "tcp", "port": 6379, "exposed": True}],
                  "containers": {"daemon": {"log-driver": "json-file"}}}}
PARAMS = {"kill_process": {"pid": 4242}, "custom_command": {"script": "echo hi"}}


@pytest.mark.parametrize("pid", sorted(pbs.PLAYBOOKS))
def test_every_playbook_renders_valid_shell(pid):
    script = pbs.render(pbs.PLAYBOOKS[pid], INFO, PARAMS.get(pid, {}), "abc123")
    assert script.startswith("NS_TOKEN=abc123\n")
    if shutil.which("sh"):
        subprocess.run(["sh", "-n"], input=script, text=True, check=True)
    if shutil.which("bash"):
        subprocess.run(["bash", "-n"], input=script, text=True, check=True)


def test_firewall_defaults_exclude_risky_ports():
    d = pbs._defaults_firewall(INFO)
    assert d["allow_tcp"] == "443"  # redis 6379 is never opened automatically
    script = pbs.render(pbs.PLAYBOOKS["firewall_policy"], INFO, {}, "t1")
    assert "198.51.100.250" in script and "arm_rollback" in script


@pytest.mark.parametrize("pid,info,params,msg", [
    ("ssh_hardening", {**INFO, "cred_kind": "password"}, {"disable_password_auth": True}, "lock it out"),
    ("ssh_hardening", INFO, {"root_login": "no"}, "lock it out"),
    ("firewall_policy", INFO, {"allow_tcp": "80; rm -rf /"}, "invalid port"),
    ("firewall_policy", {**INFO, "ns_ip": ""}, {"ssh_sources": "203.0.113.0/24"}, "unknown"),
    ("isolate_host", {**INFO, "ns_ip": ""}, {}, "unknown"),
    ("kill_process", INFO, {"pid": 1}, "pid"),
    ("auto_updates", INFO, {"reboot_time": "3am; reboot"}, "HH:MM"),
])
def test_safety_refusals(pid, info, params, msg):
    with pytest.raises(pbs.PlaybookError, match=msg):
        pbs.render(pbs.PLAYBOOKS[pid], info, params, "t2")


def test_injection_safe_quoting():
    script = pbs.render(pbs.PLAYBOOKS["fail2ban"], INFO, {"ignore_ips": "203.0.113.0/24"}, "t3")
    assert "ignoreip = 127.0.0.1/8 ::1 198.51.100.250/32 203.0.113.0/24" in script
    with pytest.raises(pbs.PlaybookError):
        pbs.render(pbs.PLAYBOOKS["fail2ban"], INFO, {"ignore_ips": "$(reboot)"}, "t3")
    with pytest.raises(pbs.PlaybookError):
        pbs.render(pbs.PLAYBOOKS["fail2ban"], INFO, {}, "bad token;")
