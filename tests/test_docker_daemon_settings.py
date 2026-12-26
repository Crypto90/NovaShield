# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The Docker playbook changes its own settings in the daemon.json that is there, and only ones dockerd can start with."""
import json
import shutil

import pytest

from novashield.remediation import playbooks as pbs
from novashield.scanner import checks
from novashield.scanner.parse import parse_containers
from playbook_lab import Lab

F = "etc/docker/daemon.json"
LIVE = {"data-root": "/srv/docker", "insecure-registries": ["reg.example.test:5000"], "log-opts": {"tag": "x", "max-size": "1g"}, "hosts": ["fd://"]}


def server(tmp_path, swarm="inactive", tool="python3", live=LIVE, args=""):
    lab = Lab(tmp_path)
    if path := shutil.which(tool):
        (lab.bin / tool).symlink_to(path)
    else:
        pytest.skip(f"no {tool} here")
    lab.tool("docker", f"echo {swarm}" if swarm else "exit 1")
    lab.tool("dockerd", f'case "$1" in --help) echo " --validate" ;; --validate) echo "$3" >> {tmp_path}/validated; ! grep -q refuse "$3" ;; esac')
    lab.tool("systemctl", f'echo "$*" >> {tmp_path}/systemctl; case "$1" in cat) echo "ExecStart=/usr/bin/dockerd -H fd:// {args}" ;; restart) ! grep -q "20m" {tmp_path}/{F} || [ ! -f {tmp_path}/fails ] ;; esac')
    if live is not None:
        lab.file(F, json.dumps(live) if not isinstance(live, str) else live)
        (tmp_path / F).chmod(0o600)
    return lab


@pytest.mark.parametrize("tool", ["python3", "jq"])
def test_everything_else_in_the_file_stays(tmp_path, tool):
    lab = server(tmp_path, tool=tool)
    outdated = {"facts": {"containers": {"daemon": {"log-driver": "journald", "debug": True}}}}  # what a scan saw earlier does not matter
    r = lab.run("docker_hardening", outdated)
    assert r.returncode == 0, r.stdout
    assert json.loads(lab.file(F)) == {**LIVE, "log-opts": {"tag": "x", "max-size": "20m", "max-file": "5"}, "live-restore": True}
    assert (tmp_path / F).stat().st_mode & 0o777 == 0o600 and json.loads(lab.file("var/backups/novashield/daemon.json.t1")) == LIVE
    r = lab.run("docker_hardening", {}, token="t2")
    assert r.returncode == 0 and "has these settings already" in r.stdout and not (tmp_path / "var/backups/novashield/daemon.json.t2").exists()


@pytest.mark.parametrize("tool", ["python3", "jq"])
@pytest.mark.parametrize("swarm,live,want", [
    ("active", {}, None), ("pending", {"live-restore": True}, None), ("locked", {"live-restore": False}, False),
    ("", {"live-restore": True}, True), ("", {}, None), ("inactive", {}, True),
])
def test_live_restore_and_swarm(tmp_path, tool, swarm, live, want):
    lab = server(tmp_path, swarm=swarm, tool=tool, live=live)
    r = lab.run("docker_hardening", {})
    assert r.returncode == 0 and json.loads(lab.file(F)).get("live-restore") is want and json.loads(lab.file(F))["log-opts"], r.stdout


def test_a_stopped_docker_on_a_swarm_node(tmp_path):
    lab = server(tmp_path, swarm="", live={"data-root": f"{tmp_path}/srv", "live-restore": True})
    lab.file("srv/swarm/docker-state.json", "{}")
    r = lab.run("docker_hardening", {})
    assert r.returncode == 0 and "live-restore" not in json.loads(lab.file(F)), r.stdout


def test_options_of_the_command_line_stay_out_of_the_file(tmp_path):
    lab = server(tmp_path, live=None, args="--log-opt max-size=5m --live-restore")
    r = lab.run("docker_hardening", {}, {"no_new_privileges": True})
    assert r.returncode == 0 and json.loads(lab.file(F)) == {"no-new-privileges": True}, r.stdout


@pytest.mark.parametrize("text", ['{"a": ', '["x"]', '{"refuse": 1}'])
def test_nothing_changes_when_the_file_cannot_be_used(tmp_path, text):
    lab = server(tmp_path, live=text)
    r = lab.run("docker_hardening", {})
    assert r.returncode == 1 and lab.file(F) == text and "nothing was changed" in r.stdout and "reload" not in lab.file("systemctl"), r.stdout


def test_other_log_drivers_and_a_missing_file(tmp_path):
    lab = server(tmp_path, live={"log-driver": "journald"})
    assert lab.run("docker_hardening", {}).returncode == 0 and "log-opts" not in json.loads(lab.file(F))
    lab = server(tmp_path / "b", live=None)
    r = lab.run("docker_hardening", {})
    assert r.returncode == 0 and json.loads(lab.file(F)) == {"log-opts": {"max-size": "20m", "max-file": "5"}, "live-restore": True}, r.stdout


@pytest.mark.parametrize("live", [LIVE, None])
def test_a_docker_that_does_not_start_gets_its_file_back(tmp_path, live):
    lab = server(tmp_path, live=live)
    lab.file("fails", "")
    r = lab.run("docker_hardening", {}, {"restart_daemon": True})
    assert r.returncode == 1 and lab.file("systemctl").splitlines()[-2:] == ["restart docker"] * 2
    assert (json.loads(lab.file(F)) == LIVE) if live else not lab.file(F)


@pytest.mark.parametrize("tool", ["python3", "jq"])
def test_a_failed_start_without_a_change_leaves_the_file_alone(tmp_path, tool):
    lab = server(tmp_path, tool=tool)
    assert lab.run("docker_hardening", {}).returncode == 0
    settings = lab.file(F)
    lab.file("fails", "")
    r = lab.run("docker_hardening", {}, {"restart_daemon": True}, token="t2")
    assert r.returncode == 1 and "docker did not start" in r.stdout and lab.file(F) == settings and json.loads(settings)["data-root"] == LIVE["data-root"], r.stdout
    assert not list((tmp_path / "var/backups/novashield").glob("*.rejected"))


@pytest.mark.parametrize("params", [{"log_max_size": "20m\nEOF\nreboot"}, {"log_max_size": "many"}, {"log_max_file": 0.5}, {"log_max_file": "-1"}])
def test_values_docker_could_not_use(params):
    with pytest.raises(pbs.PlaybookError):
        pbs.render(pbs.get("docker_hardening"), {"facts": {}}, params, "t1")


def test_findings_about_the_daemon():
    def run(*lines):
        ctx = checks.Context(kind="linux", facts={"sshd": {}, "containers": parse_containers(list(lines))}, settings={}, threat_stats={}, vulns=[], osv_status="ok",
                             external=None, shield_enabled=False, previous=None)
        return {r.check_id: r for r in checks.run_checks(ctx)}
    assert not {"CTR-011", "CTR-012"} & run("runtime=docker|unreachable").keys()  # its configuration was not read
    r = run("runtime=docker|29.1", "swarm=active", 'daemon_json={"no-new-privileges":true}')
    assert r["CTR-012"].status == "pass" and r["CTR-011"].status == "fail"
    assert "live-restore" in run("runtime=docker|29.1", "swarm=inactive", 'daemon_json={"no-new-privileges":true}')["CTR-012"].detail
    assert "live-restore" in run("runtime=docker|29.1")["CTR-012"].detail  # from an older collector
