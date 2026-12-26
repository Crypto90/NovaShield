# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""A change that can cut the connection is kept when NovaShield gets in again, and undone otherwise - one of the two, never both."""
import asyncio
import os
import shutil
import subprocess
from datetime import timedelta

import pytest

from gate_lab import SHELLS
from novashield import engine
from novashield.connectors.ssh import SSHError
from novashield.db import session_scope
from novashield.models import Host, Job, utcnow
from novashield.remediation import playbooks as pbs
from novashield.remediation import runner
from playbook_lab import Lab
from test_firewall_policy import NS, in_force, server


class Conn:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return None


@pytest.fixture
def job(monkeypatch):
    """Runs a playbook as a job against a lab. ``connect``: what each connection does (an exception to raise, or something to call)."""
    sent, made = [], []

    def start(lab, playbook, params=None, connect=(), actor="admin", host=None):
        todo = list(connect)

        async def open_host(host_id, purpose="scan"):
            if purpose == "verify" and todo:
                x = todo.pop(0)
                if isinstance(x, Exception):
                    raise x
                x()
            return Conn()

        async def stream_root(conn, access, script, on_output, timeout=0, what=""):
            r = await asyncio.to_thread(lab.sh, script)
            await on_output(r.stdout)
            return type("R", (), {"exit_status": r.returncode})()

        async def run_root(conn, access, script, timeout=0, what=""):
            return type("R", (), {"stdout": lab.sh(script).stdout, "stderr": ""})()

        async def nothing(*a, **k):
            waits.append(a[0]) if a else None
        waits = []
        monkeypatch.setattr(engine, "open_host", open_host)
        monkeypatch.setattr(engine, "stream_root", stream_root)
        monkeypatch.setattr(engine, "run_root", run_root)
        monkeypatch.setattr(engine, "scan_host", lambda *a, **k: nothing())
        monkeypatch.setattr(runner.asyncio, "sleep", nothing)
        monkeypatch.setattr(runner, "notify", lambda *a, **k: sent.append((*a[:3], k.get("heard"))))
        with session_scope() as db:
            if host is None:
                h = Host(name=f"confirm-{len(made)}", address="192.0.2.70", observed_source_ip=NS)
                db.add(h)
                db.flush()
                host = h.id
                made.append(host)
            j = Job(host_id=host, playbook=playbook, params=params or {}, status="queued", triggered_by=actor)
            db.add(j)
            db.flush()
            jid = j.id
        asyncio.run(runner.run_job(jid))
        with session_scope() as db:
            j = db.get(Job, jid)
            return type("Done", (), {"status": j.status, "output": j.output, "host": host, "waits": waits, "sent": sent})
    yield start
    with session_scope() as db:
        db.query(Job).filter(Job.host_id.in_(made)).delete()
        db.query(Host).filter(Host.id.in_(made)).delete()


def timers(lab):
    return sorted(p.name for p in (lab.root / "run").glob("novashield-rollback*"))


def fire_all(lab):
    for f in (lab.root / "run").glob("novashield-rollback-*.sh"):
        lab.fire(f.stem.rpartition("-")[2])


def test_a_confirmed_change_stays(tmp_path, job):
    lab = server(tmp_path)
    j = job(lab, "firewall_policy")
    assert j.status == "success" and "change confirmed" in j.output and timers(lab) == []
    fire_all(lab)
    assert in_force(lab)


def test_a_confirmation_after_the_undo_is_none(tmp_path, job):
    lab = server(tmp_path)
    j = job(lab, "firewall_policy", connect=[lambda: fire_all(lab)])
    assert j.status == "rolled_back" and "took too long" in j.output and "confirmed, automatic" not in j.output and in_force(lab) is None


def test_one_lost_connection_is_no_failure(tmp_path, job):
    lab = server(tmp_path)
    j = job(lab, "firewall_policy", connect=[SSHError("timeout"), SSHError("timeout")])
    assert j.status == "success" and in_force(lab)
    lab = server(tmp_path / "b")
    j = job(lab, "firewall_policy", connect=[SSHError("timeout")] * 3)
    assert j.status == "rolled_back" and "could NOT reconnect" in j.output and len(timers(lab)) == 1
    fire_all(lab)
    assert in_force(lab) is None


def test_the_answer_to_a_confirmation_may_get_lost(tmp_path, job, monkeypatch):
    lab = server(tmp_path)
    real, lost = lab.sh, []

    def sh(script, *a, **k):
        r = real(script, *a, **k)
        if "novashield-confirmed" in script and "arm_rollback" not in script and not lost:
            lost.append(1)
            raise SSHError("connection lost")
        return r
    monkeypatch.setattr(lab, "sh", sh)
    j = job(lab, "firewall_policy")
    assert lost and j.status == "success" and in_force(lab)


@pytest.mark.parametrize("shell", SHELLS)
def test_the_timer_of_an_earlier_job_does_not_touch_the_next_one(tmp_path, job, shell):
    lab = server(tmp_path, shell)
    first = job(lab, "firewall_policy", {"allow_tcp": "80"}, connect=[SSHError("timeout")] * 3)
    old = timers(lab)
    assert first.status == "rolled_back" and len(old) == 1
    lab.tool("sleep", f'f={tmp_path}/run/{old[0]}; [ ! -f $f ] || sh $f now')  # while the next job waits, the time of the first is up
    second = job(lab, "firewall_policy", {"allow_tcp": "443"})
    assert second.status == "success" and "waiting until that is over" in second.output
    fire_all(lab)
    ports = {r[2] for r in in_force(lab)["rules"]}
    assert "443" in ports and "80" not in ports and timers(lab) == []


def test_a_script_that_fails_after_arming_says_what_happens(tmp_path, job):
    lab = server(tmp_path)
    lab.tool("ufw", 'case "$1" in status) echo "Status: inactive" ;; *) exit 0 ;; esac')
    j = job(lab, "firewall_policy")
    assert j.status == "failed" and "ufw did not start - putting the earlier state back" in j.output and timers(lab) == []


def test_nothing_is_changed_without_a_way_back(tmp_path):
    lab = server(tmp_path)
    lab.tool("chmod", 'case "$*" in *novashield-rollback*) exit 1 ;; esac')
    r = lab.run("firewall_policy", {"ns_ip": NS})
    assert r.returncode == 1 and "nothing was changed" in r.stdout and in_force(lab) is None and timers(lab) == []


def test_isolation_is_confirmed_after_the_neighbours_were_looked_up_again(tmp_path, job):
    lab = Lab(tmp_path)
    lab.tool("nft", f'echo "$*" >> {tmp_path}/nft; [ "$1" != list ]')
    j = job(lab, "isolate_host")
    assert j.status == "success" and j.waits[:3] == [3, 60, 15] and timers(lab) == []
    assert "dead-man's switch armed (240s)" in j.output  # long enough for that
    j = job(lab, "isolate_host", connect=[lambda: None] + [SSHError("timeout")] * 3)
    assert j.status == "rolled_back"


def test_a_job_that_changes_nothing_needs_no_confirmation(tmp_path, job):
    lab = Lab(tmp_path)
    j = job(lab, "sysctl_hardening")  # (no setting of the profile exists there)
    assert j.status == "success" and "nothing to do" in j.output and "verifying" not in j.output


# --------------------------------------------------------------------------------------------- by hand


def test_scripts_for_a_person_say_how_to_keep_the_change(tmp_path, monkeypatch):
    with session_scope() as db:
        h = Host(name="by-hand", address="192.0.2.71", observed_source_ip=NS)
        db.add(h)
        db.flush()
        hid = h.id
    a, b = (runner.preview(hid, "firewall_policy", {"allow_tcp": "80"}) for _ in range(2))
    with session_scope() as db:
        db.query(Host).filter(Host.id == hid).delete()
    assert a["script"] != b["script"] and "NS_MANUAL=1\n" in a["script"] and isinstance(a["notes"], list)
    lab = server(tmp_path)
    r = lab.sh(a["script"])
    assert r.returncode == 0 and r.stdout.strip().endswith("316 seconds after it was started.") and "sleep 316" in lab.timer(a["script"][9:20]).read_text()
    keep = next(l for l in r.stdout.splitlines() if "keep the change" in l).partition("command:")[2].strip()
    assert lab.sh(f"PATH={lab.bin}; {keep}").returncode == 0 and timers(lab) == [] and in_force(lab)
    job_script = pbs.render(pbs.get("firewall_policy"), {"ssh_ports": [22], "ns_ip": NS, "facts": {}}, {"allow_tcp": "80"}, "t1")
    assert "NS_MANUAL=1\n" not in job_script


def by_hand(tmp_path, **params):
    """The isolation as a person starts it, and what nft gets."""
    lab = Lab(tmp_path)
    lab.tool("nft", f'[ "$1" != -f ] || {{ echo LOADED; cat "$2" > {tmp_path}/table; }}; [ "$1" != list ]')
    return lab, pbs.render(pbs.get("isolate_host"), {"ns_ip": NS}, params, "t1", manual=True)


@pytest.mark.skipif(not os.path.exists("/proc/self/environ"), reason="no /proc")
@pytest.mark.parametrize("address,rule", [("203.0.113.9", "ip saddr 203.0.113.9 accept"), ("2001:db8:7::1:2", "ip6 saddr 2001:db8:7::/64 accept")])
def test_an_isolation_by_hand_leaves_the_person_connected(tmp_path, address, rule):
    lab, script = by_hand(tmp_path)
    script = lab.redirect(script).replace(f"{tmp_path}/proc/", "/proc/")
    (lab.bin / "sshd").symlink_to(shutil.which("dash") or shutil.which("bash"))  # the name counts
    # (sudo takes the address out of the environment)
    r = subprocess.run([str(lab.bin / "sshd"), "-c", f"SSH_CONNECTION='{address} 50000 {NS} 22' sh -c 'env -u SSH_CONNECTION sh -s; echo \"ends: $?\"'; true"], input=script,
                       env={"PATH": str(lab.bin)}, capture_output=True, text=True, timeout=60)
    assert "ends: 0" in r.stdout and rule in lab.file("table") and rule.replace("saddr", "daddr") in lab.file("table"), r.stdout + r.stderr
    before = r.stdout[:r.stdout.index("LOADED")]  # the last thing somebody reads whose connection is cut
    assert "in 10 seconds" in before and address[:9] in before and "nft delete table inet novashield_isolate" in before
    assert "HOST ISOLATED" in r.stdout and timers(lab) == []  # it does not end by itself


HERE, EARLIER = "203.0.113.9 50000 198.51.100.1 22", "192.0.2.250 40000 198.51.100.1 22"


@pytest.mark.parametrize("parents,rule", [
    ([("sh", ""), ("sudo", ""), ("bash", HERE), ("sshd", ""), ("sshd", "")], "203.0.113.9"), ([("sh", HERE), ("sshd-session", "")], "203.0.113.9"),
    ([("sh", EARLIER), ("bash", HERE), ("sshd", "")], "203.0.113.9"),  # what sshd said counts, not what somebody made of it
    ([("sh", ""), ("sudo", EARLIER), ("sshd", "")], ""),  # (such a connection does not exist)
    ([("sh", EARLIER), ("bash", EARLIER), ("tmux: server", EARLIER)], ""), ([("sh", ""), ("sudo", ""), ("bash", EARLIER), ("screen", EARLIER)], ""),  # started from there once
])
def test_whose_address_stays_connected(tmp_path, parents, rule):
    lab, script = by_hand(tmp_path)
    for i, (name, ssh) in enumerate(parents):
        lab.file(f"proc/{50 - i}/comm", f"{name}\n")
        lab.file(f"proc/{50 - i}/environ", f"HOME=/root\0SSH_CONNECTION={ssh}\0" if ssh else "HOME=/root\0")
        lab.file(f"proc/{50 - i}/status", f"Name:\t{name}\nPPid:\t{49 - i if i + 1 < len(parents) else 1}\n")
    lab.tool("ss", "echo 'Recv-Q Send-Q Local Address:Port  Peer Address:Port Process'; echo '0 36 [::ffff:198.51.100.1]:22 [::ffff:203.0.113.9]:50000 '")
    assert "_p=$$;" in script
    r = lab.sh(script.replace("_p=$$;", "_p=50;"))
    assert (r.returncode, "nothing was changed" in r.stdout) == ((0, False) if rule else (1, True)), r.stdout
    assert ("ip saddr 203.0.113.9 accept" in lab.file("table")) == bool(rule) and "192.0.2.250" not in lab.file("table") + r.stdout


def test_an_isolation_by_hand_cuts_nobody_off_unasked(tmp_path):
    lab, script = by_hand(tmp_path)
    r = lab.sh(script)
    assert r.returncode == 1 and "nothing was changed" in r.stdout and "Also allow" in r.stdout and not lab.file("table")
    lab, script = by_hand(tmp_path / "2", also_allow="192.0.2.7")
    assert lab.sh(script).returncode == 0 and "ip saddr 192.0.2.7/32 accept" in lab.file("table")
    pb = pbs.get("isolate_host")
    assert "Also allow" in pb.notes_for({"ns_ip": NS}, {})[0] and pb.notes_for({"ns_ip": NS}, {"also_allow": "192.0.2.7"}) == []


# --------------------------------------------------------------------------------------------- messages of the automation


def test_the_automation_reports_a_failure_once_and_its_end(tmp_path, job):
    lab = Lab(tmp_path)
    lab.tool("dnf", 'echo "Error: Failed to download metadata"; exit 1')
    j = job(lab, "security_updates", actor="automation")
    job(lab, "security_updates", actor="automation", host=j.host)
    job(lab, "security_updates", actor="automation", host=j.host)
    assert [s[1] for s in j.sent] == ["high"] and j.status == "failed"
    lab.tool("dnf")
    job(lab, "security_updates", actor="automation", host=j.host)
    job(lab, "security_updates", actor="automation", host=j.host)
    assert [(s[1], s[3]) for s in j.sent] == [("high", ""), ("low", "high"), ("low", "")]  # its end is for everybody who was told
    lab.tool("dnf", "exit 1")
    for _ in range(2):  # a person sees the result of every run
        job(lab, "security_updates", host=j.host)
    assert [s[1] for s in j.sent[3:]] == ["high", "high"]


def test_a_failure_of_the_automation_after_the_last_one_was_repaired_is_a_new_one(tmp_path, job):
    lab = Lab(tmp_path)

    def run(works, actor="automation", host=None):
        lab.tool("dnf", "exit 0" if works else "exit 1")
        return job(lab, "security_updates", actor=actor, host=host)
    j = run(False)
    run(True, "admin", j.host)  # somebody repaired it and started the playbook by hand
    run(False, host=j.host)
    run(False, host=j.host)
    assert [s[1] for s in j.sent] == ["high", "low", "high"]
    run(True, "admin", j.host)
    run(True, host=j.host)
    assert [s[1] for s in j.sent[3:]] == ["low", "low"]
    run(False, host=j.host)
    with session_scope() as db:  # repaired on the server itself: there was nothing to do for a while
        for x in db.query(Job).filter(Job.host_id == j.host):
            x.finished_at -= timedelta(days=9)
    run(False, host=j.host)
    assert [s[1] for s in j.sent[5:]] == ["high", "high"]
    with session_scope() as db:  # a run that NovaShield's restart ended says nothing about it
        db.add(Job(host_id=j.host, playbook="security_updates", params={}, status="aborted", triggered_by="automation", finished_at=utcnow()))
    run(False, host=j.host)
    assert len(j.sent) == 7


# --------------------------------------------------------------------------------------------- the scripts themselves


@pytest.mark.parametrize("playbook,params", [
    ("firewall_policy", {}), ("firewall_policy", {"ssh_sources": "10.8.0.0/24, 2001:db8::/48", "allow_tcp": "80,443", "allow_udp": "53", "reset_existing": True}),
    ("firewall_policy", {"ssh_sources": "anywhere"}), ("ssh_hardening", {}), ("ssh_hardening", {"disable_password_auth": True, "root_login": "no", "strong_crypto": False}),
    ("sysctl_hardening", {}), ("sysctl_hardening", {"action": "remove"}), ("docker_hardening", {}), ("docker_hardening", {"no_new_privileges": True, "restart_daemon": True, "live_restore": False}),
    ("isolate_host", {}), ("isolate_host", {"also_allow": "192.0.2.7 2001:db8:5::/64"}), ("release_isolation", {}), ("security_updates", {}), ("all_updates", {"autoremove": True}),
    ("auditd", {}), ("release_upgrade", {"confirm": "UPGRADE"}), ("release_upgrade", {"confirm": "UPGRADE", "reboot": False}),
])
@pytest.mark.parametrize("manual", [False, True])
def test_every_variant_is_plain_shell(playbook, params, manual):
    info = {"ssh_ports": [22, 2222], "ns_ip": "2001:db8:1::2", "user": "novashield", "cred_kind": "ssh_key", "facts": {}, "os": {"id": "debian", "version_id": "12"}}
    script = pbs.render(pbs.get(playbook), info, params, "t1", manual=manual)
    for shell in {"sh", *SHELLS, *(["bash"] if shutil.which("bash") else [])}:
        subprocess.run([shell, *(["ash"] if shell == "busybox" else []), "-n"], input=script, text=True, check=True)
    assert "@NETS@" not in script and "{{" not in script.replace("{{.Swarm.LocalNodeState}}", "")
