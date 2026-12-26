# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The NovaShield gate: restricted, server-controlled access, data-only firewall sync, live health alarms."""
import os
import shutil
import subprocess
from datetime import timedelta
from types import SimpleNamespace

import pytest

from novashield import alarms, gate, realtime
from novashield.db import session_scope
from novashield.models import Host, utcnow
from novashield.remediation import playbooks as pbs
from novashield.remediation import runner
from novashield.scanner import checks as checks_mod

GATE = str(gate.HERE / "gate.sh")
NOVASHIELD_IP = "198.51.100.10"


def _render(data: str, client: str = NOVASHIELD_IP) -> subprocess.CompletedProcess:
    return subprocess.run(["sh", GATE, "render"], input=data, capture_output=True, text=True,
                          env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "NS_CLIENT": client})


SETS = {"allow4": ["192.168.0.0/16"], "allow6": [], "block4": ["203.0.113.0/24", "198.51.100.7/32"], "block6": ["2001:db8::/32"]}
PG = [{"proto": "tcp", "ports": "80,443", "new_per_sec": 50, "max_conns": 100}, {"proto": "udp", "ports": "27015", "pps": 200}]


def test_render_on_the_server():
    r = _render(gate.shield_data(SETS, [22, 2222], True, True, PG))
    assert r.returncode == 0, r.stderr
    out = r.stdout
    assert out.startswith("table inet novashield\ndelete table inet novashield\n")
    assert "elements = { 192.168.0.0/16, 198.51.100.10 }" in out  # NovaShield itself is always allowed
    assert "ip saddr @block4 counter drop" in out and "203.0.113.0/24" in out and "2001:db8::/32" in out
    assert "tcp dport { 22, 2222 } ct state new add @sshm4" in out and "ct state invalid counter drop" in out
    assert 'udp dport { 27015 } add @pg1u4 { ip saddr limit rate over 200/second burst 400 packets } counter drop comment "pg1 pps"' in out
    observe = _render(gate.shield_data(SETS, [22], False, False, PG, observe=True)).stdout
    assert "ip saddr @block4 counter\n" in observe and " drop" not in observe  # observe mode only counts


@pytest.mark.parametrize("line", [
    "block4 0.0.0.0/0", "allow4 10.0.0.0/7", "block6 ::/0", "block6 2001::/12", "block4 300.1.1.1", "block4 1.2.3",
    "block4 1.2.3.4; flush ruleset", "block4 1.2.3.4 }", "flush ruleset", "mode panic", "pg tcp 80 5", "pg tcp 0 5 5",
    "pg udp 80,443 99999999", "ssh_ports 22;reboot", "block6 2001:db8::1::2", "include /etc/shadow",
])
def test_server_refuses_bad_data(line):
    r = _render(f"mode drop\nblock4 203.0.113.5\n{line}\n")
    assert r.returncode != 0 and r.stdout == "" and "refused" in r.stderr


@pytest.mark.skipif(os.geteuid() != 0 or not shutil.which("nft") or not shutil.which("unshare"), reason="needs root, nft and unshare")
def test_rendered_rules_load_in_nftables(tmp_path):
    f = tmp_path / "shield.nft"
    f.write_text(_render(gate.shield_data(SETS, [22], True, True, PG)).stdout)
    r = subprocess.run(["unshare", "-n", "nft", "-f", str(f)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_shield_data_splits_networks_broader_than_the_gate_accepts():
    data = gate.shield_data({"allow4": [], "allow6": [], "block4": ["10.0.0.0/7", "bogus"], "block6": ["2001::/12"]}, [22], False, False,
                            cover=[1, 1])
    assert "block4 10.0.0.0/8\nblock4 11.0.0.0/8\n" in data
    assert data.count("block6 ") == 16
    assert _render(data).returncode != 0  # the server's own coverage limit still applies (default: a /14 of IPv6)
    sets = {"allow4": [], "allow6": [], "block4": ["10.0.0.0/7"], "block6": ["2001::/12"]}
    assert _render(gate.shield_data(sets, [22], False, False)).returncode == 0  # NovaShield fits the data to that limit


def test_installer_and_commands():
    for script in (gate.installer(), gate.installer("novashield", "protect", "192.0.2.5", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK novashield"),
                   gate.local_script(["shield-sync"], "mode drop\n"), gate.rollback_script("novashield")):
        assert subprocess.run(["sh", "-n"], input=script, text=True).returncode == 0
    with pytest.raises(gate.GateError):
        gate.installer(user="root")
    with pytest.raises(gate.GateError):
        gate.installer(from_='1.2.3.4" ssh-rsa AAAA')
    with pytest.raises(gate.GateError):
        gate.installer(key="ssh-ed25519 AAAA'; rm -rf /")
    with pytest.raises(gate.GateError):
        gate.cmd("collect", "probe;id")
    cmd = gate.setup_command("https://ns.example:8443/api/gate/install.sh", "novashield", "monitor", "192.0.2.5",
                             "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK novashield")
    assert gate.installer_sha256() in cmd and "NS_TIER=monitor" in cmd and "checksum mismatch" in cmd
    assert gate.version() in gate.files()["gate"] and "@@VERSION@@" not in gate.files()["gate"]


def test_version_states_and_tiers():
    ok = (f"NOVASHIELD-GATE version={gate.version()} tier=protect forced=1 user=novashield from=192.0.2.5 "
          f"files={gate.files_hash()}\nroot=ok tier=protect\n")
    info = gate.parse_version(ok)
    assert gate.state_of(info) == "current" and info["from"] == "192.0.2.5"
    assert gate.state_of(gate.parse_version(ok.replace(gate.files_hash(), "0" * 64))) == "modified"
    assert gate.state_of(gate.parse_version(ok.replace(gate.version(), "000000000000"))) == "outdated"
    assert gate.state_of(gate.parse_version(ok.replace("root=ok", "sudo: a password is required"))) == "broken"
    assert gate.parse_version("sh: 1: novashield-gate: not found") is None
    rec = gate.access_record(info, "now")
    assert rec["mode"] == "gate" and gate.allows(rec, "shield") and not gate.allows(rec, "run")
    assert not gate.allows({"mode": "gate", "tier": "monitor"}, "block")
    assert gate.allows({"mode": "legacy"}, "run")
    assert gate.access_record(gate.parse_version(ok.replace("forced=1", "forced=0")), "now")["mode"] == "legacy"
    with pytest.raises(gate.Restricted, match="set-tier manage"):
        gate.require(rec, "run", "Playbooks")


def test_access_findings():
    def run(access, user="novashield"):
        ctx = checks_mod.Context(kind="linux", facts={"access": access}, connect_user=user)
        return {r.check_id: r for r in checks_mod.novashield_access(ctx)}

    legacy = run({"mode": "legacy"}, user="root")
    assert legacy["NSA-001"].status == "fail" and "root" in legacy["NSA-001"].detail
    res = run({"mode": "gate", "tier": "protect", "version": gate.version(), "state": "current", "from": ""})
    assert res["NSA-001"].status == "pass" and res["NSA-002"].status == "warn" and res["NSA-003"].status == "pass"
    res = run({"mode": "gate", "tier": "manage", "version": gate.version(), "state": "modified", "from": "192.0.2.5"})
    assert res["NSA-003"].severity == "critical" and res["NSA-002"].status == "pass" and "NSA-005" in res
    res = run({"mode": "agent", "tier": "protect", "version": "000000000000", "state": "outdated"})
    assert res["NSA-001"].status == "pass" and "push agent" in res["NSA-001"].title and "NSA-002" not in res
    assert res["NSA-004"].status == "warn"


def test_playbooks_refused_below_manage_tier():
    with session_scope() as db:
        h = Host(name="gated-monitor", address="192.0.2.60", kind="linux",
                 options={"access": {"mode": "gate", "tier": "protect"}})
        db.add(h)
        db.flush()
        hid = h.id
    with pytest.raises(pbs.PlaybookError, match="set-tier manage"):
        runner.start_job(hid, "fail2ban", {}, "tester")
    with session_scope() as db:
        h = db.get(Host, hid)
        h.options = {"access": {"mode": "agent", "tier": "manage"}}
    with pytest.raises(pbs.PlaybookError, match="push agent"):
        runner.start_job(hid, "fail2ban", {}, "tester")


def test_live_metrics_and_fast_critical_alarm(monkeypatch):
    s = realtime.parse_metrics("M 1796472170 3.50 4 97.5 98.2 12.0|/dev/vda 14% /|/dev/vdc 96% /data|tmpfs 50% /run")
    assert (s.cpu_pct, s.mem_pct, s.load1, s.cpu_count) == (97.5, 98.2, 3.5, 4)
    assert [d["mount"] for d in s.disks] == ["/", "/data"] and s.disk_pct == 96
    assert realtime.parse_metrics("M 1 2 3 -1.0 50.0 0.0").cpu_pct is None
    assert realtime.parse_metrics("M garbage") is None

    sent = []
    monkeypatch.setattr(alarms, "notify", lambda *a, **k: sent.append((a[1], a[2])))
    settings = {"health_mem_warn": 90, "health_mem_crit": 97, "health_sustain_minutes": 10, "health_crit_sustain_minutes": 2,
                "health_disk_warn": 85, "health_disk_crit": 95}
    now = utcnow()
    samples = [SimpleNamespace(ts=now - timedelta(seconds=10 * i), cpu_pct=20.0, mem_pct=98.0, swap_pct=0.0, load1=0.2,
                               cpu_count=4, disk_pct=50) for i in range(15, -1, -1)]  # 2.5 minutes of 10-second samples
    with session_scope() as db:
        h = Host(name="live-alarm", address="192.0.2.61")
        db.add(h)
        db.flush()
        act = {a["key"]: a["level"] for a in alarms.evaluate(db, h, {"disks": [{"mount": "/", "pct": 50}]}, settings,
                                                             now=now, samples=samples, parts=alarms.LIVE_PARTS)}
        assert act == {"mem": "crit"}  # critical after 2 minutes, without waiting 10 minutes for the warning window
        assert sent[-1][0] == "high" and "sustained for 2 min" not in sent[-1][1] and sent[-1][1].startswith("CRITICAL: Memory")
        # the probe of a streaming server leaves memory to the stream - and does not clear the alarm
        alarms.evaluate(db, h, {"disks": [{"mount": "/", "pct": 50}]}, settings, now=now, samples=[],
                        parts=alarms.PROBE_PARTS_WITH_STREAM)
        assert h.alarm_state["mem"]["level"] == "crit"


def _as_root(argv: list[str], env: dict[str, str], stdin: str = "") -> subprocess.CompletedProcess:
    """Run as root (directly, or through passwordless sudo as on CI runners); skip when neither works."""
    base = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    if os.geteuid() == 0:
        return subprocess.run(argv, env={**base, **env}, input=stdin, capture_output=True, text=True, timeout=60)
    if shutil.which("sudo") and subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0:
        return subprocess.run(["sudo", "-n", "env", *[f"{k}={v}" for k, v in {**base, **env}.items()], *argv],
                              input=stdin, capture_output=True, text=True, timeout=60)
    pytest.skip("needs root or passwordless sudo")


# what sudo leaves in the environment of the account that called it (an account sudo -l does not list as admin)
SUDO_ENV = {"SUDO_UID": "65534", "SUDO_GID": "65534", "SUDO_USER": "nobody", "SUDO_COMMAND": "/bin/sh -s"}


def test_legacy_servers_run_the_temporary_gate_through_sudo():
    """0.3.0 regression: on servers without the installed gate NovaShield runs a temporary copy through sudo -
    the copy must not mistake that for NovaShield's restricted account (shield sync failed on every legacy server)."""
    data = gate.shield_data(SETS, [22], True, True, PG)
    r = _as_root(["sh", "-c", gate.local_script(["render"], data)], {**SUDO_ENV, "NS_SSH_CLIENT": f"{NOVASHIELD_IP} 50000 22"})
    assert r.returncode == 0, r.stdout + r.stderr
    assert "table inet novashield {" in r.stdout and NOVASHIELD_IP in r.stdout and "203.0.113.0/24" in r.stdout


def test_installed_gate_still_refuses_sudo_callers():
    """The protection of the installed gate is unchanged: an account whose sudo rights only cover the gate cannot
    use it outside the forced SSH command - not even by forging the temporary-copy mark."""
    src = (gate.HERE / "gate.sh").read_text()
    for path in (f"{gate.LIB}/gate", "/usr/local/bin/novashield-gate"):
        r = _as_root(["sh", "-c", src, path, "render"], {**SUDO_ENV, "NS_GATE_COPY": "1"}, stdin="mode drop\n")
        assert r.returncode == 126 and "only through NovaShield's SSH key" in r.stderr, (path, r.stdout, r.stderr)
    r = _as_root(["sh", str(gate.HERE / "gate.sh"), "render"], SUDO_ENV, stdin="mode drop\n")
    assert r.returncode == 126 and "only through NovaShield's SSH key" in r.stderr


def test_removal_commands_and_validation():
    blob = "AAAAC3NzaC1lZDI1NTE5AAAAIN9EoUMWt4B05Z3dYabaPZ5Xm7sEVCOONBV0bDEgd3pJ"
    assert gate.cmd("uninstall", "novashield", blob) == f"novashield-gate uninstall novashield {blob}"
    for bad in ("probe;id", "a b", "$(id)", "x`id`"):
        with pytest.raises(gate.GateError):
            gate.cmd("uninstall", bad, blob)
    script = gate.local_script(["uninstall", "novashield", blob])
    assert subprocess.run(["sh", "-n"], input=script, text=True).returncode == 0 and f"uninstall novashield {blob}" in script
    # the server refuses malformed arguments before touching anything
    for args in (["bad;name", blob], ["novashield", "short"], ["novashield", "key;rm"]):
        r = _as_root(["sh", str(gate.HERE / "gate.sh"), "uninstall", *args], {})
        assert r.returncode == 126 and "uninstall: invalid" in r.stderr, (args, r.stderr)


def test_remove_from_host_per_access_mode(monkeypatch):
    import asyncio

    from novashield import engine
    from novashield.connectors.ssh import RunResult
    from novashield.models import Credential

    blob = "AAAAC3NzaC1lZDI1NTE5AAAAIN9EoUMWt4B05Z3dYabaPZ5Xm7sEVCOONBV0bDEgd3pJ"
    calls: list = []

    class Conn:
        def __init__(self, version_line):
            self.version_line = version_line

        async def run(self, command, input=None, timeout=120):
            calls.append(("run", command, input or ""))
            if command.endswith(" version"):
                return RunResult(0, self.version_line, "", 0.1) if self.version_line else RunResult(127, "", "not found", 0.1)
            if " uninstall " in command and "old" in self.version_line:
                return RunResult(127, "", "NOVASHIELD-GATE: unknown command 'uninstall'", 0.1)
            return RunResult(0, "NOVASHIELD: shield removed\nremoved /etc/sudoers.d/novashield\n", "", 0.1)

        async def run_script(self, script, privileged=True, timeout=300, env=None):
            calls.append(("script", "", script))
            return RunResult(0, "removed NovaShield's key from /home/novashield/.ssh/authorized_keys\n", "", 0.1)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return None

    def host(access, user="novashield", managed=True):
        with session_scope() as db:
            cred = Credential(name=f"k-{len(calls)}-{access.get('mode')}-{access.get('version', '')}-{managed}", kind="ssh_key", secret_enc="x",
                              public_key=f"ssh-ed25519 {blob} novashield", managed=managed)
            db.add(cred)
            db.flush()
            h = Host(name=f"rm-{cred.name}", address="192.0.2.80", kind="linux", username=user, credential_id=cred.id,
                     options={"access": access})
            db.add(h)
            db.flush()
            return h.id

    def run(hid, version_line):
        async def opener(host_id, purpose="scan"):
            return Conn(version_line)

        monkeypatch.setattr(engine, "open_host", opener)
        calls.clear()
        return asyncio.run(engine.remove_from_host(hid))

    line = f"NOVASHIELD-GATE version={gate.version()} tier=protect forced=1 user=novashield from=- files={gate.files_hash()}\nroot=ok"
    out = run(host({"mode": "gate", "tier": "protect"}), line)
    assert ("run", f"novashield-gate uninstall novashield {blob}", "") in calls and "removed /etc/sudoers.d/novashield" in out
    out = run(host({"mode": "legacy"}), "")
    script = next(c[2] for c in calls if c[0] == "script")
    assert f"uninstall novashield {blob}" in script and "NS_GATE_COPY=1" in script and "removed NovaShield's key" in out and "imported" not in out
    out = run(host({"mode": "legacy"}, managed=False), "")  # the key of a cloud image, for example: people sign in with it as well
    assert "uninstall novashield -" in next(c[2] for c in calls if c[0] == "script") and "was imported and may be your own" in out
    old = line.replace(f"version={gate.version()}", "version=old000000000")
    out = run(host({"mode": "gate", "tier": "protect", "version": "old"}), old)
    assert "older" in out and "sudo novashield-gate uninstall" in out and any(c[1] == "novashield-gate cleanup" for c in calls)
    calls.clear()
    out = asyncio.run(engine.remove_from_host(host({"mode": "agent", "tier": "protect"})))
    assert "sudo novashield-gate uninstall" in out and calls == []  # NovaShield has no access to agent servers


def test_a_server_that_does_not_answer_is_finished_by_hand(monkeypatch):
    import asyncio

    from novashield import engine
    from novashield.api import host_routes

    async def nobody(host_id, purpose="scan"):
        raise engine.SSHError("cannot reach 192.0.2.81:22")

    monkeypatch.setattr(engine, "open_host", nobody)
    said = {}
    for mode in ("gate", "legacy"):  # without the gate there is no such command
        with session_scope() as db:
            h = Host(name=f"gone-{mode}", address="192.0.2.81", kind="linux", options={"access": {"mode": mode}})
            db.add(h)
            db.flush()
            hid = h.id
        said[mode] = asyncio.run(host_routes._cleanup_host(hid, uninstall=True))
        with session_scope() as db:
            db.delete(db.get(Host, hid))
    assert said == {"gate": "not removed: cannot reach 192.0.2.81:22; finish on the server with: sudo novashield-gate uninstall",
                    "legacy": "not removed: cannot reach 192.0.2.81:22"}
