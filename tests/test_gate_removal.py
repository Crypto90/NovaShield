# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Removing NovaShield from a server: its own keys, rules and files go, everybody else's stay."""
import asyncio
import os
import shutil
import signal
import subprocess
import time

import pytest

from gate_lab import KEY_ALICE, KEY_NS, KEY_P1, KEY_P2, KEY_ROOT, P256, SHELLS, Lab
from novashield import gate
from novashield.api.host_routes import remove_root_key_snippet
from novashield.remediation import playbooks as pbs

ALICE = f"ssh-ed25519 {KEY_ALICE} alice@laptop"
SUDO_ALICE = "alice ALL=(ALL) NOPASSWD:ALL\n"


@pytest.fixture(params=SHELLS)
def lab(request, tmp_path):
    return Lab(tmp_path, request.param)


def test_removal_over_ssh_takes_only_what_belongs_to_the_gate(lab):
    lab.conf(TIER="monitor")
    ns = lab.user("novashield", lab.gate_line(), sudo=lab.gate_rule())
    alice = lab.user("alice", ALICE, sudo=SUDO_ALICE)
    root = lab.user("root", f"ecdsa-sha2-nistp256 {KEY_P1} one", f"ecdsa-sha2-nistp256 {KEY_P2} two", f"ssh-ed25519 {KEY_ROOT} three")
    before = {f: f.read_text() for f in (alice, root)}
    for args in (("uninstall", "alice", KEY_ALICE), ("uninstall", "-", P256), ("uninstall", "root", KEY_ROOT), ("uninstall",)):
        r = lab.ssh(*args)
        assert r.returncode == 0, r.stderr
        assert {f: f.read_text() for f in before} == before, args
        assert (lab.sudoers / "alice").read_text() == SUDO_ALICE
        assert ns.read_text() == "" and not (lab.sudoers / "novashield").exists() and not lab.lib.exists()
        assert "the account novashield is left without key and sudo rule" in r.stdout and "alice" not in r.stdout
        lab.lib.mkdir()
        lab.etc.mkdir(exist_ok=True)
        for name in gate.SOURCES:
            lab.install(name)
        ns.write_text(lab.gate_line() + "\n")
        (lab.sudoers / "novashield").write_text(lab.gate_rule())


def test_the_same_key_without_the_gate_is_named(lab):
    lab.user("novashield", lab.gate_line())
    root = lab.user("root", f"ssh-ed25519 {KEY_NS} admin", ALICE)
    lab.user("alice", ALICE)
    r = lab.ssh("uninstall", "-", KEY_NS)
    note = [l for l in r.stdout.splitlines() if l.startswith("NOTE")]
    assert r.returncode == 0 and len(note) == 1 and str(root) in note[0] and len(root.read_text().splitlines()) == 2


@pytest.mark.skipif(os.geteuid() != 0, reason="files of other accounts")
def test_accounts_that_own_their_home_are_named_as_well(lab):
    """The key of the gate still lets NovaShield in as somebody else: that was said only about files in directories of root."""
    own = {}
    for name, keys in (("alice", (ALICE, f"ssh-ed25519 {KEY_NS} admin")), ("bob", (ALICE,)), ("novashield", (lab.gate_line(),))):
        own[name] = lab.user(name, *keys)
        for f in (own[name].parent.parent, own[name].parent, own[name]):
            os.chown(f, 4321, 4321)
    r = lab.ssh("uninstall")
    note = [l for l in r.stdout.splitlines() if l.startswith("NOTE")]
    assert r.returncode == 0 and len(note) == 1 and str(own["alice"]) in note[0] and KEY_NS in own["alice"].read_text(), r.stdout
    assert any(c.startswith("su -s sh -c cat") and " alice sh " in c for c in lab.calls())  # read with the rights of the account


def test_the_temporary_copy_takes_the_line_of_the_gate_only(lab):
    """What NovaShield runs on a server with an older gate: the same key on other lines may be the owner's own."""
    own = f"ssh-ed25519 {KEY_NS} admin"
    ns, alice, root = lab.user("novashield", lab.gate_line(), sudo=lab.gate_rule()), lab.user("alice", own), lab.user("root", own, ALICE)
    script = lab.root / "script"
    script.write_text(lab.redirect(gate.local_script(["uninstall", "novashield", "-"])))
    r = subprocess.run([*lab.shell, str(script)], capture_output=True, text=True, timeout=60, env=lab.env(NS_SSH_CLIENT="198.51.100.10 0 0"))
    assert r.returncode == 0, r.stderr
    assert ns.read_text() == "" and alice.read_text() == own + "\n" and root.read_text() == f"{own}\n{ALICE}\n"
    assert not (lab.sudoers / "novashield").exists() and "the account novashield is left without key and sudo rule" in r.stdout


def test_removal_by_root_compares_whole_keys(lab):
    """On the server root may name the account and the key (servers without the gate: NovaShield's temporary copy does)."""
    keys = [f"ecdsa-sha2-nistp256 {KEY_P1} one", f'environment="NOTE=ssh-ed25519 {KEY_NS} x" ssh-ed25519 {KEY_ROOT} three',
            f"# ssh-ed25519 {KEY_NS} old note"]
    root = lab.user("root", *keys, f'from="192.0.2.5,192.0.2.6" ssh-ed25519 {KEY_NS} novashield', f"ssh-ed25519 {KEY_NS}")
    lab.user("legacy", f"ssh-ed25519 {KEY_NS} novashield", sudo="legacy ALL=(ALL) NOPASSWD:ALL\n")
    r = lab.run("uninstall", "legacy", KEY_NS)
    assert r.returncode == 0, r.stderr
    assert root.read_text().splitlines() == keys
    assert not (lab.sudoers / "legacy").exists() and "the account legacy is left without key" in r.stdout
    lab.root.joinpath("again").mkdir()
    lab2 = Lab(lab.root / "again")
    root = lab2.user("root", *keys)
    assert lab2.run("uninstall", "-", P256).returncode == 0 and root.read_text().splitlines() == keys


def test_a_personal_account_keeps_its_rights(lab):
    ak = lab.user("alice", lab.gate_line(), ALICE, sudo=lab.gate_rule("alice") + SUDO_ALICE)
    r = lab.ssh("uninstall", user="alice")
    assert r.returncode == 0 and ak.read_text() == ALICE + "\n"
    assert (lab.sudoers / "alice").read_text() == "Defaults:alice !requiretty\n" + SUDO_ALICE  # still about her
    assert "kept the other sudo rights of alice" in r.stdout


def test_only_the_gate_rule_leaves_a_shared_sudoers_file(lab):
    ns = lab.user("novashield", lab.gate_line())
    shared = lab.sudoers / "10-company"
    company = "# company rules\n%admins ALL=(ALL) ALL\nbackup ALL=(root) NOPASSWD: /usr/bin/rsync\n"
    shared.write_text(company + lab.gate_rule() + "\nDefaults:backup !requiretty\n")
    shared.chmod(0o440)
    note = lab.sudoers / "15-note"
    note.write_text(f"# {lab.lib}/gate belongs to the monitoring\n%wheel ALL=(ALL) ALL\n")
    other = lab.sudoers / "20-other"
    other.write_text(f"ops ALL=(ALL) NOPASSWD: {lab.lib}/gate, /usr/bin/systemctl\n")
    broken = lab.sudoers / "30-unreadable"
    broken.write_text("BROKEN\n" + lab.gate_rule("second"))
    own = lab.sudoers / "novashield"
    own.write_text(lab.gate_rule())
    kept = {f: f.read_text() for f in (note, other, broken)}
    r = lab.ssh("uninstall")
    assert r.returncode == 0 and ns.read_text() == "" and not own.exists()
    assert shared.read_text() == company + "\nDefaults:backup !requiretty\n" and shared.stat().st_mode & 0o777 == 0o440
    assert {f: f.read_text() for f in kept} == kept and f"could not edit {broken}" in r.stdout
    assert sorted(f.name for f in lab.sudoers.iterdir()) == ["10-company", "15-note", "20-other", "30-unreadable"]


def test_removal_includes_the_honeypot_sensor(lab):
    sensor = pbs.sensor_key_line(f"ssh-ed25519 {KEY_ROOT} novashield-honeypot-sensor", [2222, 3389])
    ns = lab.user("novashield", lab.gate_line(), sensor, sudo=lab.gate_rule())
    alice = lab.user("alice", ALICE, f"ssh-ed25519 {KEY_P1} novashield-honeypot-sensor")  # same comment, but a normal key
    drop = lab.root / "etc/ssh/sshd_config.d/50-novashield-sensor.conf"
    drop.write_text(pbs.sensor_dropin("novashield", [2222, 3389]))
    st = lab.root / "var/lib/novashield-sensor"
    st.mkdir()
    (st / "opened").write_text("ufw 2222\nfirewalld 3389\nufw 22;reboot\nother 5\nufw\nufw 99999\n")
    (lab.root / "var/lib/novashield-traps").mkdir()
    r = lab.ssh("uninstall")
    assert r.returncode == 0, r.stderr
    assert ns.read_text() == "" and len(alice.read_text().splitlines()) == 2 and not drop.exists() and not st.exists()
    calls = lab.calls()
    assert [c for c in calls if c.startswith(("ufw", "firewall-cmd"))] == [
        "ufw delete allow 2222/tcp", "firewall-cmd --permanent --remove-port=3389/tcp", "firewall-cmd --reload"]
    assert calls.index("sshd -t") < calls.index("systemctl reload ssh")
    assert "removed the honeypot sensor" in r.stdout and "left without key and sudo rule" in r.stdout and "novashield-traps" in r.stdout


@pytest.mark.parametrize("theirs", [False, True])
def test_the_account_of_a_person_is_not_called_novashields_own(lab, theirs):
    """An earlier version bound a person's account to the gate: its password is locked, its home belongs to root."""
    lab.tool("id", 'case "$1" in -u) echo 0 ;; -nG) echo chris ;; esac')
    ak = lab.user("chris", lab.gate_line(), sudo=lab.gate_rule("chris"))
    if theirs:
        (lab.home / "chris/notes.txt").write_text("mine\n")
        shadow = lab.root / "etc/shadow"
        shadow.write_text(shadow.read_text().replace("chris:!:", "chris:!$y$j9T$x:"))
    r = lab.ssh("uninstall", user="chris")
    assert r.returncode == 0 and ak.read_text() == "" and not (lab.sudoers / "chris").exists()
    assert ("userdel" in r.stdout) != theirs and ("passwd -u chris" in r.stdout) == ("notes.txt" in r.stdout) == theirs, r.stdout


@pytest.mark.parametrize("args", [(), ("novashield",)], ids=["without a name", "with the account of now"])
def test_removal_by_hand_names_every_account_that_was_changed(lab, args):
    """Also one that NovaShield does not use any more: nothing else names it once the gate is gone."""
    lab.tool("id", 'case "$1" in -u) echo 0 ;; -nG) echo "$2" ;; esac')
    for name in ("chris", "dana"):
        lab.user(name, lab.gate_line(), sudo=lab.gate_rule(name))
        (lab.home / name / "notes.txt").write_text("mine\n")
    lab.user("novashield", lab.gate_line(), sudo=lab.gate_rule())
    lab.user("erik", ALICE, sudo="erik ALL=(ALL) ALL\n")
    r = lab.run("uninstall", *args)
    assert r.returncode == 0 and not list(lab.sudoers.glob("*r*s")), r.stderr
    assert [f"passwd -u {n};" in r.stdout for n in ("chris", "dana", "novashield", "erik")] == [True, True, False, False], r.stdout
    assert ("userdel -r novashield" in r.stdout) == bool(args)


def test_sshd_is_not_reloaded_with_a_broken_configuration(lab):
    lab.user("novashield", lab.gate_line())
    lab.tool("sshd", "exit 1")
    (lab.root / "etc/ssh/sshd_config.d/50-novashield-sensor.conf").write_text("Match User novashield\n")
    r = lab.ssh("uninstall")
    assert r.returncode == 0 and "sshd was not reloaded" in r.stdout and not any("reload ssh" in c for c in lab.calls())


@pytest.mark.parametrize("mode", [0o640, 0o400])
def test_key_files_keep_owner_and_mode(lab, mode):
    ak = lab.user("alice", lab.gate_line(), ALICE)
    ak.chmod(mode)
    if os.geteuid() == 0:
        os.chown(ak, 1234, 1235)
    assert lab.ssh("uninstall").returncode == 0
    st = ak.stat()
    ak.chmod(0o640)
    assert ak.read_text() == ALICE + "\n" and st.st_mode & 0o777 == mode and (os.geteuid() != 0 or (st.st_uid, st.st_gid) == (1234, 1235))
    assert [f.name for f in ak.parent.iterdir()] == ["authorized_keys"]


def test_a_key_file_that_cannot_be_written_stays_as_it_is(lab):
    """cp fails (e.g. no space left): the old file stays, and the owner is told where the line still is."""
    ak = lab.user("novashield", lab.gate_line(), ALICE)
    before = ak.read_text()
    real = shutil.which("mktemp")
    lab.tool("mktemp", f'case "$*" in *.ssh/*) exit 1 ;; esac\nexec {real} "$@"', log=False)
    r = lab.ssh("uninstall")
    assert r.returncode == 0 and ak.read_text() == before
    assert "except its key" in r.stdout and str(ak) in r.stdout and "removed NovaShield's key" not in r.stdout


def test_options_of_a_key_line(lab):
    """The options end at the first blank outside quotes; only an option of its own starts the gate."""
    gate_cmd = f'command="{lab.lib}/gate"'
    keep = [f'command="echo \\"x {gate_cmd}" ssh-ed25519 {KEY_P1} a', f'environment="A=,{gate_cmd.replace(chr(34), chr(92) + chr(34))}," ssh-ed25519 {KEY_P1} b',
            f'command="x ssh-ed25519 {KEY_ROOT} no-end', f"ssh-ed25519 {KEY_ROOT} ,{gate_cmd},", f'x{gate_cmd} ssh-ed25519 {KEY_P1} c', "\\", '"']
    drop = [f'{gate_cmd} ssh-ed25519 {KEY_NS} a', f'  from="192.0.2.1,192.0.2.2",{gate_cmd},restrict\tssh-ed25519 {KEY_NS} b\r',
            f'environment="A=\\"b c\\" d",{gate_cmd} ssh-ed25519 {KEY_NS} c', f'tunnel="0\\\\ \\"",{gate_cmd}  ssh-ed25519 {KEY_NS}']
    ak = lab.user("novashield")
    ak.write_text("".join(l + "\n" for l in (*drop[:2], *keep, *drop[2:])))
    r = lab.ssh("uninstall")
    assert r.returncode == 0 and ak.read_text().splitlines() == keep, r.stdout


LINES = {"word": "x" * 3_900_000, "quoted": 'from="' + "a b" * 1_300_000 + '" ssh-ed25519 K', "backslashes": "\\" * 3_900_000, "quotes": '\\"' * 1_950_000,
         "words": "x " * 1_950_000, "short-lines": "a b\n" * 975_000}


@pytest.mark.parametrize("kind", LINES)
def test_a_long_line_in_a_key_file(lab, kind):
    ns, alice = lab.user("novashield", lab.gate_line()), lab.user("alice", LINES[kind])
    before = alice.read_text()
    start = time.monotonic()
    r = lab.ssh("uninstall")
    assert r.returncode == 0 and time.monotonic() - start < 20
    assert ns.read_text() == "" and alice.read_text() == before and not lab.lib.exists()


def test_removal_goes_on_when_the_connection_ends(lab):
    ns = lab.user("novashield", lab.gate_line(), sudo=lab.gate_rule())
    ready, go = lab.root / "ready", lab.root / "go"
    os.mkfifo(go)
    lab.tool("restorecon", f"touch {ready}; read x < {go}", log=False)
    p = lab.open("uninstall")
    end = time.monotonic() + 30
    while not ready.exists() and time.monotonic() < end:
        time.sleep(0.05)
    for f in (p.stdin, p.stdout, p.stderr):
        f.close()
    os.kill(p.pid, signal.SIGHUP)
    go.write_text("go\n")
    assert p.wait(timeout=30) == 0
    assert ns.read_text() == "" and not lab.lib.exists() and not (lab.sudoers / "novashield").exists() and not (lab.etc / "gate.conf").exists()


def _sh(lab, script, data="", **env):
    return subprocess.run([*lab.shell, "-c", script], input=data, capture_output=True, text=True, timeout=30,
                          env={"PATH": lab.path, **env})


def test_taking_the_key_out_of_roots_file(lab):
    """The snippet for servers that move from the root account to a separate one."""
    ak = lab.user("root", f"ssh-ed25519 {KEY_NS} novashield", ALICE, f"ecdsa-sha2-nistp256 {KEY_P1}")
    ak.chmod(0o640)
    snippet = remove_root_key_snippet(f"ssh-ed25519 {KEY_NS} novashield").replace("/root/.ssh/authorized_keys", str(ak))
    kept = f"{ALICE}\necdsa-sha2-nistp256 {KEY_P1}\n"
    before = ak.read_text()
    lab.tool("mktemp", "exit 1", log=False)  # no space left
    r = _sh(lab, snippet)
    assert ak.read_text() == before and "still in it" in r.stdout and "removed" not in r.stdout
    (lab.bin / "mktemp").unlink()
    r = _sh(lab, snippet)
    assert r.returncode == 0 and "removed the NovaShield key from root" in r.stdout and ak.read_text() == kept and ak.stat().st_mode & 0o777 == 0o640
    r = _sh(lab, "set -e\n" + snippet + "echo end\n")
    assert r.stdout == "end\n"  # nothing to do
    target = lab.root / "keys"
    target.write_text(before)
    ak.unlink()
    ak.symlink_to(target)
    assert "removed" in _sh(lab, snippet).stdout and ak.is_symlink() and target.read_text() == kept
    assert [f.name for f in ak.parent.iterdir()] == ["authorized_keys"]


def test_a_key_file_is_only_replaced_by_a_complete_one(lab):
    ak = lab.user("alice", ALICE)
    put = f"sh -c '{gate.PUT_FILE}' sh {ak} "
    assert _sh(lab, put + "100", "short\n").returncode == 1 and ak.read_text() == ALICE + "\n"
    assert _sh(lab, put + "6", "short\n").returncode == 0 and ak.read_text() == "short\n" and ak.stat().st_mode & 0o777 == 0o600
    assert [f.name for f in ak.parent.iterdir()] == ["authorized_keys"]


def test_a_key_file_with_a_group_the_account_cannot_set(lab):
    ak = lab.user("alice", ALICE, f"ssh-ed25519 {KEY_NS} novashield")
    ak.chmod(0o640)
    lab.tool("chown", "echo 'Operation not permitted' >&2; exit 1", log=False)
    put = f"sh -c '{gate.PUT_FILE}' sh {ak} "
    before = ak.read_text()
    r = _sh(lab, put + str(len(before)), before)
    assert r.returncode == 0 and r.stderr == "" and ak.read_text() == before and ak.stat().st_mode & 0o777 == 0o640
    snippet = remove_root_key_snippet(f"ssh-ed25519 {KEY_NS} x").replace("/root/.ssh/authorized_keys", str(ak))
    assert "removed" in _sh(lab, snippet).stdout and ak.read_text() == ALICE + "\n" and ak.stat().st_mode & 0o777 == 0o640
    ak.write_text(before + lab.gate_line() + "\n")
    assert f"removed NovaShield's key from {ak}" in lab.run("uninstall", "alice").stdout and lab.gate_line() not in ak.read_text()
    assert ak.read_text() == before and [f.name for f in ak.parent.iterdir()] == ["authorized_keys"]


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root")
def test_a_key_file_of_another_account_stays(lab):
    ak = lab.user("alice", ALICE)
    os.chown(ak, 12345, 0)
    lab.tool("chown", "exit 1", log=False)
    assert _sh(lab, f"sh -c '{gate.PUT_FILE}' sh {ak} 6", "short\n").returncode == 1
    assert ak.read_text() == ALICE + "\n" and ak.stat().st_uid == 12345 and [f.name for f in ak.parent.iterdir()] == ["authorized_keys"]


def test_the_account_passes_on_the_address_and_port_of_the_connection(lab):
    lab.tool("id", '[ "$1" = -u ] && { echo 1000; exit 0; }\necho novashield')
    r = lab.run(SSH_ORIGINAL_COMMAND="novashield-gate uninstall alice x;reboot", SSH_CLIENT="198.51.100.10 50123 2222")
    assert r.returncode == 1 and f"sudo -n {lab.lib}/gate __root 198.51.100.10,2222 uninstall alice x;reboot" in lab.calls()


FULL = r"""set -e
mount -t tmpfs -o size=600k tmpfs "$NS_ROOT/home"; mount -t tmpfs -o size=200k tmpfs "$NS_ROOT/etc/novashield"
mkdir -p "$NS_ROOT/home/novashield/.ssh"; printf '%s\n' "$NS_LINE" "$NS_OTHER" > "$NS_ROOT/home/novashield/.ssh/authorized_keys"
echo TIER=manage > "$NS_ROOT/etc/novashield/gate.conf"
cat /dev/zero > "$NS_ROOT/home/fill" 2>/dev/null || true; cat /dev/zero > "$NS_ROOT/etc/novashield/fill" 2>/dev/null || true
set +e
"$@" set-tier monitor; echo "set-tier rc=$?"; cat "$NS_ROOT/etc/novashield/gate.conf"
"$@" uninstall; echo "uninstall rc=$?"; echo "keys:"; cat "$NS_ROOT/home/novashield/.ssh/authorized_keys"
"""


@pytest.mark.skipif(os.geteuid() != 0 or not shutil.which("unshare"), reason="needs root and unshare")
def test_nothing_is_lost_on_a_full_disk(lab):
    lab.user("novashield")
    argv = ["unshare", "-m", "sh", "-c", FULL, "sh", *lab.argv()]
    r = subprocess.run(argv, capture_output=True, text=True, timeout=60,
                       env=lab.env(NS_ROOT=str(lab.root), NS_LINE=lab.gate_line(), NS_OTHER=ALICE))
    if "keys:" not in r.stdout:
        pytest.skip("cannot mount here: " + r.stderr[-200:])
    out = r.stdout
    assert "set-tier rc=5" in out and "TIER=manage" in out and "nothing was changed" in r.stderr
    assert "NovaShield access tier: monitor" not in out
    assert out.split("keys:\n")[1] == lab.gate_line() + "\n" + ALICE + "\n" and "except its key" in out


@pytest.mark.parametrize("generated", [True, False], ids=["generated", "imported"])
@pytest.mark.parametrize("version, tier, script", [("old000000000", "manage", True), ("old000000000", "protect", False), (None, "manage", False)])
def test_an_older_gate_is_removed_by_this_versions_removal(monkeypatch, version, tier, script, generated):
    """Where the tier allows scripts: an older gate does not know everything that may have been set up since. A key NovaShield made
    goes from every account; an imported one may be the owner's own, so an older gate gets only the account."""
    from novashield import engine
    from novashield.connectors.ssh import RunResult
    from novashield.db import session_scope
    from novashield.models import Credential, Host

    calls = []

    class Conn:
        async def run(self, command, input=None, timeout=120):
            calls.append((command, input or ""))
            line = f"NOVASHIELD-GATE version={version or gate.version()} tier={tier} forced=1 user=novashield from=- files=x\nroot=ok\n"
            return RunResult(0, line if command.endswith(" version") else "NovaShield removed from this server\n", "", 0.1)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return None

    async def opener(host_id, purpose="scan"):
        return Conn()

    monkeypatch.setattr(engine, "open_host", opener)
    with session_scope() as db:
        name = f"rm-{version}-{tier}-{generated}"
        cred = Credential(name=name, kind="ssh_key", secret_enc="x", public_key=f"ssh-ed25519 {KEY_NS} novashield", managed=generated)
        db.add(cred)
        db.flush()
        h = Host(name=name, address="192.0.2.81", kind="linux", username="novashield", credential_id=cred.id, options={"access": {"mode": "gate", "tier": tier}})
        db.add(h)
        db.flush()
        hid = h.id
    out = asyncio.run(engine.remove_from_host(hid))
    command, data = calls[-1]
    key = KEY_NS if generated else "-"
    if script:
        assert command == "novashield-gate run" and f"uninstall novashield {key} <" in data and "NS_GATE_COPY=1" in data
    else:
        assert command == f"novashield-gate uninstall novashield {key}" and data == ""
    assert out.startswith("NovaShield removed") and ("remove that line by hand" in out) == (tier == "protect" and not generated)
