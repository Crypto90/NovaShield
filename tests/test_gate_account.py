# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The gate gets an account of NovaShield's own: an account that somebody uses stays as it is, and a switch that fails is undone."""
import asyncio
import re
import subprocess
import time

import pytest

import scan_helpers
from gate_lab import KEY_ALICE, KEY_NS, KEY_ROOT, SHELLS, Lab
from novashield import engine, findings, gate
from novashield.api import host_routes
from novashield.connectors.ssh import RunResult, SSHError, Target
from novashield.db import session_scope
from novashield.models import Credential, Finding, Host, RiskAcceptance, utcnow
from novashield.remediation import playbooks
from novashield.scanner import checks

PUB = f"ssh-ed25519 {KEY_NS} novashield"
CLASSIC = "Defaults:{0} !requiretty\n{0} ALL=(ALL) NOPASSWD:ALL\n"
# (every file belongs to the user who runs the tests: what chown would have done is kept in a list)
TOOLS = {
    "id": """case "$1" in
  -u) echo 0 ;;
  -nG) awk -F: -v u="$2" '$1 == u { print $2 }' @groups ;;
  *) grep -q "^$1:" @passwd ;;
esac""",
    "su": """unset SUDO_UID SUDO_USER; shift 2
if [ "$1" = -c ]; then c=$2; n=$3; shift 4; else n=$1; c=$3; shift 3; fi
exec sh -c "$c" sh "$@" """,
    "useradd": """[ "$1 $2" = "-m -s" ] || exit 1
echo "$4:x:1500:1500::@home/$4:$3" >> @passwd; echo "$4:!:1::::::" >> @shadow; mkdir -p "@home/$4"; : > "@home/$4/.bashrc" """,
    "userdel": """[ "$1" = -r ] && shift
[ ! -f @busy ] || { rm -f @busy; exit 8; }
for f in @passwd @shadow; do grep -v "^$1:" $f > $f.n; cat $f.n > $f; rm -f $f.n; done; rm -rf "@home/$1" """,
    "usermod": """case "$1" in -s) f=@passwd; n=7 ;; -p) f=@shadow; n=2 ;; *) exit 1 ;; esac
awk -F: -v OFS=: -v u="$3" -v n=$n -v v="$2" '$1 == u { $n = v } { print }' $f > $f.n; cat $f.n > $f; rm -f $f.n""",
    "passwd": """awk -F: -v OFS=: -v u="$2" '$1 == u && $2 !~ /^!/ { $2 = "!" $2 } { print }' @shadow > @shadow.n; cat @shadow.n > @shadow; rm -f @shadow.n""",
    "chown": """[ "$1" = -h ] && shift
o=$1; shift; for f in "$@"; do echo "$o $f" >> @owners; done""",
    "stat": """[ -e "$3" ] || exit 1
o=$(awk -v f="$3" '$2 == f { o = $1 } END { print (o == "" ? "1000:1000" : o) }' @owners 2>/dev/null)
case "$2" in "%u:%g %a") echo "$o $(/usr/bin/stat -c %a "$3")" ;; %u) echo "${o%%:*}" ;; *) exec /usr/bin/stat "$@" ;; esac""",
    "sudo": '[ ! -f @sudofull ] || echo "    (ALL) ALL"',
    "ssh-keygen": "exit 1",
}


class Server(Lab):
    def __init__(self, root, shell):
        super().__init__(root, shell)
        for name, text in TOOLS.items():
            for what in ("passwd", "shadow", "groups", "home", "busy", "owners", "sudofull"):
                text = text.replace(f"@{what}", str({"home": self.home, "passwd": self.passwd, "shadow": root / "etc/shadow"}.get(what, root / what)))
            self.tool(name, text)
        (root / "groups").write_text("")
        (root / "owners").write_text("")
        (root / "root/.ssh").mkdir(parents=True)
        self.root_keys = root / "root/.ssh/authorized_keys"
        self.root_keys.write_text(f"ssh-ed25519 {KEY_NS} novashield\nssh-ed25519 {KEY_ROOT} me\n")
        for d in (self.lib, self.etc):  # nothing of NovaShield is there yet
            for f in d.iterdir():
                f.unlink()
            d.rmdir()

    def redirect(self, text):
        r = self.root
        for a, b in (("L=/usr/local/lib/novashield\nE=/etc/novashield", f"L={self.lib}\nE={self.etc}"), ("E=/etc/novashield;", f"E={self.etc};"),
                     ("/etc/skel", f"{r}/skel"), ("/root/.ssh", f"{r}/root/.ssh"), ("mkdir -p /usr/local/bin", "true"),
                     ("/etc/novashield/backup", f"{self.etc}/backup"), ("G=$(mktemp)", f"PATH={self.path}; G=$(mktemp)")):
            text = text.replace(a, b)
        return super().redirect(text)

    def script(self, text):
        return subprocess.run([*self.shell], input=self.redirect(text), capture_output=True, text=True, timeout=60,
                              env=self.env(PATH=self.path, SUDO_UID="1000", SUDO_USER="chris"))

    def install(self, user="", **kw):
        if user in gate.SOURCES:  # (Lab's own)
            return super().install(user)
        return self.script(gate.installer(user=user, tier="protect", key=PUB, **{"keep_root_key": True, "backup": True, **kw}))

    def person(self, name="chris", *keys, password="$6$salt$hash", files=("notes.txt",), groups="sudo", rule=""):
        """An account that somebody uses."""
        ak = self.user(name, f"ssh-ed25519 {KEY_NS} novashield", *keys, sudo=rule)
        for f in files:
            (self.home / name / f).write_text("mine\n")
        with (self.root / "groups").open("a") as f:
            f.write(f"{name}:{name} {groups}\n")
        self.shadow(name, password)
        return ak

    def shadow(self, name, value=None):
        f = self.root / "etc/shadow"
        if value is not None:
            f.write_text("".join(f"{name}:{value}:1::::::\n" if l.startswith(name + ":") else l for l in f.read_text().splitlines(True)))
        return next((l.split(":")[1] for l in f.read_text().splitlines() if l.startswith(name + ":")), None)

    def state(self):
        """Everything a switch may change: accounts, sudo rules, key files, owners and modes, and what is noted."""
        owners = {}
        for l in (self.root / "owners").read_text().splitlines():
            owner, path = l.split(" ", 1)
            owners[path] = owner
        files = {str(f): (owners.get(str(f), "1000:1000"), f.stat().st_mode & 0o7777, f.read_text() if f.is_file() else None)
                 for f in sorted([*self.home.rglob("*"), *self.sudoers.iterdir()])}
        return self.passwd.read_text(), (self.root / "etc/shadow").read_text(), files, self.root_keys.read_text(), self.noted()

    def noted(self):
        return sorted(f.name for f in self.etc.glob("backup.*")) if self.etc.exists() else []


@pytest.fixture(params=SHELLS)
def server(request, tmp_path):
    return Server(tmp_path, request.param)


CASES = {
    "password": ({"files": (), "groups": ""}, "it has a password"),
    "locked-password": ({"files": (), "groups": "", "password": "!$6$salt$hash"}, "it has a password (locked)"),
    "no-password-needed": ({"files": (), "groups": "", "password": ""}, "it has a password"),
    "group": ({"files": (), "password": "!"}, "it is in the group sudo"),
    "files": ({"groups": "", "password": "*"}, "there are files in its home (notes.txt)"),
    "sudo-rules": ({"files": (), "groups": "", "password": "!", "rule": "chris ALL=(root) /usr/bin/systemctl\n"}, "it has sudo rules of its own"),
}


@pytest.mark.parametrize("case", CASES)
def test_an_account_somebody_uses_stays_as_it_is(server, case):
    how, why = CASES[case]
    server.person(**how)
    before = server.state()
    r = server.install("chris")
    assert r.returncode == 1 and f"the account chris is not NovaShield's alone: {why}" in r.stdout and "nothing was changed" in r.stdout
    assert server.state() == before and not server.lib.exists() and not server.etc.exists()  # not even the gate's files


def test_other_keys_and_shells_belong_to_somebody(server):
    server.person("alice", f"ssh-ed25519 {KEY_ALICE} alice", files=(), groups="", password="!")
    assert "it has other SSH keys" in server.install("alice").stdout
    # the key of NovaShield's honeypot sensors can only listen on ports: that is known by its options, not by a comment
    sensor = f"ssh-ed25519 {KEY_ALICE} novashield-honeypot-sensor"
    server.person("bea", sensor, files=(), groups="", password="!")
    assert "it has other SSH keys" in server.install("bea").stdout
    server.person("cleo", playbooks.sensor_key_line(sensor, [2222], "192.0.2.5"), files=(), groups="", password="!")
    assert "it has other SSH keys" not in server.install("cleo").stdout
    server.user("web")
    server.passwd.write_text(server.passwd.read_text().replace("/home/web:/bin/sh", "/home/web:/usr/sbin/nologin"))
    assert "it is an account of the system" in server.install("web").stdout


def test_a_new_account(server):
    before = server.state()
    r = server.install("novashield")
    assert r.returncode == 0 and "gate self-test ok" in r.stdout, r.stdout + r.stderr
    keys = server.home / "novashield/.ssh/authorized_keys"
    assert keys.read_text() == f'restrict,command="{server.lib}/gate" {PUB}\n' and server.shadow("novashield") == "!"
    assert (server.sudoers / "novashield").read_text() == server.gate_rule()
    owned = server.state()[2]
    assert [owned[str(p)][:2] for p in (keys.parent.parent, keys.parent, keys)] == [("0:0", 0o755), ("0:0", 0o755), ("0:0", 0o644)]
    assert server.noted() == ["backup.account", "backup.keys.none", "backup.sudoers.none"]
    assert (server.etc / "backup.account").stat().st_mode & 0o777 == 0o600
    # NovaShield cannot log in with it: the account goes again, also when a session of it takes a moment to end
    (server.root / "busy").write_text("")
    r = server.script(gate.rollback_script("novashield"))
    assert r.returncode == 0 and "restored the previous access" in r.stdout and server.state() == before


def test_an_account_of_novashields_own_is_switched_and_put_back_exactly(server):
    server.user("novashield", PUB, sudo=CLASSIC.format("novashield"))
    server.passwd.write_text(server.passwd.read_text().replace(":/bin/sh", ":/bin/bash"))
    server.shadow("novashield", "*")
    (server.home / "novashield").chmod(0o750)
    before = server.state()
    assert server.install("novashield").returncode == 0
    now = server.state()
    assert now[0].endswith(":/bin/sh\n") and server.shadow("novashield") == "!*" and (server.sudoers / "novashield").read_text() == server.gate_rule()
    assert server.script(gate.rollback_script("chris")).returncode == 0 and server.state() == now  # that is another account
    r = server.script(gate.rollback_script("novashield"))
    assert r.returncode == 0 and "restored the previous access" in r.stdout and server.state() == before
    assert "nothing to restore" in server.script(gate.rollback_script("novashield")).stdout


@pytest.mark.parametrize("problem", ["sudo", "self-test", "interrupted"])
@pytest.mark.parametrize("known", [PUB, "", None])
def test_an_installation_that_fails_undoes_itself(server, problem, known):
    if known is not None:  # an account of NovaShield's own, with its key or an empty key file (NovaShield was removed there before)
        server.user("novashield", *([known] if known else []), sudo=CLASSIC.format("novashield"))
    before = server.state()
    if problem == "sudo":
        (server.root / "sudofull").write_text("")
    elif problem == "self-test":
        server.tool("su", 'case "$*" in *SSH_ORIGINAL_COMMAND*) exit 1 ;; esac\n' + TOOLS["su"])
    else:
        server.tool("passwd", "kill -TERM $PPID; sleep 0.2")
    r = server.install("novashield")
    assert r.returncode == 1 and "restored the previous access" in r.stdout and server.state() == before, r.stdout + r.stderr


def test_what_could_not_be_put_back_is_said(server):
    server.user("novashield", PUB, sudo=CLASSIC.format("novashield"))
    server.passwd.write_text(server.passwd.read_text().replace(":/bin/sh", ":/bin/bash"))
    assert server.install("novashield").returncode == 0
    server.tool("usermod", "exit 1")
    r = server.script(gate.rollback_script("novashield"))
    assert r.returncode == 1 and "not everything is as it was before: the shell (/bin/bash)" in r.stdout and "restored" not in r.stdout
    assert "backup.account" in server.noted()  # it can be tried again
    server.tool("usermod", TOOLS["usermod"].replace("@passwd", str(server.passwd)).replace("@shadow", f"{server.root}/etc/shadow"))
    assert server.script(gate.rollback_script("novashield")).returncode == 0 and server.noted() == []


def test_by_hand_the_key_leaves_root_when_everything_works(server):
    assert server.install("novashield", keep_root_key=False, backup=False).returncode == 0
    assert KEY_NS not in server.root_keys.read_text() and KEY_ROOT in server.root_keys.read_text() and server.noted() == []
    assert server.install("novashield", keep_root_key=False, backup=False).returncode == 0  # once more, with another tier for example


@pytest.mark.parametrize("known", [False, True])
def test_the_setup_command_after_a_switch_whose_notes_are_still_there(server, known):
    """NovaShield works with the account already, only the last command of the switch did not reach the server."""
    if known:
        server.user("novashield", PUB, sudo=CLASSIC.format("novashield"))
    assert server.install("novashield").returncode == 0 and "backup.account" in server.noted()
    now, calls = server.state()[:4], len(server.calls())
    r = server.install("novashield", backup=False)
    assert r.returncode == 0 and "restored" not in r.stdout and server.noted() == [] and server.state()[:4] == now, r.stdout + r.stderr
    assert not [c for c in server.calls()[calls:] if c.startswith(("userdel", "useradd", "deluser"))]  # the account was there all the time
    # a run that fails leaves the working account as well
    server.install("novashield")
    (server.root / "sudofull").write_text("")
    r = server.install("novashield", backup=False)
    assert r.returncode == 1 and "another sudo rule" in r.stdout and server.state()[:4] == now and server.noted() == []


@pytest.mark.parametrize("known", [False, True])
@pytest.mark.parametrize("ended", ["done", "killed"])
def test_a_switch_that_is_made_again_starts_from_the_state_before(server, known, ended):
    if known:
        server.user("novashield", PUB, sudo=CLASSIC.format("novashield"))
    before = server.state()
    if ended == "killed":  # the server was switched off while the installer worked
        server.tool("passwd", "kill -KILL $PPID; sleep 0.2")
    r = server.install("novashield")
    assert (r.returncode == 0) == (ended == "done") and "backup.account" in server.noted()
    server.tool("passwd", TOOLS["passwd"].replace("@shadow", f"{server.root}/etc/shadow"))
    r = server.install("novashield")
    assert r.returncode == 0 and "restored the previous access" in r.stdout and "gate self-test ok" in r.stdout, r.stdout + r.stderr
    assert (server.home / "novashield").is_dir() and (server.sudoers / "novashield").read_text() == server.gate_rule()
    assert server.script(gate.rollback_script("novashield")).returncode == 0 and server.state() == before


def test_an_account_an_earlier_version_changed_is_named(server):
    server.person(password="!$6$salt$hash", groups="").write_text(server.gate_line() + "\n")
    server.lib.mkdir()
    for name in gate.SOURCES:
        server.install(name)
    (server.sudoers / "chris").write_text(server.gate_rule("chris"))
    out = server.ssh("ping", user="chris").stdout
    assert "root=ok" in out and "account=it has a password (locked), there are files in its home (notes.txt)" in out
    info = gate.parse_version("NOVASHIELD-GATE version=x tier=protect forced=1 user=chris from=- files=y\n" + out)
    record = gate.access_record(info, "now")
    found = {r.check_id: r for r in checks.novashield_access(checks.Context(kind="linux", facts={"access": record}, connect_user="chris"))}
    assert found["NSA-010"].status == "warn" and "passwd -u chris" in found["NSA-010"].remediation and found["NSA-001"].status == "pass"
    server.user("novashield", server.gate_line(), sudo=server.gate_rule())
    assert "account=" not in server.ssh("ping").stdout


def test_an_accepted_finding_hides_nothing_else(monkeypatch):
    class Gated(scan_helpers.Server):
        async def run(self, command, input=None, timeout=120, limit=None, out=None):
            if "collect" in command:
                return self._collect(out)
            return RunResult(0, f"NOVASHIELD-GATE version={gate.version()} tier=protect forced=1 user=chris from=- files=y pg=2,10,100 shield=-\n"
                                "root=ok tier=protect\naccount=it has a password (locked)\n", "", 0.0)

    async def synced(*args, **kwargs):
        return "unchanged"

    scan_helpers.notes(monkeypatch)
    monkeypatch.setattr(engine, "sync_shield", synced)
    rule = {"name": "game", "proto": "udp", "ports": "27015", "pps": 20, "enabled": True}
    hid = scan_helpers.add_host("accepted", username="chris", status="online", shield_enabled=True, port_guard=[rule])
    scan_helpers.connect(monkeypatch, Gated(scan_helpers.report(extra="@@NS:sshd\nport 22\n")))

    def open_after(*accepted):
        with session_scope() as db:
            for old in db.query(RiskAcceptance).filter(RiskAcceptance.host_id == hid):
                db.delete(old)
            for c in accepted:
                assert findings.accept(db, c, hid, None, "known", "boss", None)
        asyncio.run(engine.scan_host(hid))
        with session_scope() as db:
            last = db.query(Finding.scan_id).filter(Finding.host_id == hid).order_by(Finding.id.desc()).first()[0]
            found = db.query(Finding).filter(Finding.scan_id == last, Finding.category == "access", Finding.status == "warn", Finding.accepted.is_(False)).all()
            row = host_routes.fleet_row(db.get(Host, hid), None, {}, utcnow(), False, findings.accepted_checks(db).get(hid, ()))
            return {f.check_id for f in found}, " ".join(i["text"] for i in row["issues"])

    found, fleet = open_after()
    assert found == {"NSA-002", "NSA-008", "NSA-010"} and "may be somebody's" in fleet and "from any address" in fleet
    found, fleet = open_after("NSA-008")
    assert found == {"NSA-002", "NSA-010"} and "may be somebody's" in fleet
    found, fleet = open_after("NSA-010", "NSA-002")
    assert found == {"NSA-008"} and "may be somebody's" not in fleet and "from any address" not in fleet


# ----------------------------------------------------------------------------------------------- NovaShield's side

class Shell:
    """The root shell NovaShield keeps open: every script runs in the lab."""

    def __init__(self, server):
        self.server, self.fails = server, None

    async def run(self, script, timeout=300):
        if self.fails and self.fails in script:
            raise SSHError("connection lost")
        r = self.server.script(script)
        return RunResult(r.returncode, r.stdout + r.stderr, "", 0.0)

    async def close(self):
        pass


@pytest.fixture()
def switch(server, monkeypatch):
    shell, logins = Shell(server), []

    class Connection:
        def __init__(self, target=None):
            self.target = target

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            pass

        async def root_shell(self):
            return shell

        async def run(self, command, timeout=30, **kw):
            if self.target is None:
                return RunResult(127, "", "novashield-gate: not found", 0.0)
            r = server.run("version", SSH_ORIGINAL_COMMAND=command)
            return RunResult(r.returncode, r.stdout.replace("tier=protect", logins[0]) if logins else r.stdout, "", 0.0)

    async def opened(host_id, purpose=""):
        return Connection()

    async def connect(target):
        return Connection(target)
    monkeypatch.setattr(engine, "open_host", opened)
    monkeypatch.setattr(engine, "connect", connect)
    monkeypatch.setattr(engine, "build_target", lambda host: Target(address=host.address, port=22, username=host.username, private_key="x"))

    def go(username, managed=True, sudo_mode="nopasswd"):
        with session_scope() as db:
            key = Credential(name=f"key {time.time_ns()}", kind="ssh_key", secret_enc="x", public_key=PUB, managed=managed)
            db.add(key)
            db.flush()
            h = Host(name=f"switch-{time.time_ns()}", address="192.0.2.180", kind="linux", username=username, credential_id=key.id,
                     sudo_mode=sudo_mode, sudo_password_enc="x")
            db.add(h)
            db.flush()
            hid = h.id
        try:
            res = asyncio.run(engine.restrict_access(hid, "protect"))
        except Exception as exc:  # noqa: BLE001
            res = exc
        with session_scope() as db:
            h = db.get(Host, hid)
            return res, (h.username, h.sudo_mode, h.sudo_password_enc, engine.access_of(h)["mode"])
    go.shell, go.logins = shell, logins
    return go


def test_novashield_gets_its_own_account_next_to_a_persons(server, switch):
    ak = server.person("chris", f"ssh-ed25519 {KEY_ALICE} chris", password="!$6$salt$hash")
    before = server.state()
    res, stored = switch("chris", sudo_mode="password")
    assert res["user"] == "novashield" and stored == ("novashield", "nopasswd", None, "gate")
    assert ak.read_text() == f"ssh-ed25519 {KEY_ALICE} chris\n"  # only NovaShield's key is gone
    now, chris = server.state(), str(server.home / "chris")
    assert [l for l in now[0].splitlines() if l.startswith("chris")] == before[0].splitlines() and server.shadow("chris") == "!$6$salt$hash"
    assert {k: v for k, v in now[2].items() if k.startswith(chris) and k != str(ak)} == {k: v for k, v in before[2].items() if k != str(ak)}
    assert "chris is not NovaShield's alone" in res["notes"][0] and "passwd -u chris" in res["notes"][1] and server.noted() == []


@pytest.mark.parametrize("managed", [True, False])
@pytest.mark.parametrize("own", ["", "chris ALL=(ALL) ALL\n"])
def test_the_full_sudo_rule_of_the_old_setup_is_taken_back_or_named(server, switch, managed, own):
    ak = server.person("chris", rule=own or CLASSIC.format("chris"))
    if own:  # the setup left this rule alone and wrote its own next to it
        (server.sudoers / "chris-novashield").write_text(CLASSIC.format("chris"))
    res, stored = switch("chris", managed=managed)
    assert stored[0] == "novashield" and (server.sudoers / "chris").read_text() == (own or CLASSIC.format("chris"))
    assert not (server.sudoers / "chris-novashield").exists() and (KEY_NS in ak.read_text()) == (not managed)
    named = [n for n in res["notes"] if "/sudoers.d/chris gives chris root without a password" in n]
    assert len(named) == (0 if own else 1) and len(res["notes"]) == 1 + len(named) + (not managed), res["notes"]


def test_the_other_name_when_novashield_is_somebodys(server, switch):
    server.person("novashield")
    res, stored = switch("root")
    assert res["user"] == stored[0] == "novashield-gate" and KEY_NS not in server.root_keys.read_text() and res["notes"] == []


def test_an_imported_key_stays_where_its_owner_uses_it(server, switch):
    res, stored = switch("root", managed=False)
    assert stored[0] == "novashield" and KEY_NS in server.root_keys.read_text() and "it still opens root" in res["notes"][0]


@pytest.mark.parametrize("problem", ["login", "database", "root-key"])
def test_a_switch_that_does_not_work_leaves_the_access_as_it_was(server, switch, monkeypatch, problem):
    server.person()
    before = server.state()
    if problem == "login":
        switch.logins.append("tier=monitor")
    elif problem == "database":
        real = engine._store_access

        def busy(host_id, record, user=""):
            if user:
                raise RuntimeError("database is locked")
            return real(host_id, record)
        monkeypatch.setattr(engine, "_store_access", busy)
    else:
        switch.shell.fails = "backup.*\nU=chris"
    res, stored = switch("chris")
    if problem == "root-key":  # everything works: only the old key could not be removed
        assert stored[0] == "novashield" and "connection was lost while NovaShield's key was removed from chris" in res["notes"][-1]
        return
    assert "the previous access is in place" in str(res) and stored == ("chris", "nopasswd", "x", "legacy") and server.state() == before


def test_an_undo_that_does_not_work_is_not_called_restored(server, switch):
    switch.logins.append("tier=monitor")
    switch.shell.fails = "undo\n"
    res, stored = switch("root")
    assert "could not check whether the previous access was restored" in str(res) and stored[0] == "root"


def test_a_switch_that_ended_before_novashield_logged_in_works_the_second_time(server, switch, monkeypatch):
    real = engine.connect

    async def stopped(target):
        raise asyncio.CancelledError
    monkeypatch.setattr(engine, "connect", stopped)
    with pytest.raises(asyncio.CancelledError):
        switch("root")
    assert "backup.account" in server.noted() and KEY_NS in server.root_keys.read_text()
    monkeypatch.setattr(engine, "connect", real)
    res, stored = switch("root")
    assert stored == ("novashield", "nopasswd", None, "gate") and res["notes"] == [] and server.noted() == [], res
    assert (server.home / "novashield/.ssh/authorized_keys").read_text().endswith(f"{PUB}\n") and KEY_NS not in server.root_keys.read_text()


def test_a_switch_that_novashield_did_not_finish_is_made_at_the_next_scan(monkeypatch):
    async def stopped(*args, **kwargs):
        raise asyncio.CancelledError
    monkeypatch.setattr(engine, "restrict_access", stopped)
    with session_scope() as db:
        key = Credential(name=f"key {time.time_ns()}", kind="ssh_key", secret_enc="x", public_key=PUB)
        db.add(key)
        db.flush()
        h = Host(name=f"stopped-{time.time_ns()}", address="192.0.2.181", kind="linux", credential_id=key.id, options={"auto_gate": "protect"})
        db.add(h)
        db.flush()
        hid = h.id
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(engine._maybe_auto_gate(hid))
    with session_scope() as db:
        assert db.get(Host, hid).options["auto_gate"] == "protect"


def test_the_classic_setup_locks_only_a_new_account(server, monkeypatch):
    install = "install -d -m 700"
    text = host_routes.setup_body(PUB, "chris").replace(install, "true " + install).replace("sudo -u", "true")
    server.person(rule="chris ALL=(ALL) ALL\n")
    r = server.script(text)
    assert server.shadow("chris") == "$6$salt$hash" and (server.sudoers / "chris").read_text() == "chris ALL=(ALL) ALL\n", r.stderr
    assert (server.sudoers / "chris-novashield").read_text() == CLASSIC.format("chris")
    assert server.script(gate.local_script(["uninstall", "chris", KEY_NS])).returncode == 0  # and with NovaShield it goes again
    assert sorted(f.name for f in server.sudoers.iterdir()) == ["chris"]
    server.script(text.replace("U=chris", "U=fresh"))
    assert server.shadow("fresh") == "!" and re.search(r"^passwd -l fresh$", server.log.read_text(), re.M)
