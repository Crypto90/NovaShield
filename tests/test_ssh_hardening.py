# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The SSH playbook keeps the ways in that people use, names them, and puts back exactly what was there."""
import hashlib
import time

import pytest

from gate_lab import SHELLS
from novashield.db import session_scope
from novashield.models import Credential, Host, Scan
from novashield.remediation import playbooks as pbs
from novashield.remediation import runner
from novashield.scanner.parse import parse_accounts
from playbook_lab import Lab

PB = pbs.get("ssh_hardening")


def info(root="yes", password="yes", keys=(), root_keys=0, people=("root", "anna"), user="novashield", **config):
    return {"ssh_ports": [22], "user": user, "cred_kind": "ssh_key", "ns_ip": "198.51.100.250",
            "facts": {"sshd": {"mode": "effective", "config": {"permitrootlogin": root, "passwordauthentication": password, **config}},
                      "accounts": {"people": [*people, user], "shell_users": [*people, user, "postgres"], "root_keys": root_keys},
                      "ssh_keys": [{"user": u, "fingerprint": f"SHA256:{u}"} for u in keys]}}


@pytest.mark.parametrize("server,passwords_off", [
    (info(keys=("root", "anna"), root_keys=1), False),  # everybody has a key, but nobody knows whose it is
    (info(keys=("anna",)), False),
    (info(root="no", keys=("anna",), root_keys=2), False),
    (info(password="no"), True),  # never looser than today: what an earlier run wrote is written again
    (info(password="no", kbdinteractiveauthentication="yes"), False),
    ({**info(password="no"), "cred_kind": "password"}, False),
    ({**info(password="no"), "cred_kind": None}, True),  # a push agent: NovaShield does not sign in there at all
    ({"user": "novashield", "cred_kind": "ssh_key", "facts": {}}, False),  # never scanned
    ({**info(), "facts": {**info(password="no")["facts"], "sshd": {"mode": "file", "config": {"passwordauthentication": "no"}}}}, False),  # perhaps for some users only
])
def test_how_people_sign_in_stays_unless_somebody_changes_it(server, passwords_off):
    d = PB.merged(server, {})
    assert (d["disable_password_auth"], d["root_login"]) == (passwords_off, "keep")
    script = pbs.render(PB, server, {}, "t1")
    assert ("\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n" in script) is passwords_off and "\nPermitRootLogin " not in script
    if server["cred_kind"] != "password":
        script = pbs.render(PB, server, {"disable_password_auth": True, "root_login": "prohibit-password"}, "t1")
        assert "\nPasswordAuthentication no\n" in script and "\nPermitRootLogin prohibit-password\n" in script


def with_ns_key(server, *users, access=None, **line):
    """The same server with NovaShield's key in the files of these accounts."""
    server["facts"]["ssh_keys"] += [{"user": u, "fingerprint": "SHA256:ns", "comment": "novashield", **line} for u in users]
    return {**server, "ns_keys": {"SHA256:ns"}, "access": access or {"mode": "legacy"}}


GATE = {"mode": "gate", "removes": True}


def without_a_key(server) -> str:
    """The accounts the dialog names as those that need a password."""
    line, = [n for n in PB.notes_for(server, {}) if n.startswith("No SSH key")] or [""]
    return line.removeprefix("No SSH key of their own is known for ").partition(" (NovaShield's does not count)")[0]


@pytest.mark.parametrize("server,named", [
    (with_ns_key(info(root_keys=1, people=("root",)), "root", access=GATE), "root"),  # its key was root's until the gate had an account; no scan since
    (with_ns_key(info(root_keys=1, people=(), user="root"), "root"), "root"),  # NovaShield signs in as root, and somebody else with the password
    (with_ns_key(info(root="no"), "anna", access=GATE), "anna"),  # the line of the gate is still in her file, NovaShield has its own account
    (with_ns_key(info(root="no", people=("root",), user="anna"), "anna"), "anna"),  # NovaShield uses her account
    (with_ns_key(info(root="no", people=("root",), user="anna"), "anna", access={**GATE, "account": "it has a password"}), "anna"),
    (with_ns_key(info(root="no", people=("root",), user="nsadmin"), "nsadmin", access=GATE), ""),  # an account nobody else uses
    (with_ns_key(info(root="no", people=("root",), user="nsadmin"), "nsadmin", access={"mode": "gate"}), "nsadmin"),  # an older gate does not know
    (with_ns_key(info(keys=("root", "anna"), root_keys=2), "root", "anna", access=GATE), ""),  # keys of their own next to it
])
def test_the_key_of_novashield_lets_nobody_else_in(server, named):
    assert without_a_key(server) == named


@pytest.mark.parametrize("line", [{"command": True}, {"comment": "novashield-honeypot-sensor"}, {"fingerprint": "MD5:00:11"},
                                  {"comment": "novashield"}, {"comment": "novashield:web1"}])  # of an earlier installation of NovaShield
def test_a_line_that_signs_nobody_in_is_no_key_of_a_person(line):
    server = info(root="no")
    server["facts"]["ssh_keys"] = [{"user": "anna", "fingerprint": "SHA256:x", "comment": "backup", **line}]
    assert without_a_key(server) == "anna"


def test_the_dialog_names_the_keys_it_counts():
    """A key that a server made for itself (Proxmox VE does) or that a backup uses looks like any other: only its owner knows."""
    server = with_ns_key(info(people=("root", "anna"), root_keys=2), "root")
    server["facts"]["ssh_keys"] += [{"user": "root", "fingerprint": "SHA256:Aa", "comment": "root@pve"}, {"user": "anna", "fingerprint": "SHA256:" + "b" * 43, "comment": ""},
                                    *({"user": "anna", "fingerprint": f"SHA256:{i}", "comment": f"anna@{i}"} for i in range(9))]
    text = " ".join(PB.notes_for(server, {}))
    assert "these let people in: root (root@pve); anna (SHA256:bbbbbbbbbbbb..., anna@0, anna@1, anna@2, anna@3, ...). NovaShield cannot see who holds them" in text
    assert "No SSH key" not in text and "upload files with a password (SFTP) are not listed here" in text
    text = " ".join(PB.notes_for(info(password="no"), {}))
    assert "SFTP" not in text and "these let people in" not in text  # nothing to lose


@pytest.mark.parametrize("today,chosen,lets_in,note", [
    ("no", "keep", "anna", "root has 2 SSH keys that cannot be used (as today): choose prohibit-password"),
    ("no", "no", "anna", "root has 2 SSH keys that cannot be used (as today)"),
    ("yes", "no", "anna", "root has 2 SSH keys that cannot be used any more"),
    ("forced-commands-only", "keep", "anna", "root has 1 SSH key that cannot be used (as today)"),  # the other one starts a command
    ("no", "prohibit-password", "root, anna", ""), ("yes", "keep", "root, anna", ""), ("without-password", "keep", "root, anna", ""),
])
def test_a_key_of_root_counts_only_where_root_may_sign_in(today, chosen, lets_in, note):
    server = info(root=today, root_keys=2)
    server["facts"]["ssh_keys"] = [{"user": "root", "fingerprint": "SHA256:a", "comment": "me@laptop"}, {"user": "root", "fingerprint": "SHA256:b", "command": True},
                                   {"user": "anna", "fingerprint": "SHA256:c", "comment": "anna@desk"}]
    text = "\n".join(PB.notes_for(server, {"root_login": chosen}))
    people = {"root": "root (me@laptop)", "anna": "anna (anna@desk)"}
    assert f"these let people in: {'; '.join(people[u] for u in lets_in.split(', '))}." in text
    assert note in text and ("cannot be used" in text) is bool(note)


def test_what_novashield_knows_about_its_own_keys():
    with session_scope() as db:
        old, now = (Credential(name=f"k{i}-{time.time_ns()}", kind="ssh_key", secret_enc="x", fingerprint=f"SHA256:{i}-{time.time_ns()}") for i in range(2))
        host = Host(name=f"h-{time.time_ns()}", address="192.0.2.61", kind="linux", username="anna", credential=now, options={"access": {"mode": "gate", "account": "it has a password"}})
        db.add_all([old, now, host])
        db.flush()
        facts = {**info(root="no", people=("root",), user="anna")["facts"], "ssh_keys": [{"user": "anna", "fingerprint": c.fingerprint} for c in (old, now)]}
        db.add(Scan(host_id=host.id, status="done", facts=facts))
        db.flush()
        server = runner.host_info(db, host)
        assert without_a_key(server) == "anna"
        db.rollback()


def test_what_would_lock_novashield_out_is_refused():
    server = {**info(keys=("root", "anna"), root_keys=1, user="root"), "cred_kind": "password"}
    for params in ({"root_login": "prohibit-password"}, {"root_login": "no"}, {"root_login": "keep", "disable_password_auth": True}):
        with pytest.raises(pbs.PlaybookError, match="lock it out"):
            pbs.render(PB, server, params, "t1")


def test_smaller_limits_stay():
    assert PB.merged(info(maxauthtries="2"), {})["max_auth_tries"] == 2 and PB.merged(info(maxauthtries="6"), {})["max_auth_tries"] == 3
    assert "\nLoginGraceTime 20\n" in pbs.render(PB, info(logingracetime="20"), {}, "t1") and "\nLoginGraceTime 30\n" in pbs.render(PB, info(logingracetime="0"), {}, "t1")


def test_accounts_without_a_key_are_named():
    notes = lambda i, p: " ".join(PB.notes_for(i, p))  # noqa: E731
    assert "No SSH key of their own is known for root, anna (NovaShield's does not count): with" in notes(info(), {}) and "stay as they are unless" in notes(info(), {})
    text = notes(info(), {"disable_password_auth": True, "root_login": "prohibit-password"})
    assert "with passwords switched off they can no longer sign in" in text and "no person can sign in as root" in text and "postgres" not in text
    assert "root has 2 SSH keys that cannot be used any more" in notes(info(keys=("root", "anna"), root_keys=2), {"root_login": "no"})
    assert "only checks that NovaShield itself" in notes(info(keys=("root", "anna"), root_keys=1), {})
    root = next(p for p in PB.meta(info())["params"] if p["name"] == "root_login")
    assert "only with a key" in root["help"]


def test_people_are_told_from_service_accounts():
    a = parse_accounts(["shell=root:0:/bin/bash", "shell=postgres:113:/bin/bash", "shell=anna:1000:/bin/bash", "shell=nobody:65534:/bin/sh", "shell=x::/bin/sh"])
    assert a["people"] == ["root", "anna"] and len(a["shell_users"]) == 5


# --------------------------------------------------------------------------------------------- on the server

MAIN = "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\nPort 22\n"


def server(tmp_path, shell="sh", main=MAIN):
    lab = Lab(tmp_path, shell)
    lab.tool("sshd", f'echo "sshd $*" >> {tmp_path}/calls\ncase "$1" in -t) ! cat {tmp_path}/etc/ssh/sshd_config {tmp_path}/etc/ssh/sshd_config.d/*.conf 2>/dev/null | grep -q "^{{BAD}}" ;; -T) echo "permitrootlogin x" ;; esac'.replace("{BAD}", "Bad"))
    lab.tool("systemctl", f'echo "$*" >> {tmp_path}/calls')
    lab.file("etc/ssh/sshd_config", main.replace("/etc", f"{tmp_path}/etc"))
    (tmp_path / "etc/ssh/sshd_config.d").mkdir()
    return lab


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("earlier", [None, "# of an earlier run\nPermitRootLogin no\n"])
def test_undo_puts_the_files_back(tmp_path, shell, earlier):
    lab = server(tmp_path, shell)
    drop, main = "etc/ssh/sshd_config.d/00-novashield.conf", lab.file("etc/ssh/sshd_config")
    if earlier:
        lab.file(drop, earlier)
    r = lab.run("ssh_hardening", info(), {"root_login": "prohibit-password"})
    assert r.returncode == 0 and "PermitRootLogin prohibit-password" in lab.file(drop) and lab.file("etc/ssh/sshd_config") == main, r.stdout
    lab.file("calls", "")
    lab.fire()
    assert lab.file(drop) == (earlier or "") and (tmp_path / drop).exists() is bool(earlier) and "reload ssh" in lab.file("calls")


def test_an_older_block_in_the_main_file_does_not_win(tmp_path):
    lab = server(tmp_path)
    before = lab.file("etc/ssh/sshd_config", "# >>> NovaShield (managed)\nPermitRootLogin no\n# <<< NovaShield\n" + lab.file("etc/ssh/sshd_config"))
    assert lab.run("ssh_hardening", info(keys=("root", "anna"), root_keys=1)).returncode == 0
    assert "NovaShield" not in lab.file("etc/ssh/sshd_config") and "PermitRootLogin yes" in lab.file("etc/ssh/sshd_config")
    lab.fire()
    assert lab.file("etc/ssh/sshd_config") == before


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("block,dropin,want", [
    ("", "# >>> NovaShield (managed)\nPermitRootLogin no\nMaxAuthTries 3\n# <<< NovaShield\n", ["PermitRootLogin no"]),
    ("# >>> NovaShield (managed)\npermitrootlogin prohibit-password\n# <<< NovaShield\n", "PermitRootLogin no\n", ["permitrootlogin prohibit-password"]),  # the first one counts
    ("", "", []), ("", "MaxAuthTries 3\n", []),
])
def test_keeping_the_root_login_keeps_the_value_of_an_earlier_run(tmp_path, shell, block, dropin, want):
    lab, drop = server(tmp_path, shell), "etc/ssh/sshd_config.d/00-novashield.conf"
    lab.file("etc/ssh/sshd_config", block + lab.file("etc/ssh/sshd_config"))
    if dropin:
        lab.file(drop, dropin)
    for token in ("t1", "t2"):
        r = lab.run("ssh_hardening", info(), {"root_login": "keep"}, token)
        new = lab.file(drop).splitlines()
        assert r.returncode == 0 and [l for l in new if "rootlogin" in l.lower()] == want and new[-1] == "# <<< NovaShield", r.stdout
        assert "NovaShield" not in lab.file("etc/ssh/sshd_config") and "PermitRootLogin yes" in lab.file("etc/ssh/sshd_config")
        lab.timer(token).unlink()


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("block", ["", "# >>> NovaShield (managed)\nPermitRootLogin no\n# <<< NovaShield\n"])
@pytest.mark.parametrize("chosen", ["no", "prohibit-password"])
def test_the_root_login_of_the_server_comes_back(tmp_path, shell, block, chosen):
    lab, drop = server(tmp_path, shell), "etc/ssh/sshd_config.d/00-novashield.conf"
    own = lab.file("etc/ssh/sshd_config")
    lab.file("etc/ssh/sshd_config", block + own)
    said = ""
    for token, choice in (("t1", chosen), ("t2", "keep"), ("t3", "server"), ("t4", "keep")):
        r = lab.run("ssh_hardening", info(), {"root_login": choice}, token)
        assert r.returncode == 0 and (f"\nPermitRootLogin {chosen}\n" in lab.file(drop)) is (token in ("t1", "t2")), r.stdout
        said += r.stdout
        lab.timer(token).unlink()
    assert "PermitRootLogin" not in lab.file(drop) and "MaxAuthTries" in lab.file(drop) and lab.file("etc/ssh/sshd_config") == own
    assert said.count(f"PermitRootLogin {chosen}: stays as an earlier run of this playbook set it (Root login 'server' takes it back)") == 1


def test_what_an_earlier_run_switched_off_stays_off(tmp_path):
    lab, drop = server(tmp_path), "etc/ssh/sshd_config.d/00-novashield.conf"
    lab.file("etc/ssh/sshd_config.d/50-otp.conf", "Match User root\n  AuthenticationMethods publickey,keyboard-interactive\n")
    lab.run("ssh_hardening", info(), {"disable_password_auth": True})
    lab.timer().unlink()
    now = info(password="no", kbdinteractiveauthentication="yes")
    assert not PB.merged(now, {})["disable_password_auth"]
    r = lab.run("ssh_hardening", now, {}, "t2")
    assert "\nPasswordAuthentication no\n" in lab.file(drop) and "Kbd" not in lab.file(drop) and "PasswordAuthentication no: stays as an earlier run of this playbook set it (to allow it again, wait for the scan" in r.stdout
    lab.timer("t2").unlink()
    lab.run("ssh_hardening", info(password="no"), {"disable_password_auth": False}, "t3")  # ticked before the run, and somebody took that out
    assert "Authentication no" not in lab.file(drop)


@pytest.mark.parametrize("where", ["main", "drop-in"])
@pytest.mark.parametrize("methods,left,gone", [
    ("publickey,keyboard-interactive", "KbdInteractive", "Password"), ("publickey,keyboard-interactive:pam", "KbdInteractive", "Password"),
    ("publickey,password", "Password", "KbdInteractive"), ("publickey", None, None),
])
def test_logins_in_several_steps_keep_working(tmp_path, where, methods, left, gone):
    lab = server(tmp_path)
    block = f"Match User root\n  AuthenticationMethods {methods}\n"
    if where == "main":
        lab.file("etc/ssh/sshd_config", lab.file("etc/ssh/sshd_config") + block)
    else:
        lab.file("etc/ssh/sshd_config.d/50-otp.conf", block)
    r = lab.run("ssh_hardening", info(), {"disable_password_auth": True})
    new = lab.file("etc/ssh/sshd_config.d/00-novashield.conf")
    assert r.returncode == 0 and "PermitEmptyPasswords no" in new, r.stdout
    for kind in ("KbdInteractive", "Password"):
        assert (f"\n{kind}Authentication no" in new) is (kind != left) and (f"{kind}Authentication stays as it is" in r.stdout) is (kind == left)


def test_what_is_off_stays_off_next_to_a_login_in_two_steps(tmp_path):
    """One account signs in with key and password; its block switches passwords on for itself."""
    lab, drop = server(tmp_path), "etc/ssh/sshd_config.d/00-novashield.conf"
    lab.run("ssh_hardening", info(), {"disable_password_auth": True})
    lab.timer().unlink()
    lab.file("etc/ssh/sshd_config.d/20-two-steps.conf", "Match User anna\n  PasswordAuthentication yes\n  AuthenticationMethods publickey,password\n")
    lab.tool("sshd", '[ "$1" != -T ] || printf "passwordauthentication no\\nkbdinteractiveauthentication no\\n"')
    for token, params in (("t2", {}), ("t3", {"disable_password_auth": True})):
        r = lab.run("ssh_hardening", info(password="no"), params, token)
        assert r.returncode == 0 and "\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n" in lab.file(drop) and "needs it" not in r.stdout, r.stdout
        lab.timer(token).unlink()


def test_a_configuration_sshd_cannot_read(tmp_path):
    lab = server(tmp_path)
    lab.file("etc/ssh/sshd_config.d/50-x.conf", "Bad yes\n")
    r = lab.run("ssh_hardening", info())
    assert r.returncode == 1 and "Nothing was changed" in r.stdout and not lab.timer().exists() and "reload" not in lab.file("calls")  # a reload would end it
    lab.file("etc/ssh/sshd_config.d/50-x.conf", "")
    lab.tool("sshd", f'[ "$1" != -t ] || [ ! -f {tmp_path}/etc/ssh/sshd_config.d/00-novashield.conf ]')  # it rejects the new file
    r = lab.run("ssh_hardening", info())
    assert r.returncode == 1 and "sshd -t rejected" in r.stdout and not lab.file("etc/ssh/sshd_config.d/00-novashield.conf") and not lab.timer().exists()


def test_passwords_somebody_has_allowed_since_the_last_scan(tmp_path):
    """The box is ticked because passwords were off then, and nobody was warned."""
    for off in ("no", "yes"):
        (tmp_path / off).mkdir()
        lab, drop = server(tmp_path / off), "etc/ssh/sshd_config.d/00-novashield.conf"
        lab.tool("sshd", f'[ "$1" != -T ] || printf "passwordauthentication {off}\\nkbdinteractiveauthentication no\\n"')
        r = lab.run("ssh_hardening", info(password="no"))
        assert r.returncode == (off == "yes") and ("Nothing was changed - scan this server" in r.stdout) is (off == "yes") is not bool(lab.file(drop)), r.stdout
        assert lab.timer().exists() is (off == "no")
    assert lab.run("ssh_hardening", info(password="no"), {"disable_password_auth": False}, "t2").returncode == 0  # nothing is switched off
    lab.timer("t2").unlink()
    assert lab.run("ssh_hardening", info(password="yes"), {"disable_password_auth": True}, "t3").returncode == 0  # somebody chose it, and read who needs a password


@pytest.mark.parametrize("shell", SHELLS)
def test_a_choice_another_file_overrides_is_named(tmp_path, shell):
    lab = server(tmp_path, shell)
    now = ["permitrootlogin without-password", "passwordauthentication no"]

    def run(token, **params):
        lab.tool("sshd", f"[ \"$1\" != -T ] || cat <<'E'\n" + "\n".join(now) + "\nE")
        r = lab.run("ssh_hardening", info(), params, token)
        lab.timer(token).unlink()
        assert r.returncode == 0, r.stdout
        return [l.replace(str(tmp_path), "") for l in r.stdout.splitlines() if "NOTE" in l]
    assert run("t1", root_login="prohibit-password", disable_password_auth=True) == run("t2") == []
    lab.file("etc/ssh/sshd_config.d/00-lab.conf", "PermitRootLogin yes\n")
    lab.file("etc/ssh/sshd_config.d/50-cloud-init.conf", "PasswordAuthentication yes\n")  # comes later and does nothing
    now[0] = "permitrootlogin yes"
    assert run("t3", root_login="no") == ["[novashield] NOTE: 'PermitRootLogin no' does not take effect, /etc/ssh/sshd_config.d/00-lab.conf sets it first"]
    now[1] = "passwordauthentication yes"
    (tmp_path / "etc/ssh/sshd_config.d/50-cloud-init.conf").unlink()
    assert run("t4", root_login="server", disable_password_auth=True) == ["[novashield] NOTE: 'PasswordAuthentication no' does not take effect, /etc/ssh/sshd_config sets it first"]


def test_the_playbook_says_what_it_changed(tmp_path):
    lab, drop = server(tmp_path), "etc/ssh/sshd_config.d/00-novashield.conf"

    def run(token, **params):
        r = lab.run("ssh_hardening", info(), params, token)
        lab.timer(token).unlink()
        return [l.replace(str(tmp_path), "").split()[1:] for l in r.stdout.splitlines() if l.startswith("NS_CHANGED")]

    def now():
        return hashlib.sha256(lab.file(drop).encode()).hexdigest()
    assert run("t1") == [["/" + drop, "-", now()]]
    old = now()
    assert run("t2") == [] and run("t3", root_login="no") == [["/" + drop, old, now()]] != [["/" + drop, old, old]]
    old, main = now(), lab.file("etc/ssh/sshd_config")
    lab.file("etc/ssh/sshd_config", "# >>> NovaShield (managed)\nPermitRootLogin no\n# <<< NovaShield\n" + main)  # the block of an older version goes
    assert [c[0] for c in run("t4", root_login="no")] == ["/etc/ssh/sshd_config"] and lab.file("etc/ssh/sshd_config") == main
