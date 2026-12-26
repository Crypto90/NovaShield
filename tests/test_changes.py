# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What has changed on a server is told once and stays in its finding, and in the weekly report, until somebody confirms it."""
import re
from datetime import timedelta

import asyncssh

from novashield import ai, report, sensors
from novashield.db import session_scope
from novashield.models import AuditLog, Finding, RiskAcceptance, Scan, utcnow
from novashield.scanner import parse
from phone_helpers import phone  # noqa: F401
from scan_helpers import change
from test_accepted_risks import _accept, boss  # noqa: F401
from test_scan_news import lab  # noqa: F401
from web_helpers import add_user, browser, drop_user


def _key(name, user="root", comment="somebody@laptop"):
    return {"user": user, "fingerprint": f"SHA256:{name}", "type": "ED25519", "comment": comment}


def _port(n):
    return {"proto": "tcp", "addr": "*", "port": n, "process": "app", "family": "4", "exposed": True}


def _held(n, *programs):
    """An open port as ss shows it: the process that was started last comes first."""
    names = ",".join(f'("{p}",pid={pid},fd=3)' for pid, p in reversed([(1 if p == "systemd" else 900 + i, p) for i, p in enumerate(programs)]))
    return parse.parse_listening([f"tcp LISTEN 0 100 0.0.0.0:{n} 0.0.0.0:* users:({names})"])[0]


def _score(lab):
    with session_scope() as db:
        return db.query(Scan.score).filter(Scan.host_id == lab.id).order_by(Scan.id.desc()).limit(1).scalar()


def _earlier(lab, by):
    """The scans up to now were made that much earlier."""
    with session_scope() as db:
        for s in db.query(Scan).filter(Scan.host_id == lab.id):
            s.started_at, s.finished_at = s.started_at - by, s.finished_at - by
            s.summary = {**s.summary, "changes": {c: {i: (utcnow() - by).strftime("%Y-%m-%dT%H:%M:%SZ") for i in x} for c, x in s.summary["changes"].items()}}


def _changes(lab, days=7):
    with session_scope() as db:
        return next(h for h in report.build(db, days)["hosts"] if h["id"] == lab.id)["changes"]


def test_a_new_key_stays_listed_until_it_is_confirmed(lab, boss):  # noqa: F811
    lab.scan()
    lab.scan()
    score = _score(lab)
    lab.facts["ssh_keys"] = [_key("A")]
    (n,) = lab.scan()
    assert n.event == "change" and n.severity == "high" and "root: SHA256:A somebody@laptop" in n.message and "until somebody confirms" in n.message
    f = lab.finding("CHG-001")
    assert f.status == "warn" and "Not confirmed" not in f.evidence and _score(lab) < score
    found_at = _changes(lab)[0]["at"]
    for _ in range(3):  # "Scan now" to look at the message, and the next ones by themselves
        assert lab.scan(minutes=1) == []
        f = lab.finding("CHG-001")
        assert (f.status, f.severity, f.items) == ("warn", "high", ["root: SHA256:A"]) and _score(lab) == score  # it counted once
        assert f.evidence == f"Not confirmed yet: root: SHA256:A (since {found_at[:16].replace('T', ' ')} UTC)"
    # another one: only that is told, both are listed
    lab.facts["ssh_keys"].append(_key("B", "alice"))
    (n,) = lab.scan()
    assert "SHA256:B" in n.message and "SHA256:A" not in n.message
    f = lab.finding("CHG-001")
    assert f.items == ["alice: SHA256:B", "root: SHA256:A"] and f.evidence.startswith("alice: SHA256:B somebody@laptop. Not confirmed yet: root: SHA256:A (since ")
    assert boss.post(f"/api/findings/{f.id}/confirm").status_code == 200 and lab.finding("CHG-001").accepted
    for _ in range(2):
        assert lab.scan() == [] and lab.finding("CHG-001").status == "pass"
    with session_scope() as db:
        a = db.query(AuditLog).filter(AuditLog.action == "change.confirmed").order_by(AuditLog.id.desc()).first()
        assert a.actor.startswith("boss") and a.target == lab.name and "root: SHA256:A" in a.detail
        assert db.query(RiskAcceptance).filter(RiskAcceptance.host_id == lab.id).count() == 0  # a key like it is news again
    lab.facts["ssh_keys"].append(_key("C"))
    assert len(lab.scan()) == 1


def test_only_what_is_on_the_page_is_confirmed(lab, boss):  # noqa: F811
    lab.scan()
    lab.facts["ssh_keys"] = [_key("A")]
    lab.scan()
    old = lab.finding("CHG-001")
    lab.facts["ssh_keys"].append(_key("B"))
    lab.scan()
    assert boss.post(f"/api/findings/{old.id}/confirm").status_code == 409 and not lab.finding("CHG-001").accepted
    assert boss.post(f"/api/findings/{lab.finding('INT-001').id}/confirm").status_code == 404  # not a check of changes
    viewer = browser(boss.app, add_user("eve", role="viewer"))
    assert viewer.post(f"/api/findings/{lab.finding('CHG-001').id}/confirm").status_code == 403
    drop_user("eve")


def test_what_is_gone_again_is_not_listed(lab):  # noqa: F811
    lab.scan()
    lab.facts["listening"], lab.facts["accounts"]["shell_users"] = [_port(9000)], ["root", "eve"]
    lab.facts["persistence"] = {"cron": ["/etc/cron.d/x|1"], "enabled_units": ["x.service"], "suid": ["/usr/bin/x"]}
    (n,) = [n for n in lab.scan() if n.event == "change"]
    assert all(x in n.message for x in ("tcp/9000 (app)", "eve", "/etc/cron.d/x", "service x.service", "/usr/bin/x"))
    lab.scan()
    assert [lab.finding(c).status for c in ("CHG-002", "CHG-003", "CHG-004", "CHG-005")] == ["warn"] * 4
    assert lab.finding("CHG-004").items == ["/etc/cron.d/x", "x.service"]
    lab.facts["listening"], lab.facts["persistence"] = [], {"enabled_units": ["x.service"]}
    assert lab.scan() == []
    assert [lab.finding(c).status for c in ("CHG-002", "CHG-003", "CHG-004", "CHG-005")] == ["warn", "pass", "warn", "pass"]
    assert lab.finding("CHG-004").items == ["x.service"]
    # the report still has it, with everything else of the week
    what = {(c["title"], c["what"]): c["open"] for c in _changes(lab)}
    assert what[("New listening ports", "tcp/9000 (app)")] is False and what[("New login accounts", "eve")] is True


def test_a_port_that_several_programs_hold(lab, boss):  # noqa: F811
    """A mail server's smtpd comes and goes, its master stays. sshd is started by the first login."""
    ports = lab.facts["listening"] = [_held(25, "master"), _held(22, "systemd")]
    lab.facts.update(all_programs=True, process_names=["master", "nc", "smtpd", "sshd", "systemd"])
    lab.scan()
    for mail, ssh in ((("master", "smtpd"), ("systemd", "sshd")), (("master",), ("systemd",))):
        ports[:] = [_held(25, *mail), _held(22, *ssh)]
        assert lab.scan() == [] and lab.finding("CHG-003").status == "pass"
    ports.append(_held(465, "master", "smtpd"))
    (n,) = lab.scan()
    assert "tcp/465 (master, smtpd)" in n.message and lab.finding("CHG-003").items == ["tcp/465 (master)"]
    ports[2] = _held(465, "master")
    assert lab.scan() == [] and lab.finding("CHG-003").items == ["tcp/465 (master)"]  # until somebody confirms it
    _accept(boss, lab, "CHG-003")
    for now in ([], [_held(465, "master", "smtpd")]):
        ports[2:] = now
        assert lab.scan() == []
    ports[:] = [_held(25, "nc"), *ports[1:]]
    (n,) = lab.scan()
    assert "tcp/25 (nc)" in n.message and lab.finding("CHG-003").items == ["tcp/25 (nc)"]


def test_ports_an_earlier_version_has_stored(lab):  # noqa: F811
    """It knew one program of a port, the one that was started last."""
    lab.facts["listening"] = [{**_port(n), "process": p} for n, p in ((22, "sshd"), (25, "smtpd"), (80, "nginx"), (993, "imap-login"), (8080, "java"))]
    lab.facts["process_names"] = ["dovecot", "imap-login", "java", "master", "nginx", "smtpd", "sshd", "systemd"]
    lab.scan()
    lab.facts["listening"] = [_held(22, "systemd"), _held(25, "master"), _held(80, "nginx"), _held(993, "dovecot", "imap-login"), _held(8080, "nc")]
    lab.facts["process_names"].append("nc")
    lab.facts["all_programs"] = True
    lab.scan()
    assert lab.finding("CHG-003").items == ["tcp/8080 (nc)"]
    lab.facts["listening"][1] = _held(25, "nginx")  # from now on all programs are known
    lab.scan()
    assert lab.finding("CHG-003").items == ["tcp/25 (nginx)", "tcp/8080 (nc)"]


def test_a_cron_job_stays_listed_while_the_other_files_are_unread(lab):  # noqa: F811
    """No scan could read the list of files that start programs completely yet: /etc/cron.d is compared by itself."""
    lab.facts["incomplete"] = {"persistence": ["starts"]}
    lab.facts["persistence"] = {"starts": ["/etc/udev/rules.d/x.rules|1"], "cron": []}
    lab.scan()
    lab.facts["persistence"]["cron"] = ["/etc/cron.d/x|1"]
    assert len(lab.scan()) == 1
    for _ in range(2):
        assert lab.scan() == [] and lab.finding("CHG-004").items == ["/etc/cron.d/x"]
    lab.facts["persistence"]["cron"] = []
    assert lab.scan() == [] and lab.finding("CHG-004").status == "pass"


def test_a_file_that_changes_again_is_told_again(lab):  # noqa: F811
    lab.facts["integrity"]["files"] = {"/etc/passwd": "1", "/etc/sudoers": "1"}
    lab.facts["persistence"] = {"starts": ["/etc/cron.daily/x|1"]}
    lab.scan()
    for content in ("2", "3"):
        lab.facts["integrity"]["files"]["/etc/passwd"] = content
        lab.facts["persistence"] = {"starts": [f"/etc/cron.daily/x|{content}"]}
        (n,) = lab.scan()
        assert "changed /etc/passwd" in n.message and "/etc/cron.daily/x" in n.message
        assert lab.scan() == []
    f = lab.finding("CHG-007")
    assert f.status == "warn" and f.items == ["/etc/passwd"] and "Not confirmed yet: /etc/passwd (since" in f.evidence
    # what was changed and taken back again stays listed as well
    lab.facts["integrity"]["files"]["/etc/sudoers"] = "2"
    lab.scan()
    lab.facts["integrity"]["files"]["/etc/sudoers"] = "1"
    lab.scan()
    lab.scan()
    f = lab.finding("CHG-007")
    assert set(f.items) == {"/etc/passwd", "/etc/sudoers"} and f.severity == "high"


def test_a_replaced_program_stays_listed_until_its_package_explains_it(lab):  # noqa: F811
    integrity = lab.facts["integrity"]
    integrity.update(bins={"/usr/bin/ps": "1", "/usr/bin/sudo": "1"}, owners={"/bin/ps": "procps 1", "/bin/sudo": "sudo 1"}, verified=["procps", "sudo"])
    lab.scan()
    integrity["bins"]["/usr/bin/ps"] = "2"
    (n,) = lab.scan()
    assert n.severity == "high" and "procps 1 is the version it was before" in n.message
    integrity["bins"]["/usr/bin/sudo"], integrity["owners"]["/bin/sudo"] = "2", "sudo 2"  # an ordinary update meanwhile
    assert lab.scan() == []
    f = lab.finding("CHG-008")
    assert (f.status, f.severity, f.items) == ("warn", "high", ["/usr/bin/ps"])
    integrity["bins"]["/usr/bin/ps"], integrity["owners"]["/bin/ps"] = "3", "procps 2"
    assert lab.scan() == [] and (lab.finding("CHG-008").status, lab.finding("CHG-008").items) == ("info", ["/usr/bin/ps"])
    assert lab.scan() == [] and lab.finding("CHG-008") is None


def test_an_accepted_change_is_not_told(lab, boss):  # noqa: F811
    """A file that a program writes every day: accepted is what the finding names, whenever it changes."""
    lab.facts["integrity"]["files"] = {"/etc/hosts": "0"}
    lab.scan()
    lab.facts["integrity"]["files"]["/etc/hosts"] = "1"
    assert len(lab.scan()) == 1
    _accept(boss, lab, "CHG-007")
    for n in range(2, 5):
        lab.facts["integrity"]["files"]["/etc/hosts"] = str(n)
        assert lab.scan() == [] and lab.finding("CHG-007").accepted
    assert lab.scan() == [] and lab.finding("CHG-007").status == "pass"


def test_what_is_confirmed_is_shown(lab, boss):  # noqa: F811
    """A package with many services, and something else that came with it: the page names all of it next to the button."""
    lab.facts["integrity"].update(files={"/etc/passwd": "1"}, bins={"/usr/bin/ls": "1"}, owners={}, verified=[])
    lab.facts["persistence"] = {"starts": []}
    lab.scan()
    keys, units, suid = [f"K{i:02}" for i in range(12)], [f"s{i:02}.service" for i in range(67)], [f"/usr/lib/s{i:02}" for i in range(12)]
    files = [*(f"/etc/cron.daily/a{i:02}" for i in range(11)), "/etc/profile.d/zz.sh"]
    lab.facts["ssh_keys"] = [_key(k) for k in keys]
    lab.facts["persistence"] = {"starts": [f"{f}|1" for f in files], "enabled_units": units, "suid": suid}
    lab.facts["integrity"].update(files={"/etc/passwd": "2", **{f"/etc/sudoers.d/s{i:02}": "1" for i in range(9)}}, bins={f"/opt/b{i:02}": "2" for i in range(17)})
    (n,) = [n for n in lab.scan() if n.event == "change"]
    assert re.search(r"- New/changed cron jobs.*: /etc/cron.daily/a00; .* \.\.\. \(79 in all\)\n", n.message)
    for _ in range(2):  # and in the scans after it
        for check, names in (("CHG-001", keys), ("CHG-004", files + units), ("CHG-005", suid), ("CHG-007", ["/etc/passwd", "/etc/sudoers.d/s08"]), ("CHG-008", ["/opt/b16"])):
            f = lab.finding(check)
            assert all(re.search(re.escape(x) + r"\b", f.evidence) for x in names), check
            assert all(i in f.evidence for i in f.items) and " more" not in f.evidence
        lab.scan()
    assert boss.post(f"/api/findings/{lab.finding('CHG-004').id}/confirm").status_code == 200
    with session_scope() as db:
        assert "(79): " in db.query(AuditLog).filter(AuditLog.action == "change.confirmed").order_by(AuditLog.id.desc()).first().detail
    # more than can be stored: it says so
    lab.facts["persistence"]["enabled_units"] = [f"t{i:03}.service" for i in range(600)]
    lab.scan()
    assert lab.finding("CHG-004").evidence.endswith("service t499.service and 100 more")
    lab.scan()
    assert lab.finding("CHG-004").evidence.endswith("(no more than 500 are listed)")


def test_a_change_with_a_long_name_stays_listed(lab):  # noqa: F811
    lab.facts["persistence"] = {"starts": []}
    lab.scan()
    unit, suid = f"/home/alice/.config/systemd/user/{'u' * 180}.service", f"/opt/{'d' * 210}/x"
    lab.facts["persistence"] = {"starts": [f"{unit}|1"], "suid": [suid]}
    (n,) = lab.scan()
    for _ in range(2):
        assert lab.scan() == []
        assert [(lab.finding(c).status, lab.finding(c).items) for c in ("CHG-004", "CHG-005")] == [("warn", [unit[:200]]), ("warn", [suid[:200]])]
    lab.facts["persistence"] = {}
    lab.scan()
    assert lab.finding("CHG-004").status == lab.finding("CHG-005").status == "pass"


def test_changes_found_before_the_update_stay_as_well(lab):  # noqa: F811
    """The last scan of an earlier version has no times: it is that of the scan."""
    lab.scan()
    lab.facts["ssh_keys"], lab.facts["persistence"] = [_key("A")], {"cron": ["/etc/cron.d/x|1"]}
    lab.scan()
    with session_scope() as db:
        s = db.query(Scan).filter(Scan.host_id == lab.id).order_by(Scan.id.desc()).first()
        s.summary, at = {k: v for k, v in s.summary.items() if k != "changes"}, s.finished_at
        db.query(Finding).filter(Finding.scan_id == s.id, Finding.check_id == "CHG-004").update({"items": ["/etc/cron.d/x|1"]})
    lab.facts["persistence"]["starts"] = ["/etc/cron.d/x|5"]
    assert lab.scan() == []
    assert f"SHA256:A (since {at:%Y-%m-%d %H:%M} UTC)" in lab.finding("CHG-001").evidence and lab.finding("CHG-004").status == "pass"


def test_what_is_accepted_does_not_wait_for_a_confirmation(lab, boss):  # noqa: F811
    files = lab.facts["integrity"]["files"] = {"/etc/hosts": "0", "/etc/passwd": "0"}
    lab.scan()
    files["/etc/hosts"] = "1"
    lab.scan()
    _accept(boss, lab, "CHG-007")
    files["/etc/passwd"] = "1"
    assert len(lab.scan()) == 1
    files["/etc/hosts"] = "2"
    for _ in range(3):
        assert lab.scan() == []
        f = lab.finding("CHG-007")
        assert (f.items, f.accepted) == (["/etc/passwd"], False) and re.fullmatch(r"Not confirmed yet: /etc/passwd \(since \S+ \S+ UTC\)", f.evidence)
    # both at once: the message names both, afterwards only one of them is open
    assert boss.post(f"/api/findings/{f.id}/confirm").status_code == 200
    files.update({"/etc/hosts": "3", "/etc/passwd": "3"})
    assert len(lab.scan()) == 1
    lab.scan()
    assert lab.finding("CHG-007").items == ["/etc/passwd"]


def test_the_weekly_report_lists_changes(lab, boss):  # noqa: F811
    lab.scan()
    lab.facts["ssh_keys"], lab.facts["listening"] = [_key("A")], [_port(9000)]
    lab.scan()
    _earlier(lab, timedelta(days=21))  # a scan today finds both of them still there
    lab.scan()
    assert boss.post(f"/api/findings/{lab.finding('CHG-003').id}/confirm").status_code == 200
    lab.scan()
    lab.facts["accounts"]["shell_users"] = ["root", "eve"]
    lab.scan()
    with session_scope() as db:
        r = report.build(db)
    mine = next(h for h in r["hosts"] if h["id"] == lab.id)
    today, then = f"{utcnow():%Y-%m-%d}", f"{utcnow() - timedelta(days=21):%Y-%m-%d}"
    assert [(c["what"], c["at"][:10], c["open"]) for c in mine["changes"]] == [("eve", today, True), ("root: SHA256:A", then, True), ("tcp/9000 (app)", then, False)]
    assert r["fleet"]["open_changes"] >= 2 and "change(s) nobody has confirmed" in report.summary_line(r)
    page = report.render_html(r)
    assert f"NOT CONFIRMED, {then}: New SSH keys: root: SHA256:A" in page and f"changed, {then}: New listening ports: tcp/9000 (app)" in page


def test_the_key_of_the_sensors_is_no_news(lab):  # noqa: F811
    """The key of NovaShield's honeypot sensors, in NovaShield's account, is no news. Any other key is."""
    with session_scope() as db:
        public = sensors.key(db)[1]
        own = sensors.fingerprint(db)
    assert own == asyncssh.import_public_key(public).get_fingerprint() and own.startswith("SHA256:")
    change(lab.id, username="novashield")
    lab.scan()
    own = {**_key("", "novashield", sensors.KEY_COMMENT), "fingerprint": own}
    lab.facts["ssh_keys"] = [own]
    assert lab.scan() == [] and lab.finding("CHG-001").status == "pass"
    lab.facts["ssh_keys"] += [_key("X", "root", sensors.KEY_COMMENT), _key("Y", "novashield", sensors.KEY_COMMENT + "-2"), {**own, "user": "root"}]
    (n,) = lab.scan()
    assert n.severity == "high" and lab.finding("CHG-001").items == sorted(["root: SHA256:X", "novashield: SHA256:Y", f"root: {own['fingerprint']}"])


def test_an_old_change_is_no_evidence_for_the_autopilot(lab):  # noqa: F811
    """A new key counts in the scan that finds it, together with something else - not for as long as nobody confirms it."""
    lab.scan()
    lab.facts["ssh_keys"], lab.facts["process_names"] = [_key("A")], ["xmrig"]
    lab.scan()
    with session_scope() as db:
        assert len(ai._compromise_evidence(db, lab.id)) == 2
    _earlier(lab, timedelta(hours=6))
    lab.scan()
    assert lab.finding("CHG-001").status == "warn"
    with session_scope() as db:
        assert ai._compromise_evidence(db, lab.id) == []


def test_a_scan_after_a_playbook_says_so(lab):  # noqa: F811
    from novashield import engine

    lab.scan()
    lab.facts["integrity"]["files"] = {"/etc/ssh/sshd_config": "1"}
    lab.scan()
    lab.facts["integrity"]["files"]["/etc/ssh/sshd_config"] = "2"
    lab.phone.do(engine.scan_host, lab.id, "after:ssh_hardening")
    ((_, n),) = lab.phone.got
    assert "changed /etc/ssh/sshd_config" in n.message and "followed NovaShield's playbook ssh_hardening" in n.message
