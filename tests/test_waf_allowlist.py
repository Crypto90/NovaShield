# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""A change of the allowlist changes the allowlist on the servers and nothing else, on one server first."""
import asyncio
import hashlib
import re
import sys

import pytest
from waf_lab import APACHE, LOG, NGINX, NGINX_ON, Server

from novashield import allowsync
from novashield.db import session_scope
from novashield.models import Host, Job
from novashield.remediation import playbooks as pbs
from novashield.remediation import runner

linux = pytest.mark.skipif(sys.platform != "linux", reason="the playbook is for Linux servers")
ALLOW = ("203.0.113.0/24", "198.51.100.7/32", "2001:db8::/32", "2001:db8:1::5/128")
RULES = ['SecRule REQUEST_HEADERS:X-Forwarded-For "!@endsWith %{REMOTE_ADDR}" "id:109099,phase:1,pass,nolog,t:none,skip:1"',  # not for a proxy's address
         'SecRule REMOTE_ADDR "@ipMatch 203.0.113.0/24,198.51.100.7,2001:db8::/32,2001:db8:1::5" "id:109003,phase:1,pass,nolog,t:none,ctl:ruleEngine=Off"']
FILES = {"nginx": (NGINX, "etc/nginx/novashield-waf/allow.conf"), "apache": (APACHE, "etc/modsecurity/novashield-waf-allow.conf")}


@linux
@pytest.mark.parametrize("web", ["nginx", "apache"])
def test_a_waiting_policy_stays_where_it_is(tmp_path, web):
    s = Server(tmp_path, web)
    main, allow = FILES[web]
    assert s.run({"mode": "block"}).returncode == 0
    before = s.text(main)
    assert "SecRuleEngine DetectionOnly" in before and "ipMatch" not in s.text(allow)  # the first installation detects
    r = s.run({"mode": "block", "paranoia": 3}, ALLOW, action="allowlist")
    assert r.returncode == 0, r.stderr
    assert s.text(main) == before and s.text(allow).splitlines()[2:] == RULES
    assert s.facts()["waf_first"] and not s.facts()["waf_edited"]
    s.run(action="allowlist")
    assert s.text(main) == before and "ipMatch" not in s.text(allow)


def older(web):
    """A main file as earlier versions wrote it: with the allowlist inside."""
    body = 'SecRuleEngine DetectionOnly\nSecAction "id:109000,phase:1,nolog,pass,t:none,setvar:tx.paranoia_level=1"\n' \
           'SecRule REMOTE_ADDR "@ipMatch 192.0.2.0/24" "id:109003,phase:1,pass,nolog,t:none,ctl:ruleEngine=Off"\n' \
           'SecAction "id:109100,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=920350"\n'
    return (f"# Managed by NovaShield\n# NovaShield WAF policy 0123456789ab {hashlib.sha256(body.encode()).hexdigest()[:16]}\n{body}"
            + ("Include /usr/share/modsecurity-crs/rules/*.conf\n" if web == "nginx" else ""))


@linux
@pytest.mark.parametrize("web", ["nginx", "apache"])
@pytest.mark.parametrize("edited", [False, True])
def test_the_file_of_an_older_version(tmp_path, web, edited):
    s = Server(tmp_path, web)
    main, allow = FILES[web]
    text = older(web)
    s.write(main, text.replace("109100", "109101") if edited else text)
    s.write("etc/apache2/mods-enabled/security2.load", "")
    if web == "nginx":
        s.write(NGINX_ON, f"modsecurity on;\nmodsecurity_rules_file {s.root}/etc/nginx/novashield-waf/main.conf;\n")
    assert s.facts()["waf_edited"] == edited
    assert s.run({"mode": "block"}, ALLOW, action="allowlist").returncode == 0
    assert "109003" not in s.text(main) and s.text(allow).splitlines()[2:] == RULES
    f = s.facts()
    assert (f["waf_policy"], f["waf_mode"], f["waf_edited"]) == ("0123456789ab", "DetectionOnly", edited)  # an edit by hand still shows
    if web == "nginx":
        assert re.findall(r"rules_file \S+/(\w+\.conf);", s.text(NGINX_ON)) == ["allow.conf", "main.conf"]
        s.run({"mode": "block"}, action="allowlist")
        assert s.text(NGINX_ON).count("allow.conf") == 1


@linux
@pytest.mark.parametrize("web", ["nginx", "apache"])
def test_the_base_rules_of_a_new_version_leave_the_mode(tmp_path, web):
    """The action renew: where the WAF only detects it goes on doing so - and where there is none, there is none after it."""
    s, main, block = Server(tmp_path, web), FILES[web][0], {"mode": "block"}
    assert s.run(block, action="renew").returncode == 10 and not (s.root / main).exists()
    assert s.run(block).returncode == 0 and s.facts()["waf_first"]
    s.write(main, s.text(main).replace("SecAuditLogType Serial", "SecAuditLogType Serial\nSecDataDir /tmp/"))  # as an earlier version wrote it
    assert s.run(block, ALLOW, action="renew").returncode == 0
    assert "SecDataDir" not in s.text(main) and "SecRuleEngine DetectionOnly" in s.text(main) and s.facts()["waf_first"] and "ipMatch" in s.text(FILES[web][1])
    s.write(main, s.text(main).replace("# NovaShield first installation: detection only until the next roll-out\n", ""))
    assert s.run(block, action="renew").returncode == 0 and "SecRuleEngine DetectionOnly" in s.text(main)  # also if the policy has changed meanwhile


@linux
@pytest.mark.parametrize("web", ["nginx", "apache"])
def test_a_renewal_works_while_the_package_manager_is_busy(tmp_path, web):
    """The action renew installs only what is missing. A roll-out does what it always did."""
    s, main = Server(tmp_path, web), FILES[web][0]
    crs = s.write("usr/share/modsecurity-crs/rules/REQUEST-901-INITIALIZATION.conf", "# CRS\n")
    assert s.run().returncode == 0
    (s.root / "bin/apt-get").write_text(f'#!/bin/sh\necho "apt-get $*" >> {s.calls}\nexit 100\n')
    s.write(main, s.text(main).replace("SecAuditLogType Serial", "SecAuditLogType Serial\nSecDataDir /tmp/"))  # as an earlier version wrote it
    r = s.run(action="renew")
    assert r.returncode == 0 and "SecDataDir" not in s.text(main) and "installing" not in r.stdout and not [c for c in s.called if c.startswith("apt-get")], r.stdout
    assert s.run().returncode == 1 and "apt-get install" in " ".join(s.called)
    crs.unlink()
    crs.parent.rmdir()
    assert s.run(action="renew").returncode == 1 and "apt-get install" in " ".join(s.called)
    crs.parent.mkdir()
    crs.write_text("# CRS\n")
    if web == "nginx":
        s.write("etc/nginx/conf.d/x.conf", "nonsense\n")  # nginx does not take its configuration: the module may be gone
    else:
        (s.root / "etc/apache2/mods-enabled/security2.load").unlink()
    assert s.run(action="renew").returncode == 1 and "apt-get install" in " ".join(s.called)


@linux
@pytest.mark.parametrize("web", ["nginx", "apache"])
@pytest.mark.parametrize("mode,rules", [("On", []), ("DetectionOnly", [{"id": 942100, "path": "/"}])])
def test_what_refuses_more_waits_for_a_roll_out(tmp_path, web, mode, rules):
    """New rules on a server that blocks, and exclusions for the start page that counted for every page: every request gets the answer it got before."""
    s, (main, allow), policy = Server(tmp_path, web), FILES[web], {"mode": "block" if mode == "On" else "detect", "rules": rules}
    before = s.write(main, older(web).replace("SecRuleEngine DetectionOnly", f"SecRuleEngine {mode}")).read_text()
    if web == "nginx":
        s.write(NGINX_ON, f"modsecurity on;\nmodsecurity_rules_file {s.root}/etc/nginx/novashield-waf/main.conf;\n")
    s.write("etc/apache2/mods-enabled/security2.load", "") if web == "apache" else None
    s.write("proc/12/maps", "mod_security2.so\n") if web == "apache" else None
    edited = s.facts()["waf_edited"]
    for changed in (web == "apache", False):
        r = s.run(policy, ALLOW, action="renew")
        assert r.returncode == 0 and r.stdout.splitlines()[-1] == pbs.WAF_KEPT + " blocks" * (mode == "On") + pbs.WAF_FIRST and not (s.root / allow).exists(), r.stdout
        mark = f"SecRuleEngine {mode}\n"
        want = before.replace(mark, mark + pbs.WAF_APACHE_LOG + "\n") if web == "apache" else before  # no rule changes
        assert s.text(main).splitlines()[2:] == want.splitlines()[2:] and s.facts()["waf_edited"] == edited
        assert (s.root / LOG).exists() and (s.root / "etc/cron.d/novashield-waf-log").exists() and "chown 0:0 " in " ".join(s.called)
        assert [c for c in s.called if c.startswith(("apt-get", "nginx -s", "apache2ctl graceful", "service"))] == ["apache2ctl graceful"] * changed
    r = s.run(policy, action="install")
    assert r.returncode == 0 and "id:109010" in s.text(main) and f"SecRuleEngine {mode}" in s.text(main), r.stdout


@linux
@pytest.mark.parametrize("web", ["nginx", "apache"])
def test_rules_of_the_version_before_wait_only_where_they_block(tmp_path, web):
    """They know the start page already: an exclusion for it is no reason to wait."""
    s, main, rules = Server(tmp_path, web), FILES[web][0], [{"id": 942100, "path": "/"}]
    assert s.run({"mode": "detect", "rules": rules}).returncode == 0
    new = s.text(main)
    for mode, kept in (("DetectionOnly", False), ("On", True)):
        before = s.write(main, new.replace("SecRuleEngine DetectionOnly", f"SecRuleEngine {mode}").replace('"id:109014,', '"id:109089,')).read_text()  # other rules than now
        r = s.run({"mode": "block" if kept else "detect", "rules": rules}, action="renew")
        assert r.returncode == 0 and (r.stdout.splitlines()[-1] == pbs.WAF_KEPT + " blocks") is kept, r.stdout
        assert (s.text(main) == before) is kept and ('"id:109014,' in s.text(main)) is not kept


LIMITS = "SecRequestBodyAccess On\nSecRequestBodyLimit 13107200\nSecRequestBodyNoFilesLimit 131072\nSecRequestBodyLimitAction ProcessPartial\n"


@linux
@pytest.mark.parametrize("mode,edited", [("On", False), ("On", True), ("DetectionOnly", False)])
def test_apache_hands_large_requests_on_whole_before_the_roll_out(tmp_path, mode, edited):
    """The limits of the earlier rules cut them where the WAF blocks. Only these change - what is refused stays the same. Where it only
    detects, newer versions of the module would refuse them: they are not read."""
    s, main = Server(tmp_path, "apache"), FILES["apache"][0]
    s.write("etc/apache2/mods-enabled/security2.load", "")
    s.write("proc/12/maps", "mod_security2.so\n")
    body = f"SecRuleEngine {mode}\n{LIMITS}SecAuditLogParts ABHZ\n"
    before = s.write(main, f"# NovaShield WAF policy 0123456789ab {hashlib.sha256(body.encode()).hexdigest()[:16]}\n{body}" + "SecAuditLogType Serial\n" * edited).read_text()
    policy = {"mode": "block", "rules": [{"id": 942100, "path": "/"}]}
    s.write("etc/apache2/conf-enabled/x.conf", "nonsense\n")
    r = s.run(policy, action="renew")
    assert r.returncode == 1 and s.text(main) == before, r.stdout  # Apache would not start with it
    (s.root / "etc/apache2/conf-enabled/x.conf").unlink()
    for _ in range(2):
        r = s.run(policy, action="renew")
        first = "graceful" in " ".join(s.called)
        assert r.returncode == 0 and pbs.WAF_KEPT in r.stdout and first == ("no longer in Apache's error log" in r.stdout), r.stdout
        assert ("reach the applications whole again" in r.stdout, "are not read" in r.stdout) == (first and mode == "On", first and mode != "On")
        new, facts = s.text(main).splitlines(), s.facts()
        assert (facts["waf_policy"], facts["waf_mode"], facts["waf_edited"]) == ("0123456789ab", mode, edited)
        added = [x for x in new if x not in before.splitlines() and not x.startswith("# NovaShield")]
        assert "\n".join(added[:4]) == pbs.WAF_APACHE_LOG and added[7:] == ["SecRequestBodyLimit 134217728", "SecRequestBodyLimitAction Reject"] * (mode == "On")
        assert len(added) == (9 if mode == "On" else 5) and "deny" not in "".join(added) and added[4 if mode != "On" else 6].endswith('ctl:requestBodyAccess=Off"')


@linux
def test_a_configuration_that_fails_comes_back(tmp_path):
    s = Server(tmp_path, "nginx")
    s.write(NGINX, older("nginx"))
    s.write(NGINX_ON, f"modsecurity on;\nmodsecurity_rules_file {s.root}/etc/nginx/novashield-waf/main.conf;\n")
    on = s.write("etc/nginx/conf.d/site.conf", "nonsense\n").parent / "zz-novashield-waf.conf"
    before = on.read_text()
    assert s.run(allow=ALLOW, action="allowlist").returncode == 1
    assert s.text(NGINX) == older("nginx") and on.read_text() == before and not (s.root / FILES["nginx"][1]).exists()


@linux
def test_without_the_waf_there_is_nothing_to_do(tmp_path):
    s = Server(tmp_path, "nginx")
    assert s.run(allow=ALLOW, action="allowlist").returncode == 10


# --------------------------------------------------------------------------- which server when


@pytest.fixture
def fleet(monkeypatch):
    """Four servers with the WAF. ends[name] or ends[name, playbook] says how a job there ends: status and exit code."""
    names, ends, jobs, notes = ["al-a", "al-b", "al-c", "al-d"], {}, [], []
    monkeypatch.setattr(allowsync, "notify", lambda *a, **k: notes.append(a))
    with session_scope() as db:
        on = [h.id for h in db.query(Host).filter(Host.enabled.is_(True)).all()]
        db.query(Host).filter(Host.enabled.is_(True)).update({"enabled": False})
        ids = {}
        for n in names:
            h = Host(name=n, address="192.0.2.93", kind="linux", enabled=True)
            db.add(h)
            db.flush()
            ids[n] = h.id
            db.add(Job(host_id=h.id, playbook="waf_modsecurity", params={"action": "install", "server": "nginx"}, status="success", triggered_by="t"))
    by_id = {v: k for k, v in ids.items()}

    def start(hid, pb, params, actor):
        st, code = ends.get((by_id[hid], pb), ends.get(by_id[hid], ("success", 0)))
        with session_scope() as db:
            j = Job(host_id=hid, playbook=pb, params=params, status=st, exit_code=code, triggered_by=actor)
            db.add(j)
            db.flush()
            jobs.append((by_id[hid], params, j.id, pb))
            return j.id
    monkeypatch.setattr(runner, "start_job", start)

    def change(times=1):
        async def go():
            for _ in range(times):
                out = allowsync.reapply("alice")
            for _ in range(50):
                await asyncio.sleep(0)
                if not allowsync._tasks:
                    break
            await asyncio.gather(*allowsync._tasks, return_exceptions=True)
            return out
        return asyncio.run(go())
    change.ids = ids
    yield change, ends, jobs, notes
    with session_scope() as db:
        db.query(Job).filter(Job.host_id.in_(ids.values())).delete()
        db.query(Host).filter(Host.id.in_(ids.values())).delete()
        db.query(Host).filter(Host.id.in_(on)).update({"enabled": True})


def test_one_server_first_then_the_others(fleet):
    change, _, jobs, notes = fleet
    out = change()
    assert [s["host"] for s in out["started"]] == ["al-a"] and out["queued"] == ["al-b", "al-c", "al-d"]
    assert [j[0] for j in jobs] == ["al-a", "al-b", "al-c", "al-d"]
    assert all(j[1] == {"action": "allowlist", "server": "nginx"} for j in jobs)
    assert len(notes) == 1 and "then al-b" in notes[0][3]
    jobs.clear()
    change()  # what ran last was the allowlist: the WAF is still in place
    assert len(jobs) == 4


def test_the_others_wait_when_it_did_not_work(fleet):
    change, ends, jobs, notes = fleet
    ends["al-a"] = ends["al-b"] = ("failed", 1)
    change()
    assert [j[0] for j in jobs] == ["al-a", "al-b"]
    assert len(notes) == 2 and notes[1][1] == "high" and "waf_modsecurity" in notes[1][3] and "al-c, al-d" in notes[1][3]
    assert all(f"#{j[2]}" in notes[1][3] for j in jobs)


def test_one_server_with_a_fault_of_its_own_keeps_nobody_waiting(fleet):
    change, ends, jobs, notes = fleet
    ends["al-a"] = ("failed", 1)
    change()
    assert [j[0] for j in jobs] == ["al-a", "al-b", "al-c", "al-d"] and len(notes) == 1


def test_each_playbook_goes_its_own_way(fleet):
    change, ends, jobs, notes = fleet
    with session_scope() as db:
        for n in ("al-a", "al-b", "al-c"):
            db.add(Job(host_id=change.ids[n], playbook="fail2ban", params={}, status="success", triggered_by="t"))
    ends["al-a", "fail2ban"] = ends["al-b", "fail2ban"] = ("failed", 1)
    out = change()
    assert {(s["host"], s["playbook"]) for s in out["started"]} == {("al-a", "waf_modsecurity"), ("al-a", "fail2ban")}
    assert [j[0] for j in jobs if j[3] == "waf_modsecurity"] == ["al-a", "al-b", "al-c", "al-d"]
    assert [j[0] for j in jobs if j[3] == "fail2ban"] == ["al-a", "al-b"]
    assert "then al-b: waf_modsecurity, fail2ban" in notes[0][3] and "then al-d: waf_modsecurity" in notes[0][3]
    assert len(notes) == 2 and "fail2ban (jobs" in notes[1][3] and "): al-c\n" in notes[1][3] and "waf_modsecurity" not in notes[1][3]


def test_a_server_that_is_switched_off_keeps_nobody_waiting(fleet):
    change, ends, jobs, notes = fleet
    ends["al-a"] = ("failed", None)
    change()
    assert [j[0] for j in jobs] == ["al-a", "al-b", "al-c", "al-d"] and len(notes) == 1
    jobs.clear()
    ends.update({"al-a": ("success", 0), "al-c": ("failed", 1)})  # it worked on one: the rest does not depend on each other
    change()
    assert [j[0] for j in jobs] == ["al-a", "al-b", "al-c", "al-d"] and len(notes) == 2


def test_the_next_change_replaces_one_that_is_still_on_its_way(fleet):
    change, _, jobs, _ = fleet
    change(times=2)
    assert [j[0] for j in jobs] == ["al-a", "al-a", "al-b", "al-c", "al-d"]


def test_scripts_are_valid_shell():
    import shutil
    import subprocess

    for sh in filter(shutil.which, ("sh", "dash", "bash", "busybox")):
        for params in ({}, {"server": "nginx"}, {"server": "apache", "take_over": True}, {"action": "allowlist"}, {"action": "remove"}):
            s = pbs.render(pbs.get("waf_modsecurity"), {"allowlist": list(ALLOW), "waf_policy": {"mode": "block", "rules": [{"id": 942100, "path": "/a"}]}}, params, "t1")
            subprocess.run([sh, "sh", "-n"] if sh == "busybox" else [sh, "-n"], input=s, text=True, check=True)
