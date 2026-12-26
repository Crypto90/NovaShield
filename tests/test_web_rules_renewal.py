# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""After an update of NovaShield the web rules and traps on the servers are written again, without anybody asking for it."""
import asyncio
import shutil
import subprocess
import time
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from scan_helpers import quiet_scheduler
from test_website_trap_checks import info
from web_lab import Apache, Nginx, lab_fixture

from novashield import engine, scheduler, traps, webrules
from novashield.api import waf_routes
from novashield.connectors.ssh import SSHError
from novashield.db import session_scope
from novashield.models import Host, Job, Scan, utcnow
from novashield.remediation import playbooks as pbs
from novashield.remediation import runner
from novashield.scanner import checks, parse
from novashield.settings_store import set_settings

nginx, apache = lab_fixture(Nginx), lab_fixture(Apache)


@pytest.fixture()
def started(monkeypatch):
    """What renew() starts; every job is stored like the real ones."""
    out = []

    def start(hid, pb, params, actor):
        out.append((pb, params))
        with session_scope() as db:
            db.add(Job(host_id=hid, playbook=pb, params=params, status="failed", triggered_by=actor))
    monkeypatch.setattr(runner, "start_job", start)
    return out


@pytest.fixture()
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(webrules, "notify", lambda *a, **kw: out.append(a))
    return out


@pytest.fixture(scope="module", autouse=True)
def only_these():
    """webrules.renew() looks at every server that is online, also at the hundreds that other tests have left."""
    with session_scope() as db:
        left = [i for i, in db.query(Host.id).filter(Host.enabled.is_(True))]
        db.query(Host).filter(Host.id.in_(left)).update({"enabled": False})
    yield
    with session_scope() as db:
        db.query(Host).filter(Host.id.in_(left)).update({"enabled": True})


@pytest.fixture()
def host():
    with session_scope() as db:
        h = Host(name=f"site-{time.time_ns()}", address="192.0.2.81", kind="linux", status="online", facts={"web_servers": ["apache2|Apache/2.4", "nginx|1.24"]})
        db.add(h)
        db.flush()
        hid = h.id
    yield hid
    with session_scope() as db:
        for m in (Job, Scan):
            db.query(m).filter(m.host_id == hid).delete()
        db.delete(db.get(Host, hid))


def job(hid, playbook, params=None, status="success", output="", actor="alice"):
    with session_scope() as db:
        db.add(Job(host_id=hid, playbook=playbook, params=params or {}, status=status, output=output, triggered_by=actor))


def options(hid, **values):
    with session_scope() as db:
        db.get(Host, hid).options = values


EARLIER = {"at": "2026-01-01T00:00:00Z", "paths": ["/.env"]}


def runs(n):
    """One after the other, a few minutes apart: each starts one job per server."""
    for _ in range(n):
        webrules.renew()


def test_rules_of_an_earlier_version_are_written_again(host, started, sent):
    job(host, "nginx_protection", {"rate_limit_rps": 7}, output="web protection active")
    job(host, "nginx_protection", {"rate_limit_rps": 9}, status="failed")
    job(host, "apache_protection", output=f"x\n{pbs.WEB_RULES_DONE}\ny")  # by this version
    job(host, "web_scraper_block", {"action": "install"})
    job(host, "web_scraper_block", {"action": "remove"})
    job(host, "traps_web", {"action": "install", "server": "apache"})
    options(host, traps={"web": EARLIER, "files": EARLIER})
    job(host, "reboot", status="running")
    webrules.renew()
    assert started == []  # something else runs there
    with session_scope() as db:
        db.query(Job).filter(Job.playbook == "reboot", Job.host_id == host).delete()
    want = [("nginx_protection", {"rate_limit_rps": 7}), ("traps_web", {"action": "install", "server": "apache"}), ("traps_files", {"action": "install"})]
    for n in (1, 2, 3, 3):  # one after the other; a job that failed is tried again a day later, and then no more
        webrules.renew()
        assert started == want[:n] and sent == []
    for n in (2, 2):
        with session_scope() as db:
            for j in db.query(Job).filter(Job.host_id == host, Job.triggered_by == webrules.ACTOR):
                j.started_at = utcnow() - timedelta(hours=25)
        runs(4)
        assert len(started) == n * len(want)


def test_what_this_version_wrote_stays(host, started, sent):
    job(host, "nginx_protection", output=pbs.WEB_RULES_DONE)
    options(host, traps={"web": {**EARLIER, "layout": traps.LAYOUT}, "files": {**EARLIER, "layout": traps.LAYOUT}})
    webrules.renew()
    assert started == [] and sent == []
    scripts = [pbs.render(pbs.PLAYBOOKS[p], {}, {"user_agents": "Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0", "server": s}, "t1")
               for p, s in (("nginx_protection", ""), ("apache_protection", ""), ("web_scraper_block", "nginx"), ("web_scraper_block", "apache"))]
    assert all(f'echo "{pbs.WEB_RULES_DONE}"' in s for s in scripts)


def test_a_server_that_runs_no_playbooks_is_named_once(host, started, sent):
    options(host, access={"mode": "gate", "tier": "protect"}, traps={"web": EARLIER, "files": EARLIER})
    webrules.renew()
    webrules.renew()
    assert started == [] and len(sent) == 1 and "written again" in sent[0][2] and "show the script" in sent[0][3]


def test_nothing_is_said_about_nginx_there(host, started, sent):
    options(host, access={"mode": "gate", "tier": "protect"}, traps={"web": EARLIER})
    with session_scope() as db:
        db.get(Host, host).facts = {"web_servers": ["nginx|1.24"]}
    webrules.renew()
    assert started == [] and sent == []


def scan(hid, minutes=1, **websites):
    """A scan that started that many minutes from now."""
    with session_scope() as db:
        db.add(Scan(host_id=hid, status="done", started_at=utcnow() + timedelta(minutes=minutes), facts={"websites": websites}))


def test_traps_novashield_does_not_remember_are_found_by_the_scan(host, started, sent):
    for files, want in (({"nginx": traps.LAYOUT}, []), ({}, []), ({"apache": 1}, [("traps_web", {"action": "install", "server": "apache"})])):
        scan(host, rules={"traps_web": files} if files else {})
        webrules.renew()
        assert started == want


def test_rules_taken_out_by_hand_do_not_come_back(host, started, sent):
    ran = {"nginx_protection": {}, "apache_protection": {}, "web_scraper_block": {"user_agents": "x"}, "traps_web": {"action": "install"}}
    for pb, params in ran.items():
        job(host, pb, params)
    options(host, traps={"web": EARLIER})
    scan(host, ns_protect=False, rules={})
    webrules.renew()
    assert started == []
    scan(host, ns_protect=True, rules={"nginx_protection": {"nginx": 1}, "apache_protection": {"apache": 1}, "web_scraper_block": {"nginx": pbs.WEB_RULES, "apache": 1}, "traps_web": {"nginx": 1}})
    runs(5)
    assert started == [("nginx_protection", {}), ("apache_protection", {}), ("web_scraper_block", {"user_agents": "x", "server": "apache"}), ("traps_web", {"action": "install", "server": "nginx"})]


def test_the_collector_of_an_earlier_version_knows_the_nginx_rules_only(host, started, sent):
    job(host, "nginx_protection")
    job(host, "apache_protection")
    scan(host, ns_protect=False)
    webrules.renew()
    assert started == [("apache_protection", {})]


def test_a_server_that_went_back_to_an_earlier_state_is_noticed(host, started, sent):
    job(host, "apache_protection", output=pbs.WEB_RULES_DONE)
    options(host, traps={"web": {**EARLIER, "layout": traps.LAYOUT}})
    scan(host, minutes=-60, rules={"apache_protection": {"apache": 1}})  # an older scan says nothing about what the job did
    webrules.renew()
    assert started == []
    scan(host, rules={"apache_protection": {"apache": 1}, "traps_web": {"apache": 1}})
    runs(2)
    assert started == [("apache_protection", {}), ("traps_web", {"action": "install", "server": "apache"})]


def test_traps_that_were_removed_after_the_scan_stay_out(host, started, sent):
    scan(host, minutes=-60, rules={"traps_web": {"apache": 1}})
    job(host, "traps_web", {"action": "remove"})
    webrules.renew()
    assert started == []


OLD, NEW = pbs.waf_policy_hash({}, 1), pbs.waf_policy_hash({})
RENEW = [("waf_modsecurity", {"action": "renew", "server": "nginx"})]


@pytest.mark.parametrize("seen,want", [
    ({"waf": ["modsecurity-nginx"], "waf_policy": OLD}, RENEW), ({"waf": ["modsecurity-nginx"], "waf_policy": OLD, "waf_first": True}, RENEW),
    ({"waf": ["modsecurity-nginx"], "waf_policy": pbs.waf_policy_hash({}, 2)}, RENEW),
    ({"waf": ["modsecurity-nginx"], "waf_policy": NEW}, []),
    ({"waf": ["modsecurity-nginx"], "waf_policy": "0123456789ab"}, []),  # another policy: it waits for its roll-out
    ({"waf": ["modsecurity-nginx"], "waf_policy": "none"}, []), ({"waf": ["modsecurity-nginx"], "waf_policy": OLD, "waf_edited": True}, []),
    ({"waf": ["modsecurity-apache"], "waf_policy": ""}, []), ({"waf": []}, []),
])
def test_the_waf_gets_the_base_rules_of_this_version(host, started, sent, seen, want):
    job(host, "waf_modsecurity", {"mode": "block", "action": "install"})
    scan(host, **seen)
    webrules.renew()
    assert started == want and sent == []


def test_a_waf_that_blocks_waits_for_its_roll_out(host, second, started, sent):
    """Its rules stay, and one message says so - once, for all servers together."""
    with session_scope() as db:
        set_settings(db, {"waf_policy": {"mode": "block", "rules": [{"id": 942100, "path": "/"}, {"id": 942100, "path": "/blog"}]}})
    before = pbs.waf_policy_hash({"mode": "block", "rules": [{"id": 942100, "path": "/"}, {"id": 942100, "path": "/blog"}]}, 1)
    try:
        for hid, kind in ((host, "nginx"), (second, "apache")):
            scan(hid, waf=[f"modsecurity-{kind}"], waf_mode="On", waf_policy=before)
        webrules.renew()
        assert started == RENEW + [("waf_modsecurity", {"action": "renew", "server": "apache"})] and sent == []
        with session_scope() as db:
            for j in db.query(Job).filter(Job.playbook == "waf_modsecurity"):
                j.status, j.output = "success", f"[novashield] the rules here stay\n{pbs.WAF_KEPT} blocks{pbs.WAF_FIRST}\n"
        for hid, kind in ((host, "nginx"), (second, "apache")):
            scan(hid, minutes=60, waf=[f"modsecurity-{kind}"], waf_mode="On", waf_policy=before)
        job(host, "waf_modsecurity", {"action": "allowlist", "server": "nginx"})  # (a change of the allowlist is no roll-out)
        for _ in range(3):
            webrules.renew()
        assert len(started) == 2 and len(sent) == 1 and sent[0][:2] == ("job", "medium")
        assert "site-" in sent[0][2] and "second-" in sent[0][2] and all(x in sent[0][3] for x in ("Roll out", "refuse more", "rule 942100)", "start page", "On Apache"))
    finally:
        with session_scope() as db:
            set_settings(db, {"waf_policy": {}})


@pytest.mark.parametrize("version,mode,rules,waits", [(1, "On", [], True), (1, "DetectionOnly", [], False), (1, "DetectionOnly", [{"id": 942100, "path": "/"}], True),
                                                       (2, "On", [], True), (2, "DetectionOnly", [{"id": 942100, "path": "/"}], False)])  # version 2 knew the start page
def test_the_pages_say_whether_the_new_rules_come_by_themselves(host, version, mode, rules, waits):
    policy = {"mode": "block" if mode == "On" else "detect", "rules": rules}
    facts = {"servers": ["nginx|1.24"], "waf": ["modsecurity-nginx"], "waf_mode": mode, "waf_own": True, "waf_policy": pbs.waf_policy_hash(policy, version)}
    scan(host, **facts)
    with session_scope() as db:
        row = next(s for s in waf_routes._servers(db, policy) if s["host_id"] == host)
    assert row["old_rules"] and bool(row["waits"]) == waits and ("refuse more" in row["waits"]) == (mode == "On") and ("rule 942100" in row["waits"]) == (waits and bool(rules))
    assert ("from 500 KB" in row["waits"]) == (mode == "On" and version == 1)
    found = next(r for r in checks.waf(checks.Context(kind="linux", facts={"websites": facts}, settings={"waf_policy": policy})) if r.check_id == "WAF-002")
    assert ("with your next roll-out" in found.remediation) == waits and ("by itself" in found.remediation) != waits and row["waits"] in found.remediation


@pytest.mark.parametrize("mode,server,reasons,apache", [("On", "nginx", [True, False], ""), ("DetectionOnly", "nginx", [False, True], ""),
                                                         ("On", "apache", [True, False], "(forms with files it does)"), ("DetectionOnly", "apache", [False, True], "does not read requests over 128 KB")])
def test_the_message_gives_the_reason_that_applies(host, started, sent, mode, server, reasons, apache):
    policy = {"mode": "block"} if mode == "On" else {"rules": [{"id": 942100, "path": "/"}]}
    with session_scope() as db:
        set_settings(db, {"waf_policy": policy})
    try:
        job(host, "waf_modsecurity", {"action": "renew", "server": server}, output=f"{pbs.WAF_KEPT}{' blocks' if mode == 'On' else ''}{pbs.WAF_FIRST}\n", actor=webrules.ACTOR)
        webrules.renew()
        assert len(sent) == 1 and [x in sent[0][3] for x in ("refuse more", "start page alone")] == reasons
        assert apache in sent[0][3] and ("Apache" in sent[0][3]) is bool(apache)
    finally:
        with session_scope() as db:
            set_settings(db, {"waf_policy": {}})


def test_the_message_about_rules_of_the_version_before(host, started, sent):
    """They have the limits and the start page already: nothing is said about these."""
    policy = {"mode": "block", "rules": [{"id": 942100, "path": "/"}]}
    with session_scope() as db:
        set_settings(db, {"waf_policy": policy})
    try:
        job(host, "waf_modsecurity", {"action": "renew", "server": "apache"}, output=f"{pbs.WAF_KEPT} blocks\n", actor=webrules.ACTOR)
        webrules.renew()
        assert len(sent) == 1 and "because in block mode new ones can refuse more.\nRoll out the policy" in sent[0][3]
    finally:
        with session_scope() as db:
            set_settings(db, {"waf_policy": {}})


def finish(hid, **by_server):
    """The jobs NovaShield started end: (status, output)."""
    with session_scope() as db:
        for j in db.query(Job).filter(Job.host_id == hid, Job.triggered_by == webrules.ACTOR, Job.output == ""):
            j.status, j.output = by_server[(j.params or {}).get("server")]


def test_two_web_servers_on_one_machine_are_looked_at_each(host, started, sent):
    """nginx blocks, Apache only detects. The scan names the policy of nginx alone, and that stays the old one."""
    both = {"waf": ["modsecurity-nginx", "modsecurity-apache"], "waf_policy": OLD}
    scan(host, minutes=-60, **both)
    for day in range(4):
        webrules.renew()
        finish(host, nginx=("success", f"{pbs.WAF_KEPT} blocks\n"), apache=("success", "active on Apache\n"))
        later(host, hours=25)
        scan(host, minutes=60 + day, **both)
    assert [p["server"] for _, p in started] == ["nginx", "apache"] and len(sent) == 1 and "roll-out" in sent[0][2]


def test_apache_has_its_turn_when_nginx_has_its_new_rules(host, started, sent):
    """The scan between the two jobs names the new policy: the one of nginx."""
    both = {"waf": ["modsecurity-nginx", "modsecurity-apache"]}
    scan(host, minutes=-60, **both, waf_policy=OLD)
    for n in range(6):
        webrules.renew()
        finish(host, nginx=("success", "active on nginx\n"), apache=("success", "active on Apache\n"))
        later(host, minutes=5)
        scan(host, minutes=n, **both, waf_policy=NEW)
    assert [p["server"] for _, p in started] == ["nginx", "apache"] and sent == []


def test_after_a_roll_out_both_have_the_new_rules(host, started, sent):
    job(host, "waf_modsecurity", {"action": "renew", "server": "nginx"}, output="active", actor=webrules.ACTOR)
    job(host, "waf_modsecurity", {"action": "install", "server": "both"})
    scan(host, minutes=60, waf=["modsecurity-nginx", "modsecurity-apache"], waf_policy=NEW)
    webrules.renew()
    assert started == [] and sent == []


def test_an_apache_with_a_waf_of_its_own_does_not_end_the_attempts_for_nginx(host, started, sent):
    scan(host, minutes=-60, waf=["modsecurity-nginx", "modsecurity-apache"], waf_policy=OLD)
    for _ in range(3):
        for _ in range(2):
            webrules.renew()
            finish(host, nginx=("failed", "[novashield] nginx -t failed\n"), apache=("not_applicable", "[novashield] the NovaShield WAF is not installed here\n"))
        later(host, hours=25)
    assert [p["server"] for _, p in started] == ["nginx", "apache", "nginx"]
    assert len(sent) == 1 and "nginx -t failed" in sent[0][3] and "not installed" not in sent[0][3]


def test_a_single_waf_that_went_back_to_an_earlier_state_is_renewed_again(host, started, sent):
    scan(host, minutes=-60, waf=["modsecurity-apache"], waf_policy=OLD)
    job(host, "waf_modsecurity", {"action": "renew", "server": "apache"}, output="active", actor=webrules.ACTOR)
    later(host, hours=25)
    scan(host, minutes=60, waf=["modsecurity-apache"], waf_policy=OLD)
    webrules.renew()
    assert started == [("waf_modsecurity", {"action": "renew", "server": "apache"})]


def test_a_waf_that_was_rolled_out_meanwhile_is_no_message(host, started, sent):
    scan(host, minutes=-60, waf=["modsecurity-nginx"], waf_mode="On", waf_policy=OLD)
    job(host, "waf_modsecurity", {"action": "renew", "server": "nginx"}, output=pbs.WAF_KEPT, actor=webrules.ACTOR)
    job(host, "waf_modsecurity", {"action": "install", "server": "nginx"})
    webrules.renew()
    assert started == [] and sent == []


def test_a_waf_that_could_not_be_renewed_is_told_after_the_last_attempt(host, started, sent):
    scan(host, minutes=-60, waf=["modsecurity-nginx"], waf_policy=OLD)
    for attempt in (1, 2):
        for _ in range(3):  # an hour later, and another one: the job is newer than the scan
            webrules.renew()
        assert started == RENEW * attempt and len(sent) == attempt - 1
        later(host, hours=25)
    webrules.renew()
    assert len(started) == 2 and len(sent) == 1 and "could not be written again" in sent[0][2] and "ModSecurity" in sent[0][3]


def later(hid, **time):
    """As if that time had passed since NovaShield's own attempts."""
    with session_scope() as db:
        for j in db.query(Job).filter(Job.host_id == hid, Job.triggered_by == webrules.ACTOR):
            j.started_at -= timedelta(**time)


@pytest.fixture()
def second():
    with session_scope() as db:
        h = Host(name=f"second-{time.time_ns()}", address="192.0.2.82", kind="linux", status="online", facts={"web_servers": ["nginx|1.24"]})
        db.add(h)
        db.flush()
        hid = h.id
    yield hid
    with session_scope() as db:
        for m in (Job, Scan):
            db.query(m).filter(m.host_id == hid).delete()
        db.delete(db.get(Host, hid))


def test_one_message_names_everything_that_could_not_be_renewed(host, second, started, sent):
    job(host, "nginx_protection")
    job(host, "traps_files")
    options(host, traps={"files": EARLIER})
    job(second, "web_scraper_block", {"user_agents": "x"})
    webrules.renew()
    assert [pb for pb, _ in started] == ["nginx_protection", "web_scraper_block"]  # servers do not wait for each other
    webrules.renew()
    with session_scope() as db:
        for j in db.query(Job).filter(Job.triggered_by == webrules.ACTOR):
            j.output = "[novashield] nginx -t failed - all changes restored\nnginx: [emerg] unknown directive\n"
    webrules.renew()
    assert len(started) == 3 and sent == []  # the second attempt is still to come
    later(host, hours=25)
    runs(3)
    assert len(started) == 5 and sent == []
    later(second, hours=25)
    webrules.renew()
    assert len(started) == 6 and sent == []
    webrules.renew()
    assert len(sent) == 1 and sent[0][:2] == ("job", "high")
    assert "could not be written again" in sent[0][2] and "nginx -t failed - all changes restored" not in sent[0][2]
    assert sent[0][3].count("(job #") == 3
    for _ in range(3):  # that was it
        later(host, days=40)
        later(second, days=40)
        webrules.renew()
    assert len(started) == 6 and len(sent) == 1
    job(host, "nginx_protection", output=pbs.WEB_RULES_DONE)  # somebody did it by hand
    webrules.renew()
    assert len(started) == 6 and len(sent) == 1


def test_a_message_waits_for_no_job_that_cannot_start(host, second, sent, monkeypatch):
    def refuse(*_):
        raise pbs.PlaybookError("no")
    monkeypatch.setattr(runner, "start_job", refuse)
    job(second, "web_scraper_block")
    job(host, "nginx_protection")
    for _ in range(webrules.ATTEMPTS):
        job(host, "nginx_protection", status="failed", actor=webrules.ACTOR)
    webrules.renew()
    webrules.renew()
    assert len(sent) == 1 and "failed (job #" in sent[0][3]


class Conn:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return None


async def connected(*_a, **_kw):
    return Conn()


def run(hid, playbook, actor):
    with session_scope() as db:
        j = Job(host_id=hid, playbook=playbook, params={}, status="queued", triggered_by=actor)
        db.add(j)
        db.flush()
        jid = j.id
    asyncio.run(runner.run_job(jid))


def test_a_server_that_let_nobody_in_costs_no_attempt(host, sent, monkeypatch):
    """A firewall can refuse the connection for half a minute, while everything else works."""
    began = []

    async def refused(*_a, **_kw):
        raise SSHError("cannot reach 192.0.2.81:22: [Errno 111] Connect call failed")

    async def lost(*_a, **_kw):
        raise SSHError("timed out after 600s")
    monkeypatch.setattr(engine, "stream_root", lost)
    monkeypatch.setattr(runner, "start_job", lambda hid, pb, params, actor: (began.append(pb), run(hid, pb, actor)))
    job(host, "nginx_protection")
    monkeypatch.setattr(engine, "open_host", refused)
    runs(12)
    assert len(began) == 3 and sent == []  # not every few minutes for hours
    later(host, hours=1)
    monkeypatch.setattr(engine, "open_host", connected)  # it got in and did not get to the end: that is one
    runs(3)
    assert len(began) == 4 and sent == []
    later(host, hours=25)
    monkeypatch.setattr(engine, "open_host", refused)
    runs(2)
    assert len(began) == 6 and sent == []
    monkeypatch.setattr(engine, "open_host", connected)
    runs(4)
    assert len(began) == 7 and len(sent) == 1 and "timed out after 600s" in sent[0][3] and "cannot reach" not in sent[0][3]


def test_a_server_nobody_gets_into_keeps_no_message_about_another_one(host, second, started, sent):
    """It stays online for its log stream, and every new connection is refused."""
    job(host, "nginx_protection")
    job(second, "nginx_protection")
    with session_scope() as db:
        db.get(Host, second).name = "shut"
    for _ in range(2 * 24 * 12):  # two days, every five minutes
        webrules.renew()
        with session_scope() as db:
            for j in db.query(Job).filter(Job.triggered_by == webrules.ACTOR, Job.output == ""):
                j.output = f"\n[novashield] {runner.NOT_REACHED}: refused\n" if j.host_id == second else "[novashield] nginx -t failed\n"
        later(host, minutes=5)
        later(second, minutes=5)
    with session_scope() as db:
        tries = db.query(Job).filter(Job.host_id == second, Job.triggered_by == webrules.ACTOR).count()
    assert 90 < tries <= 150 and len(sent) == 1 and "nginx -t failed" in sent[0][3] and "shut" not in sent[0][3]


def test_a_playbook_that_cannot_start_keeps_no_other_from_its_turn(host, started, sent, monkeypatch):
    start = runner.start_job

    def refuse_one(hid, pb, params, actor):
        if pb == "nginx_protection":
            raise pbs.PlaybookError("no")
        start(hid, pb, params, actor)
    monkeypatch.setattr(runner, "start_job", refuse_one)
    job(host, "nginx_protection")
    job(host, "apache_protection")
    webrules.renew()
    assert started == [("apache_protection", {})]


@pytest.mark.parametrize("actor,apart", [("alice", False), (webrules.ACTOR, True)])
def test_the_scan_after_a_renewal_stays_apart_from_its_connections(host, monkeypatch, actor, apart):
    waits, scans = [], []

    async def sleep(s):
        waits.append(s)

    async def done(*_a, **_kw):
        return SimpleNamespace(exit_status=0)

    async def scan_host(*_a, **_kw):
        scans.append(sum(waits))
    monkeypatch.setattr(engine, "open_host", connected)
    monkeypatch.setattr(engine, "stream_root", done)
    monkeypatch.setattr(engine, "scan_host", scan_host)
    monkeypatch.setattr(runner, "notify", lambda *a, **kw: None)
    monkeypatch.setattr(runner.asyncio, "sleep", sleep)
    run(host, "apache_protection", actor)
    assert len(scans) == 1 and (scans[0] > 30) is apart


@pytest.mark.parametrize("first", [None, "failed"])  # (the connection was lost, for example)
def test_where_nothing_is_left_nothing_is_wrong(host, started, sent, first):
    job(host, "nginx_protection")
    if first:
        job(host, "nginx_protection", status=first, actor=webrules.ACTOR)
    job(host, "nginx_protection", status="not_applicable", actor=webrules.ACTOR)
    later(host, hours=25)
    webrules.renew()
    assert started == [] and sent == []


UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"


@pytest.mark.parametrize("playbook,name", [("nginx_protection", "protect"), ("web_scraper_block", "scraper"), ("traps_web", "traps")])
def test_what_was_taken_out_of_nginx_by_hand_stays_out(nginx, playbook, name):
    """The renewal goes by the files on the server: with the collector of an earlier version NovaShield only knows what it once wrote."""
    lab, params = nginx(), {"nginx_protection": {}, "web_scraper_block": {"user_agents": UA}, "traps_web": {"traps": info()}}[playbook]
    sites = [lab.site(n) for n in ("a.example", "b.example")]
    before = [lab.read(x) for x in sites]
    conf, include = lab.root / f"etc/nginx/conf.d/novashield-{name}.conf", f"novashield-{name}.conf"
    lab.start()
    assert "not installed here" in lab.run(playbook, code=10, renew=True, **params) and not conf.exists() and [lab.read(x) for x in sites] == before
    lab.run(playbook, **params)
    assert all(include in lab.read(x) for x in sites)
    lab.write(sites[1], before[1])  # somebody took it out of this site
    conf.write_text("# Managed by NovaShield\n" + conf.read_text().split("\n", 1)[1])
    lab.run(playbook, renew=True, **params)
    assert "layout" in conf.read_text().split("\n", 1)[0] and include in lab.read(sites[0]) and lab.read(sites[1]) == before[1]
    conf.unlink()
    assert "not installed here" in lab.run(playbook, code=10, renew=True, **params) and not conf.exists()


@pytest.mark.parametrize("playbook,name", [("nginx_protection", "protect"), ("web_scraper_block", "scraper"), ("traps_web", "traps")])
def test_what_was_taken_out_of_one_server_block_or_commented_out_stays_out(nginx, playbook, name):
    lab, params = nginx(), {"nginx_protection": {}, "web_scraper_block": {"user_agents": UA}, "traps_web": {"traps": info()}}[playbook]
    include = f"include {lab.root}/etc/nginx/snippets/novashield-{name}.conf;"
    a, b, c = (lab.site(n) for n in ("a.example", "b.example", "c.example"))
    lab.write(a, lab.read(a) + lab.read(a).replace("a.example", "d.example"))
    lab.start()
    lab.run(playbook, **params)
    assert lab.read(a).count(include) == 2
    head, tail = lab.read(a).split("d.example" if playbook != "traps_web" else "}\nserver", 1)
    lab.write(a, head + ("d.example" if playbook != "traps_web" else "}\nserver") + tail.replace(include, ""))
    lab.write(b, lab.read(b).replace(include, f"# {include}"))
    before = [lab.read(x) for x in (a, b, c)]
    lab.run(playbook, renew=True, **params)
    assert [lab.read(x) for x in (a, b, c)] == before
    lab.run(playbook, **params)  # somebody runs it again: then the traps go to every site
    assert lab.read(a).count(include) == (2 if playbook == "traps_web" else 1)


@pytest.mark.parametrize("playbook,name", [("apache_protection", "protect"), ("web_scraper_block", "scraper"), ("traps_web", "traps")])
def test_what_was_switched_off_in_apache_by_hand_stays_off(apache, monkeypatch, playbook, name):
    lab = apache()
    monkeypatch.setattr(traps, "WEB_DIR", f"{lab.root}/var/lib/novashield-traps-web")
    params = {"apache_protection": {}, "web_scraper_block": {"user_agents": UA, "server": "apache"}, "traps_web": {"traps": info(), "server": "apache"}}[playbook]
    lab.site("a.example")
    conf, on = (lab.root / f"etc/apache2/conf-{x}/zz-novashield-{name}.conf" for x in ("available", "enabled"))
    lab.start()
    assert "not installed here" in lab.run(playbook, code=10, renew=True, **params) and not conf.exists()
    lab.run(playbook, **params)
    conf.write_text("# Managed by NovaShield\n" + conf.read_text().split("\n", 1)[1])
    lab.run(playbook, renew=True, **params)
    assert "layout" in conf.read_text().split("\n", 1)[0] and on.exists()
    on.unlink()  # a2disconf
    assert "not installed here" in lab.run(playbook, code=10, renew=True, **params) and conf.exists() and not on.exists()


def test_fake_files_that_were_removed_by_hand_stay_out(tmp_path):
    script = pbs.render(pbs.PLAYBOOKS["traps_files"], {"traps": {"files": [], "dull": "x"}}, {}, "t1", renew=True).replace("/var/backups/novashield", f"{tmp_path}/b")
    run = lambda: subprocess.run(["sh"], input=script, text=True, capture_output=True, env={"PATH": "/usr/bin:/bin", "NS_TRAPS_DIR": f"{tmp_path}/t"})  # noqa: E731
    r = run()
    assert r.returncode == 10 and "not installed here" in r.stdout and not (tmp_path / "t").exists(), r.stdout + r.stderr
    (tmp_path / "t").mkdir()
    (tmp_path / "t/files.list").write_text("")
    assert run().returncode == 0


def test_only_the_renewal_goes_by_what_is_there(host, monkeypatch):
    seen = []

    async def run_script(conn, access, script, on_output, **kw):
        seen.append("NS_RENEW=1" in script.split("set -u")[0])
        return SimpleNamespace(exit_status=10)

    monkeypatch.setattr(engine, "open_host", connected)
    monkeypatch.setattr(engine, "stream_root", run_script)
    monkeypatch.setattr(runner, "notify", lambda *a, **kw: None)
    for actor in ("alice", webrules.ACTOR):
        job(host, "apache_protection", status="queued", actor=actor)
        with session_scope() as db:
            jid = db.query(Job.id).filter(Job.host_id == host).order_by(Job.id.desc()).first()[0]
        asyncio.run(runner.run_job(jid))
    assert seen == [False, True]


def test_traps_that_failed_their_check_are_reported(host, started, sent):
    """They are out then: there is nothing left to renew, but somebody should know."""
    job(host, "traps_web", {"action": "install"})
    options(host, traps={"web": EARLIER})
    webrules.renew()
    with session_scope() as db:
        traps.job_done(db, db.get(Host, host), "traps_web", {"action": "install"}, "failed", "NS_TRAPS off=1\n")
    webrules.renew()
    webrules.renew()
    assert len(started) == 1 and len(sent) == 1 and pbs.PLAYBOOKS["traps_web"].title in sent[0][3]


def test_servers_without_playbooks_share_one_message(host, second, started, sent):
    for h in (host, second):
        options(h, access={"mode": "gate", "tier": "protect"}, traps={"web": EARLIER})
    with session_scope() as db:
        db.get(Host, second).facts = {"web_servers": ["apache2|Apache/2.4"]}
    webrules.renew()
    webrules.renew()
    assert started == [] and len(sent) == 1 and "site-" in sent[0][2] and "second-" in sent[0][2]


@pytest.mark.parametrize("actor,told", [("alice", 1), (webrules.ACTOR, 0)])
def test_the_runner_leaves_the_message_to_the_renewal(host, monkeypatch, actor, told):
    out = []
    monkeypatch.setattr(runner, "notify", lambda *a, **kw: out.append(a))
    with session_scope() as db:
        j = Job(host_id=host, playbook="traps_files", params={}, status="queued", triggered_by=actor)
        db.add(j)
        db.flush()
        jid = j.id

    async def broken(*_a, **_kw):
        raise SSHError("no connection")
    monkeypatch.setattr(engine, "open_host", broken)
    asyncio.run(runner.run_job(jid))
    with session_scope() as db:
        assert db.get(Job, jid).status == "failed"
    assert len(out) == told


@pytest.mark.parametrize("shell", [s for s in ("sh", "dash", "busybox") if shutil.which(s)])
def test_the_collector_names_the_files_and_their_layout(tmp_path, shell):
    text = (Path(webrules.__file__).parent / "scanner" / "collect.sh").read_text()
    part = text[text.index("# rules and traps of NovaShield: playbook"):]
    part = part[:part.index('echo "webrules=$ok"') + len('echo "webrules=$ok"')].replace("/etc/", f"{tmp_path}/etc/")

    def facts():
        r = subprocess.run([shell, *(["sh"] if shell == "busybox" else [])], input=part, text=True, capture_output=True, check=True)
        assert r.stderr == ""
        return parse.parse_websites(r.stdout.splitlines())["rules"]
    assert facts() == {}
    ua = {"user_agents": "Mozilla/5.0 (X11; Linux x86_64) layout 7. Chrome/120.0"}
    files = {"nginx/conf.d/novashield-protect.conf": ("nginx_protection", {}), "nginx/conf.d/novashield-scraper.conf": ("web_scraper_block", {**ua, "server": "nginx"}),
             "apache2/conf-enabled/zz-novashield-protect.conf": ("apache_protection", {}), "httpd/conf.d/zz-novashield-scraper.conf": ("web_scraper_block", {**ua, "server": "apache"})}
    for f, (pb, params) in files.items():
        script = pbs.render(pbs.PLAYBOOKS[pb], {}, params, "t1")
        (tmp_path / "etc" / f).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "etc" / f).write_text(next(x for x in script.splitlines() if x.startswith("# Managed by NovaShield, layout")) + "\n")
    b = traps.Bait(1, "web", 1, "h", "abcdefg", "kbrandt", "pwPWpwPWpwPWpwPWpwPW", "seed")
    (tmp_path / "etc/nginx/conf.d/novashield-traps.conf").write_text(traps.nginx_conf({"tag": b.tag, "loc": traps.names(b)["loc"], "files": traps.web_files(b, {})})[0])
    now = {"nginx_protection": {"nginx": pbs.WEB_RULES}, "web_scraper_block": {"nginx": pbs.WEB_RULES, "apache": pbs.WEB_RULES}, "apache_protection": {"apache": pbs.WEB_RULES}, "traps_web": {"nginx": traps.LAYOUT}}
    assert facts() == now
    (tmp_path / "etc/nginx/conf.d/novashield-protect.conf").write_text("# Managed by NovaShield - re-run the playbook to change, or run it with action=remove\n")
    (tmp_path / "etc/nginx/conf.d/novashield-traps.conf").write_text("# Managed by NovaShield: traps (fake secrets for bots). Remove: playbook traps_web, action=remove\n")
    assert facts() == {**now, "nginx_protection": {"nginx": 1}, "traps_web": {"nginx": 1}}
    assert parse.parse_websites(["webrules=traps_web|nginx|1", "webrules=x y|nginx|1", "webrules=read"])["rules"] == {"traps_web": {"nginx": 1}}
    assert parse.parse_websites(["webrules=traps_web|nginx|1"])["rules"] is None  # something could not be read


def test_the_scheduler_asks_for_it_every_few_minutes(monkeypatch):
    asked = []
    assert scheduler._state["webrules"] > 0  # not at the start, when there are many connections anyway
    quiet_scheduler(monkeypatch)
    monkeypatch.setattr(scheduler, "_watch_hosts", lambda *_: None)
    monkeypatch.setattr(webrules, "renew", lambda: asked.append(1))
    for ago, times in ((200, 0), (310, 1), (0, 1)):
        if ago:
            scheduler._state["webrules"] = time.time() - ago
        asyncio.run(scheduler.tick())
        assert len(asked) == times
