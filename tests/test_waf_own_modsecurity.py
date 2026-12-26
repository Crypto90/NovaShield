# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""A ModSecurity somebody configured on the server is left alone, by the playbook and by a roll-out. Taking it over is a step of
its own, and a server that blocks goes on blocking."""
import asyncio
import sys
import time
from types import SimpleNamespace

import pytest
from waf_lab import APACHE, LOG, NGINX, Server

from novashield.api import waf_routes
from novashield.db import session_scope
from novashield.models import Host, Scan
from novashield.remediation import playbooks as pbs
from novashield.scanner import checks

linux = pytest.mark.skipif(sys.platform != "linux", reason="the playbook is for Linux servers")
OWN = "etc/modsecurity/modsecurity.conf"


def apache(tmp_path, engine):
    s = Server(tmp_path, "apache")
    s.write("etc/apache2/mods-enabled/security2.load", "")
    s.write(OWN, f"SecRuleEngine {engine}\nSecRule REQBODY_ERROR \"!@eq 0\" \\\n\"id:'200002', phase:2,deny,status:400\"\n")
    s.shell("service apache2 restart")
    return s


@linux
@pytest.mark.parametrize("engine", ["On", "DetectionOnly"])
def test_apache_with_its_own_configuration_stays_as_it_is(tmp_path, engine):
    s = apache(tmp_path, engine)
    before = sorted(str(p) for p in s.root.rglob("*") if "backups" not in str(p))
    r = s.run()
    assert r.returncode == 10 and "its own ModSecurity configuration" in r.stdout and OWN in r.stdout  # 10: nothing to do here
    assert [p for p in sorted(str(p) for p in s.root.rglob("*") if "backups" not in str(p)) if p not in before and not p.endswith("/novashield")] == []
    f = s.facts()
    assert f["waf"] == ["modsecurity-apache"] and f["waf_mode"] == engine and not f["waf_own"]


@linux
def test_taking_over_keeps_a_server_blocking(tmp_path):
    s = apache(tmp_path, "On")
    r = s.run({"mode": "detect"}, take_over=True)
    assert r.returncode == 10 and "nothing changed" in r.stdout and not (s.root / APACHE).exists()
    r = s.run({"mode": "block"}, take_over=True)
    assert r.returncode == 0 and "SecRuleEngine On\n" in s.text(APACHE) and "first installation" not in s.text(APACHE) + r.stdout
    assert "mode On" in r.stdout.splitlines()[-1]
    # a rule number exists once in Apache: the file that was there first keeps its own
    assert '"id:200002,' not in s.text(APACHE) and '"id:200003,' in s.text(APACHE)
    f = s.facts()
    assert f["waf_own"] and f["waf_mode"] == "On" and not f["waf_edited"] and f["waf_policy"] == pbs.waf_policy_hash({"mode": "block"})
    assert s.run({"mode": "block"}).returncode == 0  # from now on without the extra step
    r = s.run(action="remove")
    assert OWN in r.stdout and "SecRuleEngine On" in s.text(OWN) and not (s.root / APACHE).exists()


@linux
def test_one_that_only_detects_starts_with_detection_here_too(tmp_path):
    s = apache(tmp_path, "DetectionOnly")
    r = s.run({"mode": "block"}, take_over=True)
    assert r.returncode == 0 and "SecRuleEngine DetectionOnly" in s.text(APACHE) and "mode DetectionOnly" in r.stdout.splitlines()[-1]


@linux
def test_one_that_is_switched_off_is_no_obstacle(tmp_path):
    s = apache(tmp_path, "Off")
    assert s.run().returncode == 0 and s.facts()["waf_mode"] == "DetectionOnly"


@linux
def test_nginx_with_its_own_configuration_stays_as_it_is(tmp_path):
    s = Server(tmp_path, "nginx")
    site = s.write("etc/nginx/sites-enabled/shop", "server {\n  modsecurity on;\n}\n")
    r = s.run()
    assert r.returncode == 10 and str(site) in r.stdout and not (s.root / NGINX).exists() and not (s.root / LOG).exists()
    site.write_text("server {\n  modsecurity off;\n  # modsecurity on;\n}\n")
    assert s.run().returncode == 0


@linux
def test_a_site_with_the_recommended_file_under_the_novashield_waf(tmp_path):
    """Each rule number may exist once in nginx, too: the site keeps the rules of its own file."""
    s = Server(tmp_path, "nginx")
    s.run()
    s.write("etc/nginx/modsecurity.conf", "".join(f"SecRule REQBODY_ERROR \"!@eq 0\" \\\n\"id:'{i}', phase:2,deny,status:400\"\n" for i in (200000, 200002, 200003, 200004, 200005, 200007)))
    s.write("etc/nginx/sites-enabled/shop", f"server {{\n  modsecurity on; modsecurity_rules_file {s.root}/etc/nginx/modsecurity.conf;\n}}\n")
    r = s.run({"mode": "block"})
    assert r.returncode == 0 and "recommended file" in r.stdout, r.stdout + r.stderr
    main = s.text(NGINX)
    assert not [i for i in range(200002, 200008) if f'"id:{i},' in main] and '"id:109010,' in main and "SecRuleEngine On" in main
    f = s.facts()
    assert not f["waf_edited"] and f["waf_policy"] == pbs.waf_policy_hash({"mode": "block"}) and (s.root / LOG).exists()
    # without that file the rules are there again
    (s.root / "etc/nginx/modsecurity.conf").unlink()
    r = s.run({"mode": "block"})
    assert '"id:200002,' in s.text(NGINX) and "recommended file" not in r.stdout


@linux
def test_a_module_without_any_configuration_does_nothing(tmp_path):
    s = apache(tmp_path, "On")
    (s.root / OWN).unlink()
    assert s.facts()["waf_mode"] == "Off"


# --------------------------------------------------------------------------- the roll-out and the findings


def facts(**websites):
    return {"websites": {"servers": ["apache2|Apache/2.4"], "domains": [], "waf": ["modsecurity-apache"], "waf_mode": "On", **websites}}


@pytest.fixture
def servers():
    with session_scope() as db:
        ids = {}
        for name, f in {"central": facts(waf_policy="abc", waf_own=True), "older-gate": facts(waf_policy="abc"), "by-hand": facts(),
                        "none": facts(waf=[], waf_mode="")}.items():
            h = Host(name=f"{name}-{time.time_ns()}", address="192.0.2.77", kind="linux", enabled=True)
            db.add(h)
            db.flush()
            db.add(Scan(host_id=h.id, status="done", facts=f))
            ids[name] = h.id
    yield ids
    with session_scope() as db:
        for hid in ids.values():
            db.query(Scan).filter(Scan.host_id == hid).delete()
            db.delete(db.get(Host, hid))


def rollout(monkeypatch, ids, **body):
    started = []
    monkeypatch.setattr(waf_routes, "_start", lambda s, actor: started.append(s["host_id"]) or 1)
    monkeypatch.setattr(waf_routes, "_after_canary", lambda first, rest, actor: asyncio.sleep(0))

    async def go():
        with session_scope() as db:
            return await waf_routes.rollout(waf_routes.RolloutIn(**body), SimpleNamespace(username="alice", ip="192.0.2.1"), db)
    out, names = asyncio.run(go()), {v: k for k, v in ids.items()}
    pick = lambda rows: [names[r["host_id"]] for r in rows if r["host_id"] in names]  # noqa: E731
    return pick(out["started"] + out["queued"]), pick(out["manual"]), out


def test_a_roll_out_goes_to_servers_with_the_novashield_waf(monkeypatch, servers):
    done, manual, out = rollout(monkeypatch, servers)
    assert sorted(done) == ["central", "older-gate"] and manual == ["by-hand"]
    assert any("its own ModSecurity" in m["reason"] for m in out["manual"])
    # also when it is named, and an installation goes to those without a WAF
    assert rollout(monkeypatch, servers, host_ids=[servers["by-hand"], servers["central"]])[:2] == (["central"], ["by-hand"])
    assert rollout(monkeypatch, servers, install=True)[:2] == (["none"], [])


def findings(websites, policy=None):
    ctx = checks.Context(kind="linux", facts={"sshd": {}, **websites}, settings={"waf_policy": policy or {}}, threat_stats={}, vulns=[],
                         osv_status="ok", external=None, shield_enabled=False, previous=None)
    return {r.check_id: r for r in checks.run_checks(ctx) if r.check_id.startswith("WAF-")}


def test_findings_do_not_send_such_a_server_to_the_roll_out():
    f = findings(facts())
    assert f["WAF-001"].status == "pass" and f["WAF-002"].status == "info" and "Roll out" not in f["WAF-002"].remediation
    assert "roll it out" not in findings(facts(waf_mode="DetectionOnly"))["WAF-001"].remediation
    assert "roll it out" in findings(facts(waf_mode="DetectionOnly", waf_policy="abc"))["WAF-001"].remediation


def test_older_base_rules_ask_for_a_roll_out():
    policy = {"mode": "block", "rules": [{"id": 942100, "path": "/"}]}
    assert pbs.waf_policy_hash(policy) != pbs.waf_policy_hash(policy, 1)
    assert findings(facts(waf_policy=pbs.waf_policy_hash(policy)), policy)["WAF-002"].status == "pass"
    old = findings(facts(waf_policy=pbs.waf_policy_hash(policy, 1)), policy)["WAF-002"]
    assert old.status == "warn" and old.severity == "low" and "older" in old.title and "Roll out" in old.remediation
