# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""An accepted risk covers what was accepted: these things at this severity, on this server or everywhere. What was accepted
before NovaShield stored that is what the first scan after the update finds."""
from datetime import timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import text

from novashield.db import session_scope
from novashield.main import create_app
from novashield.models import Finding, Host, RiskAcceptance, Scan, utcnow
from phone_helpers import phone  # noqa: F401
from scan_helpers import add_host
from test_scan_news import Lab, _clean, lab  # noqa: F401
from web_helpers import add_user, browser, drop_user


@pytest.fixture()
def boss():
    yield browser(create_app(), add_user("boss"))
    drop_user("boss")
    with session_scope() as db:
        db.query(RiskAcceptance).delete()


def _accept(boss, lab, check_id, everywhere=False, **body):
    f = lab.finding(check_id)
    r = boss.post("/api/acceptances", json={"check_id": check_id, "finding_id": f.id, "host_id": None if everywhere else lab.id, "reason": "known here", **body})
    assert r.status_code == 200, r.text
    assert lab.finding(check_id).accepted  # at once


def _list(boss) -> list[tuple]:
    return [(r["title"], r["items"], r["covers"]) for r in boss.get("/api/acceptances").json()]


def _findings(lab, check_id) -> dict:
    with session_scope() as db:
        sid = db.query(Scan.id).filter(Scan.host_id == lab.id).order_by(Scan.id.desc()).limit(1).scalar()
        return {f.title: f.accepted for f in db.query(Finding).filter(Finding.scan_id == sid, Finding.check_id == check_id)}


def test_only_what_was_accepted(lab, boss):  # noqa: F811
    lab.scan()
    lab.facts["process_names"], lab.external["open_ports"] = ["xmrig"], [22, 3306]
    assert len(lab.scan()) == 1
    _accept(boss, lab, "INT-001")
    _accept(boss, lab, "EXP-001")
    assert lab.scan() == [] and lab.finding("INT-001").accepted and lab.finding("EXP-001").accepted
    lab.facts["process_names"], lab.external["open_ports"] = ["xmrig", "kinsing"], [22, 3306, 2375]
    (n,) = lab.scan()
    assert "(kinsing)" in n.message and "(2375/tcp Docker API (no TLS))" in n.message and n.severity == "critical"
    assert not lab.finding("INT-001").accepted and not lab.finding("EXP-001").accepted
    lab.facts["process_names"], lab.external["open_ports"] = ["xmrig"], [22]
    assert lab.scan() == [] and lab.finding("INT-001").accepted  # the new one is gone, the known one is still accepted


def test_one_certificate_is_not_all_of_them(lab, boss):  # noqa: F811
    lab.scan()
    lab.cert(3000, "192.0.2.10", valid=False, verify_error="self-signed certificate")
    lab.cert(13)
    lab.scan()
    with session_scope() as db:
        fid = db.query(Finding.id).filter(Finding.host_id == lab.id, Finding.title.like("%192.0.2.10%")).order_by(Finding.id.desc()).limit(1).scalar()
    assert boss.post("/api/acceptances", json={"check_id": "EXP-002", "finding_id": fid, "host_id": lab.id, "reason": "our own", "days": 30}).status_code == 200
    lab.cert(-1)
    (n,) = lab.scan()
    assert "shop.example.com:443" in n.message and "EXPIRED" in n.message
    assert _findings(lab, "EXP-002") == {"TLS certificate (192.0.2.10:443)": True, "TLS certificate (shop.example.com:443)": False}
    # a second one of the same check, with a reason and an end of its own
    _accept(boss, lab, "EXP-002")
    with session_scope() as db:
        fid = db.query(Finding.id).filter(Finding.host_id == lab.id, Finding.title.like("%shop%")).order_by(Finding.id.desc()).limit(1).scalar()
    assert boss.post("/api/acceptances", json={"check_id": "EXP-002", "finding_id": fid, "host_id": lab.id, "reason": "being replaced", "days": 7}).status_code == 200
    rows = {r["title"]: r for r in boss.get("/api/acceptances").json()}
    assert rows["TLS certificate (shop.example.com:443)"]["reason"] == "being replaced" and rows["TLS certificate (192.0.2.10:443)"]["reason"] == "known here"
    assert rows["TLS certificate (192.0.2.10:443)"]["expires_at"] is None and rows["TLS certificate (shop.example.com:443)"]["expires_at"]
    a = rows["TLS certificate (shop.example.com:443)"]
    assert boss.request("DELETE", f"/api/acceptances/{a['id']}", params={"title": a["title"]}).status_code == 200
    assert [r["title"] for r in boss.get("/api/acceptances").json()] == ["TLS certificate (192.0.2.10:443)"]
    assert boss.request("DELETE", f"/api/acceptances/{a['id']}").status_code == 200
    assert boss.get("/api/acceptances").json() == []


def test_a_higher_severity_is_not_accepted(lab, boss):  # noqa: F811
    lab.cert(13)
    lab.scan()
    _accept(boss, lab, "EXP-002")
    lab.cert(5)
    assert lab.scan() == [] and lab.finding("EXP-002").accepted
    lab.cert(-1)
    (n,) = lab.scan()
    assert n.severity == "critical" and not lab.finding("EXP-002").accepted


def test_password_logins_stay_accepted_when_attacks_rise(lab, boss, monkeypatch):  # noqa: F811
    from novashield import shield

    lab.facts["sshd"]["config"]["passwordauthentication"], lab.facts["intrusion"] = "yes", {"fail2ban": "active"}
    lab.scan()
    _accept(boss, lab, "SSH-002")
    monkeypatch.setattr(shield, "host_threat_stats", lambda *a, **k: {"ssh_failures_24h": 900})
    assert lab.scan() == [] and lab.finding("SSH-002").severity == "critical" and lab.finding("SSH-002").accepted


def test_everywhere(monkeypatch, phone, lab, boss):  # noqa: F811
    other = Lab(monkeypatch, phone)
    for x in (lab, other):
        x.scan()
    lab.facts["process_names"] = ["xmrig"]
    _use(monkeypatch, lab)
    lab.scan()
    _accept(boss, lab, "INT-001", everywhere=True)
    _use(monkeypatch, other)
    other.facts["process_names"] = ["xmrig"]
    assert other.scan() == [] and other.finding("INT-001").accepted
    other.facts["process_names"] = ["xmrig", "kinsing"]
    (n,) = other.scan()
    assert "(kinsing)" in n.message


def _use(monkeypatch, one):
    from novashield import engine

    async def collect(conn, mode, cursors, **kw):
        return dict(one.facts), {}

    monkeypatch.setattr(engine, "run_collect", collect)


def test_when_it_ends_it_counts_again(lab, boss):  # noqa: F811
    lab.scan()
    lab.facts["process_names"] = ["xmrig"]
    lab.scan()
    _accept(boss, lab, "INT-001", days=30)
    for _ in range(2):
        assert lab.scan() == []
    with session_scope() as db:
        a = db.query(RiskAcceptance).one()
        a.expires_at = utcnow() - timedelta(days=1)
    (n,) = lab.scan()  # once
    assert "(xmrig)" in n.message and not lab.finding("INT-001").accepted
    assert lab.scan() == []


def test_nothing_can_be_accepted_in_advance(lab, boss):  # noqa: F811
    lab.scan()
    for body in ({}, {"finding_id": lab.finding("INT-001").id}):
        assert boss.post("/api/acceptances", json={"check_id": "INT-001", "host_id": lab.id, "reason": "just in case", **body}).status_code == 400
    lab.facts["process_names"] = ["xmrig"]
    lab.scan()
    other = add_host("other")
    f = lab.finding("INT-001")
    assert boss.post("/api/acceptances", json={"check_id": "INT-001", "host_id": other, "finding_id": f.id, "reason": "of another one"}).status_code == 400
    assert boss.post("/api/acceptances", json={"check_id": "INT-001", "host_id": lab.id, "reason": "without its number"}).status_code == 200
    assert lab.finding("INT-001").accepted


# --------------------------------------------------------------------------- accepted by the version before


def _older(lab, *checks, everywhere=False, days_ago=0):
    """What 0.6.2 left: findings without names, the checks accepted as a whole."""
    with session_scope() as db:
        db.execute(text("UPDATE findings SET items = NULL"))
        for c in checks:
            db.execute(text("INSERT INTO risk_acceptances (check_id, host_id, reason, created_by, created_at) VALUES (:c, :h, 'known', 'boss', :t)"),
                       {"c": c, "h": None if everywhere else lab.id, "t": (utcnow() - timedelta(days=days_ago)).strftime("%Y-%m-%d %H:%M:%S.%f")})
            db.query(Finding).filter(Finding.check_id == c, Finding.status == "fail").update({"accepted": True})


@pytest.mark.parametrize("everywhere", [False, True], ids=["one server", "everywhere"])
def test_the_first_scan_after_the_update_is_quiet(lab, boss, everywhere):  # noqa: F811
    lab.facts["process_names"], lab.external["open_ports"] = ["xmrig"], [22, 3306]
    lab.facts["accounts"]["uid0"] = ["root", "toor"]
    lab.scan()
    _older(lab, "INT-001", "EXP-001", "ACC-001", "SSH-001", everywhere=everywhere)
    assert [(r["title"], r["reason"]) for r in boss.get("/api/acceptances").json()] == [("", "known")] * 4
    lab.external["open_ports"] = [22, 3306, 6379]  # opened while NovaShield was being updated: as severe as what was accepted
    assert lab.scan() == [] and all(lab.finding(c).accepted for c in ("INT-001", "EXP-001", "ACC-001"))
    assert lab.scan() == []
    lab.facts["process_names"].append("kinsing")
    lab.facts["sshd"]["config"]["permitrootlogin"] = "yes"  # accepted while there was nothing to accept
    (n,) = lab.scan()
    assert "(kinsing)" in n.message and "Root login over SSH" in n.message and not lab.finding("SSH-001").accepted


@pytest.mark.parametrize("everywhere", [False, True], ids=["one server", "everywhere"])
def test_what_comes_after_the_first_scan_is_told(lab, boss, everywhere):  # noqa: F811
    """All was well in the first scan after the update: nobody knows whether what comes later is what was accepted."""
    lab.facts["process_names"] = ["xmrig"]
    lab.scan()
    _older(lab, "INT-001", everywhere=everywhere)
    lab.facts["process_names"] = []
    other = add_host("other")  # accepted everywhere: this one had no scan since
    assert _list(boss) == [("", [], True)]
    for _ in range(2):
        assert lab.scan() == []
        assert _list(boss) == [("", [], everywhere)]
    with session_scope() as db:
        db.delete(db.get(Host, other))
    lab.facts["process_names"] = ["kinsing"]
    (n,) = lab.scan()
    assert n.severity == "critical" and "(kinsing)" in n.message and not lab.finding("INT-001").accepted
    _accept(boss, lab, "INT-001")  # once, and by name
    assert [(r["items"], r["covers"]) for r in boss.get("/api/acceptances").json()][-1] == (["kinsing"], True)
    lab.facts["process_names"] = []
    assert lab.scan() == []
    lab.facts["process_names"] = ["kinsing"]
    assert lab.scan() == [] and lab.finding("INT-001").accepted


def test_accepting_one_more_keeps_what_was_accepted_before(lab, boss):  # noqa: F811
    lab.cert(3000, "192.0.2.10", valid=False, verify_error="self-signed certificate")
    lab.cert(3000, "192.0.2.11", valid=False, verify_error="self-signed certificate")
    lab.scan()
    _older(lab, "EXP-002")
    _accept(boss, lab, "EXP-002", days=5)
    assert lab.scan() == []
    assert _findings(lab, "EXP-002") == {"TLS certificate (192.0.2.10:443)": True, "TLS certificate (192.0.2.11:443)": True}
    rows = {r["title"]: r["expires_at"] for r in boss.get("/api/acceptances").json()}
    assert rows["TLS certificate (192.0.2.10:443)"] and rows["TLS certificate (192.0.2.11:443)"] is None  # each with its own end


def test_what_became_much_worse_since_is_told(lab, boss):  # noqa: F811
    lab.cert(3000, "192.0.2.10", valid=False, verify_error="self-signed certificate")
    lab.cert(80)
    lab.scan()
    _older(lab, "EXP-002")
    lab.cert(-1)  # accepted was a certificate nobody trusts (medium)
    lab.scan()
    _older(lab)  # that scan was one of the older version as well: the check was accepted, nobody was told
    with session_scope() as db:
        db.query(RiskAcceptance).update({"covers": None, "taken": None})
        db.execute(text("UPDATE risk_acceptances SET covers = NULL, taken = NULL"))
        db.query(Finding).filter(Finding.check_id == "EXP-002", Finding.status == "fail").update({"accepted": True})
    (n,) = lab.scan()
    assert n.severity == "critical" and "shop.example.com:443" in n.message and "192.0.2.10" not in n.message
    assert _findings(lab, "EXP-002") == {"TLS certificate (192.0.2.10:443)": True, "TLS certificate (shop.example.com:443)": False}
    assert lab.scan() == []


@pytest.mark.parametrize("known", [False, True], ids=["added later", "known before"])
def test_what_a_server_had_never_is_not_accepted_there(monkeypatch, phone, lab, boss, known):  # noqa: F811
    new = Lab(monkeypatch, phone)
    if known:
        new.scan()
    _use(monkeypatch, lab)
    lab.facts["process_names"] = ["xmrig"]
    lab.scan()
    _older(lab, "INT-001", everywhere=True)
    assert lab.scan() == [] and lab.finding("INT-001").accepted
    _use(monkeypatch, new)
    if not known:
        new.scan()
    new.facts["process_names"] = ["kinsing"]
    (n,) = new.scan()
    assert "(kinsing)" in n.message


def test_accepted_right_after_the_update(lab, boss):  # noqa: F811
    """The page still shows the scan of the older version: the next scan tells what it is."""
    lab.facts["process_names"] = ["xmrig"]
    lab.scan()
    _older(lab)
    _accept(boss, lab, "INT-001")
    assert _list(boss) == [("Known malware / cryptominer processes", [], True)]  # nobody is told that this covers nothing
    assert lab.scan() == [] and lab.finding("INT-001").accepted
    assert _list(boss) == [("Known malware / cryptominer processes", ["xmrig"], True)]
    lab.facts["process_names"] = ["xmrig", "kinsing"]
    (n,) = lab.scan()
    assert "(kinsing)" in n.message


def test_accepting_one_right_after_the_update_accepts_only_that_one(lab, boss):  # noqa: F811
    for a in ("192.0.2.10", "192.0.2.11"):
        lab.cert(3000, a, valid=False, verify_error="self-signed certificate")
    lab.scan()
    _older(lab)
    _accept(boss, lab, "EXP-002")
    for _ in range(2):
        assert _findings(lab, "EXP-002") == {"TLS certificate (192.0.2.10:443)": True, "TLS certificate (192.0.2.11:443)": False}
        lab.scan()


def test_accepted_everywhere_right_after_the_update(monkeypatch, phone, lab, boss):  # noqa: F811
    """The next scan of each server that shows it tells what it is there, whichever comes first."""
    other = Lab(monkeypatch, phone)
    for x, name in ((lab, "xmrig"), (other, "kinsing")):
        _use(monkeypatch, x)
        x.facts["process_names"] = [name]
        x.scan()
        _older(x)
    _accept(boss, lab, "INT-001", everywhere=True)
    for x in (other, lab):
        _use(monkeypatch, x)
        assert x.scan() == [] and x.finding("INT-001").accepted
    assert _list(boss) == [("Known malware / cryptominer processes", ["kinsing", "xmrig"], True)]


def test_a_new_server_with_the_number_of_a_deleted_one(monkeypatch, phone, lab, boss):  # noqa: F811
    """SQLite gives the number of the last server to the next one: what is found there has not been accepted."""
    other = Lab(monkeypatch, phone)
    for x in (lab, other):
        _use(monkeypatch, x)
        x.facts["process_names"] = ["xmrig"]
        x.scan()
        _older(x)
    _accept(boss, lab, "INT-001", everywhere=True)
    with session_scope() as db:
        db.delete(db.get(Host, other.id))
    with session_scope() as db:
        h = Host(id=other.id, name="next", address="192.0.2.99", kind="linux", created_at=utcnow() + timedelta(seconds=5))
        db.add(h)
        db.add(Scan(host_id=other.id, status="done", facts={}))  # (the first scan sums up what it finds)
    other.facts["process_names"] = ["xmrig", "kinsing"]
    (n,) = other.scan()
    assert "(kinsing, xmrig)" in n.message and not other.finding("INT-001").accepted
    assert _list(boss) == [("Known malware / cryptominer processes", [], True)]  # (the first one has had no scan since)


def test_what_was_gone_in_the_next_scan_covers_nothing(lab, boss):  # noqa: F811
    lab.facts["process_names"] = ["xmrig"]
    lab.scan()
    _older(lab)
    _accept(boss, lab, "INT-001")
    lab.facts["process_names"] = []
    assert lab.scan() == [] and _list(boss) == [("Known malware / cryptominer processes", [], False)]
    lab.facts["process_names"] = ["kinsing"]
    (n,) = lab.scan()
    assert "(kinsing)" in n.message and not lab.finding("INT-001").accepted


def test_the_list_waits_for_every_server(monkeypatch, phone, lab, boss):  # noqa: F811
    """Accepted everywhere, and only one of the servers has been scanned since."""
    other = Lab(monkeypatch, phone)
    for x in (lab, other):
        x.scan()
    _older(lab, "INT-001", everywhere=True)
    with session_scope() as db:  # (whatever other tests have left has been scanned)
        db.query(RiskAcceptance).update({"covers": {}, "taken": [i for i, in db.query(Host.id) if i not in (lab.id, other.id)]})
    _use(monkeypatch, lab)
    lab.scan()
    assert _list(boss) == [("", [], True)]
    _use(monkeypatch, other)
    other.scan()
    assert _list(boss) == [("", [], False)]


@pytest.mark.parametrize("check_id,title,put", [
    ("EXP-101", "Ports internet scanners know about", lambda lab, there: lab.seen.update(ports=[443, there] if there else [443])),
    ("IPS-003", "Successful login after brute-force attempts", lambda lab, there: lab.logins.update(suspicious_logins=[f"203.0.113.{there % 250} logged in"] if there else [])),
    ("CHG-008", "System binaries changed since last scan", lambda lab, there: lab.facts["integrity"].update(bins={"/usr/bin/sudo": there, "/usr/bin/ssh": 1}, verify_done=not there)),
    ("SSH-001", "Root login over SSH", lambda lab, there: lab.facts["sshd"]["config"].update(permitrootlogin="yes" if there else "no")),
])
def test_a_check_without_a_result_has_looked_as_well(monkeypatch, lab, boss, check_id, title, put):  # noqa: F811
    """When all is well some checks only inform, and some say nothing. What they find after that nobody has accepted."""
    from novashield import engine

    lab.seen, lab.logins, lab.facts["integrity"]["bins"] = {"ip": "192.0.2.10", "ports": [443]}, {"ssh_failures_24h": 0}, {"/usr/bin/sudo": 0, "/usr/bin/ssh": 1}

    async def outside(*a, **k):
        return [dict(lab.seen)]

    settings = engine.all_settings
    monkeypatch.setattr(engine, "all_settings", lambda db: {**settings(db), "exposure_check_enabled": True})
    monkeypatch.setattr(engine.internetdb, "exposure", outside)
    monkeypatch.setattr(engine, "_read_logs", lambda *a: (SimpleNamespace(suspicious=[], attack_events=0), [], dict(lab.logins)))
    monkeypatch.setattr(engine, "_status_notes", lambda *a: "")
    lab.scan()
    put(lab, 3306)
    lab.scan()
    assert lab.finding(check_id).status in ("fail", "warn")
    _older(lab, check_id)
    put(lab, 0)
    lab.scan()  # (CHG-008: back at what it was)
    lab.scan()
    assert _list(boss) == [("", [], False)] or check_id == "CHG-008"
    put(lab, 2375)
    lab.scan()
    f = lab.finding(check_id)
    assert f.title == title and f.status in ("fail", "warn") and not f.accepted
