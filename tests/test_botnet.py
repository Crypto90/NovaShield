# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Distributed scrapers: one browser signature from tens of thousands of addresses, a request or two each."""
import random
from datetime import datetime, timedelta

import pytest

from novashield import botnet, shield
from novashield.db import session_scope
from novashield.models import Host, Monitor, WebTrafficHour
from novashield.remediation import playbooks as pbs

NOW = datetime(2026, 12, 18, 12, 0, 0)
BOT_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36"
BOT_UA_2 = BOT_UA.replace("146.0", "145.0")
BROWSERS = [  # current browsers of December 2026, weighted roughly like a real site's visitors
    ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36", 35),
    ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36", 10),
    ("Mozilla/5.0 (iPhone; CPU iPhone OS 19_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.1 Mobile/15E148 Safari/604.1", 18),
    ("Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Mobile Safari/537.36", 17),
    ("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0", 8),
    ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36 Edg/155.0.0.0", 7),
    ("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", 3),
    ("Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0", 2),
]
SETTINGS = {"shield_botnet_detection": True}


def _line(ip, ts, path, ua, ref="-", status=200):
    return f'{ip} - - [{ts.strftime("%d/%b/%Y:%H:%M:%S")} +0000] "GET {path} HTTP/1.1" {status} 5120 "{ref}" "{ua}"'


def _ts(rng, minutes=9):
    return NOW - timedelta(seconds=rng.uniform(1, minutes * 60))


def attack_lines(rng, n_req=50000, n_ips=40000, uas=(BOT_UA,), status=200):
    """The forum incident of December 2026: mobile ranges, one browser signature, no Referer, phpBB sid in every URL."""
    nets = [(183, b) for b in range(192, 200)] + [(120, b) for b in range(220, 230)] + [(36, 143)]
    ips = [f"{a}.{b}.{rng.randrange(256)}.{rng.randrange(1, 255)}" for a, b in (rng.choice(nets) for _ in range(n_ips))]
    pages = ["/viewforum.php?f={}", "/viewtopic.php?t={}", "/memberlist.php?mode=viewprofile&u={}"]
    out = []
    for i in range(n_req):
        ip = ips[i] if i < len(ips) else rng.choice(ips)
        path = rng.choice(pages).format(rng.randrange(1, 90000)) + "&sid=" + "%032x" % rng.getrandbits(128)
        out.append(_line(ip, _ts(rng), path, rng.choice(uas), status=status))
    return out


def normal_lines(rng, visitors=2500, minutes=9, mix=BROWSERS):
    """Real visitors: arrive from a search engine or a link, view a few pages, each loading its CSS, scripts and images."""
    uas = [ua for ua, _ in mix]
    weights = [w for _, w in mix]
    out = []
    for _ in range(visitors):
        ip = f"{rng.choice([62, 80, 84, 91, 93, 178, 188, 217])}.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(1, 255)}"
        ua = rng.choices(uas, weights)[0]
        t = _ts(rng, minutes)
        ref = rng.choice(["https://www.google.com/", "-", "https://forum.example.org/index.php", "https://duckduckgo.com/"])
        for p in range(rng.randint(1, 3)):
            page = f"/viewtopic.php?t={rng.randrange(1, 5000)}"
            out.append(_line(ip, t, page, ua, ref if p == 0 else "https://forum.example.org/index.php"))
            if "Googlebot" in ua:
                continue
            for asset in rng.sample(["/styles/prosilver/theme/stylesheet.css", "/assets/javascript/core.js",
                                     "/styles/prosilver/theme/images/site_logo.svg", "/assets/javascript/jquery.min.js",
                                     "/images/avatars/upload/a1.png", "/styles/prosilver/theme/icons.css"], rng.randint(3, 6)):
                out.append(_line(ip, t + timedelta(seconds=1), asset, ua, "https://forum.example.org" + page))
            t += timedelta(seconds=rng.randint(10, 60))
    return out


def _detect(lines, settings=SETTINGS, baseline=None, minutes=10):
    t = botnet.Traffic(0)
    shield.parse_log_batch([], lines, "+0000", NOW, 0, 0, traffic=t.add)
    return botnet.analyse(t.window(NOW, minutes), settings, NOW.date(), baseline, minutes)


def test_distributed_scraper_of_50k_requests_from_40k_addresses_is_detected():
    rng = random.Random(1)
    lines = attack_lines(rng) + normal_lines(rng, visitors=600)
    rng.shuffle(lines)
    det = _detect(lines)
    assert det is not None and det["level"] == "crit"
    assert det["user_agents"] == [BOT_UA]
    assert det["share"] > 0.85
    assert 36000 < det["ips"] < 44000  # sketch: a few percent off at most
    text = " ".join(det["signals"])
    assert "no Referer" in text and "session ID in the URL" in text and "outdated Chrome 146" in text
    assert "pages only" in text and "requests per address" in text
    nets = [n for n, _ in det["top_networks"]]
    assert all(n.startswith(("183.19", "120.22", "36.143.")) and n.endswith("/16") for n in nets)
    assert any(p.startswith("/view") for p, _ in det["top_paths"])
    # the message an admin gets: evidence and a rule that does not touch the firewall
    msg = botnet.describe(det, "forum", "phpbb3_")
    assert BOT_UA in msg and "183.19" in msg and "SetEnvIfExpr" in msg and "-z %{HTTP_REFERER}" in msg and "phpbb3_" in msg


def test_two_versions_of_one_signature_count_together():
    rng = random.Random(2)
    det = _detect(attack_lines(rng, 20000, 15000, uas=(BOT_UA, BOT_UA_2)) + normal_lines(rng, visitors=400))
    assert det["level"] == "crit" and set(det["user_agents"]) == {BOT_UA, BOT_UA_2}
    assert "outdated Chrome 145/146" in " ".join(det["signals"])


@pytest.mark.parametrize("visitors", [800, 4000])
def test_normal_mixed_traffic_raises_nothing(visitors):
    rng = random.Random(visitors)
    assert _detect(normal_lines(rng, visitors=visitors)) is None


def test_a_popular_current_browser_from_many_addresses_is_no_scraper():
    """A big site where 45% of the requests are Chrome on Windows from thousands of visitors: real browsers, no alarm."""
    rng = random.Random(3)
    mix = [(BROWSERS[0][0], 75)] + BROWSERS[1:]
    lines = normal_lines(rng, visitors=6000, mix=mix)
    t = botnet.Traffic(0)
    shield.parse_log_batch([], lines, "+0000", NOW, 0, 0, traffic=t.add)
    snap = t.window(NOW, 10)
    top = max(snap["groups"].values(), key=lambda g: g.req)
    assert top.req / snap["total"] > 0.4 and top.ips.count() > 1000  # it is a "candidate" by volume ...
    assert botnet.analyse(snap, SETTINGS, NOW.date(), None, 10) is None  # ... but behaves like real visitors


def test_small_sites_and_disabled_detection_are_left_alone():
    rng = random.Random(4)
    assert _detect(attack_lines(rng, 400, 400)) is None  # below the minimum requests per window
    det = _detect(attack_lines(rng, 3000, 900))
    assert det is None or det["level"] == "spike"  # fewer addresses than the threshold
    host = Host(id=987654, name="x", address="192.0.2.1")
    assert botnet.check(None, host, {"shield_botnet_detection": False}, NOW, force=True) is None


def test_rate_spike_against_the_same_hour_of_the_last_week():
    rng = random.Random(5)
    lines = normal_lines(rng, visitors=1200)  # ~7k requests in 10 min = ~45k/h
    assert _detect(lines, baseline=40000) is None
    det = _detect(lines, baseline=5000)
    assert det["level"] == "spike" and det["per_hour"] > 3 * 5000


def test_distinct_sketch():
    d = botnet.Distinct()
    for i in range(500):
        d.add(f"10.0.{i // 256}.{i % 256}")
    assert d.count() == 500  # exact below K
    big = botnet.Distinct()
    for i in range(100000):
        big.add(f"ip{i}")
    assert 90000 < big.count() < 110000
    half = botnet.Distinct()
    for i in range(50000, 150000):
        half.add(f"ip{i}")
    big.update(half)
    assert 135000 < big.count() < 165000


def test_browser_age_and_family():
    assert botnet.browser_age(BOT_UA, NOW.date())[:2] == ("Chrome", 146)
    assert botnet.browser_age(BOT_UA, NOW.date())[2] >= 6
    assert botnet.browser_age(BROWSERS[0][0], NOW.date())[2] <= 2
    assert botnet.browser_age(BROWSERS[4][0], NOW.date())[:2] == ("Firefox", 146)
    assert botnet.family(BOT_UA) == botnet.family(BOT_UA_2)
    assert botnet.network("183.195.7.9") == "183.195.0.0/16" and botnet.network("2001:db8:1::5") == "2001:db8::/32"


def test_parser_keeps_referer_and_path():
    _, info = shield.parse_web_line(_line("198.51.100.1", NOW, "/a?b=1", "UA x", "https://example.org/"), NOW)
    assert info["ref"] == "https://example.org/" and info["path"] == "/a?b=1"
    _, info = shield.parse_web_line(_line("198.51.100.1", NOW, "/", "UA x"), NOW)
    assert info["ref"] == ""


def test_alarm_on_the_server_monitor_correlation_and_recovery():
    rng = random.Random(6)
    with session_scope() as db:
        host = Host(name="forum-bot", address="192.0.2.80", facts={"websites": ["forum.example.org"]})
        db.add(host)
        db.flush()
        hid = host.id
        db.add(Monitor(name="Forum", target="https://forum.example.org/", status="down"))
        for d in range(1, 8):  # the usual traffic of this hour
            db.add(WebTrafficHour(host_id=hid, hour=NOW - timedelta(days=d), requests=3000))
    botnet.forget(hid)
    for line in attack_lines(rng, 12000, 9000, status=503) + normal_lines(rng, visitors=200):
        _, info = shield.parse_web_line(line, NOW)
        botnet.observe(hid, info)
    with session_scope() as db:
        host = db.get(Host, hid)
        det = botnet.check(db, host, SETTINGS, NOW, force=True)
        assert det["level"] == "crit" and det["spike"]
        alarm = host.alarm_state["web_botnet"]
        assert alarm["level"] == "crit" and alarm["title"] == "Distributed scraper" and alarm["user_agents"] == [BOT_UA]
        assert alarm["cookie"] == "phpbb3_"
        assert "Uptime monitors down right now: Forum" in alarm["detail"] and "answered 503" in alarm["detail"]
        hour = db.query(WebTrafficHour).filter(WebTrafficHour.host_id == hid, WebTrafficHour.hour == NOW.replace(hour=11)).first()
        assert hour is not None and hour.requests > 10000  # the window counts into the hourly baseline
    # an uptime monitor of the same site that goes down learns why
    why = botnet.explain_monitor("https://forum.example.org/")
    assert "Distributed scraper on forum-bot" in why and "503" in why
    assert botnet.explain_monitor("https://other.example.net/") == ""
    assert "Distributed scraper" in botnet.explain_monitor("https://elsewhere.example.net/", host_id=hid)
    # the playbook is pre-filled from the alarm
    from novashield.remediation import runner

    with session_scope() as db:
        info = runner.host_info(db, db.get(Host, hid))
        meta = pbs.PLAYBOOKS["web_scraper_block"].meta(info)
        defaults = {p["name"]: p["default"] for p in meta["params"]}
        assert defaults["user_agents"] == BOT_UA and defaults["cookie"] == "phpbb3_"
    # the scraper is gone: the window empties, the alarm recovers
    later = NOW + timedelta(minutes=30)
    with session_scope() as db:
        host = db.get(Host, hid)
        assert botnet.check(db, host, SETTINGS, later, force=True) is None
        assert "web_botnet" not in (host.alarm_state or {})
    assert botnet.explain_monitor("https://forum.example.org/") == ""


def test_scraper_playbook_renders_rules_and_refuses_unsafe_input():
    uas = BOT_UA + "\n" + BOT_UA_2
    script = pbs.render(pbs.PLAYBOOKS["web_scraper_block"], {}, {"user_agents": uas, "cookie": "phpbb3_", "server": "apache"}, "t9")
    assert f"%{{HTTP_USER_AGENT}} in {{ '{BOT_UA}', '{BOT_UA_2}' }} && -z %{{HTTP_REFERER}} && %{{HTTP_COOKIE}} !~ /phpbb3_/" in script
    assert "Require not env ns_scraper" in script and "configtest" in script and "graceful" in script and "restore" in script
    script = pbs.render(pbs.PLAYBOOKS["web_scraper_block"], {}, {"user_agents": BOT_UA, "server": "nginx"}, "t9")
    assert f"{pbs._nginx_exact(BOT_UA)} 1;" in script and '"1:" 1;' in script and "return 403" in script and "nginx -t" in script
    assert "ns_scr_cookie" not in script
    script = pbs.render(pbs.PLAYBOOKS["web_scraper_block"], {}, {"user_agents": BOT_UA, "require_no_referer": False}, "t9")
    assert "HTTP_REFERER" not in script.split("cat > \"$CONF\"")[1].split("NSEOF")[1]
    for bad in ('Mozilla/5.0 (X11) "; Require all granted', "Mozilla/5.0 (X11) $(reboot) aaaaaaaaaa", "short", "",
                "Mozilla/5.0 (X11) %{ENV:x} aaaaaaaaaaaa", "Mozilla/5.0 (X11)' } || true || { 'aaaa"):
        with pytest.raises(pbs.PlaybookError):
            pbs.render(pbs.PLAYBOOKS["web_scraper_block"], {}, {"user_agents": bad}, "t9")
    with pytest.raises(pbs.PlaybookError):
        pbs.render(pbs.PLAYBOOKS["web_scraper_block"], {}, {"user_agents": BOT_UA, "cookie": "a/b"}, "t9")
    assert "removed" in pbs.render(pbs.PLAYBOOKS["web_scraper_block"], {}, {"action": "remove"}, "t9")


# --------------------------------------------------------------------------- automatic blocking (opt-in)

import asyncio  # noqa: E402
import subprocess  # noqa: E402

from novashield import actions  # noqa: E402
from novashield.models import AuditLog, Job  # noqa: E402
from novashield.remediation import runner  # noqa: E402

AUTO = {**SETTINGS, "shield_botnet_auto_block": True, "shield_botnet_auto_block_hours": 24,
        "shield_botnet_auto_block_expire_days": 7}
CURRENT_UA = BROWSERS[0][0]  # Chrome 155 on Windows: what real visitors use in December 2026


@pytest.fixture()
def jobs(monkeypatch):
    """runner.start_job recorded instead of run; spawned coroutines collected; no waiting."""
    started, spawned, sent = [], [], []

    def fake_start(host_id, playbook, params, actor):
        with session_scope() as db:
            j = Job(host_id=host_id, playbook=playbook, params=params, status="success", triggered_by=actor)
            db.add(j)
            db.flush()
            started.append((host_id, playbook, dict(params), actor))
            return j.id

    monkeypatch.setattr(runner, "start_job", fake_start)
    monkeypatch.setattr(botnet, "_spawn", spawned.append)
    monkeypatch.setattr(botnet, "START_DELAY_S", 0)
    monkeypatch.setattr(botnet, "JOB_POLL_S", 0)
    import novashield.notify as nt

    monkeypatch.setattr(nt, "notify", lambda *a, **k: sent.append((a, k)))
    return started, spawned, sent


def _attacked_host(name, rng, ua=BOT_UA, options=None):
    with session_scope() as db:
        h = Host(name=name, address="192.0.2.90", facts={"websites": [f"{name}.example.org"]}, options=options or {})
        db.add(h)
        db.flush()
        hid = h.id
    botnet.forget(hid)
    for line in attack_lines(rng, 8000, 6000, uas=(ua,)) + normal_lines(rng, visitors=150):
        _, info = shield.parse_web_line(line, NOW)
        botnet.observe(hid, info)
    return hid


def _check(hid, settings, now=NOW):
    with session_scope() as db:
        return botnet.check(db, db.get(Host, hid), settings, now, force=True)


def test_auto_block_runs_the_playbook_once_with_the_alarms_user_agent(jobs):
    started, spawned, sent = jobs
    hid = _attacked_host("auto1", random.Random(11))
    assert _check(hid, AUTO)["level"] == "crit"
    assert len(spawned) == 1
    asyncio.run(spawned.pop())
    assert len(started) == 1
    host_id, playbook, params, actor = started[0]
    assert (host_id, playbook) == (hid, "web_scraper_block") and actor.startswith("shield (automatic")
    assert params["user_agents"] == BOT_UA and params["cookie"] == "phpbb3_" and params["require_no_referer"] is True
    with session_scope() as db:
        host = db.get(Host, hid)
        sb = host.options["scraper_block"]
        assert sb["state"] == "applied" and sb["auto"] and sb["user_agents"] == [BOT_UA]
        acts = [a.action for a in db.query(AuditLog).filter(AuditLog.target == "auto1").all()]
        assert "shield.scraper_autoblock" in acts and "shield.scraper_autoblock.done" in acts
    title, msg = sent[-1][0][2], sent[-1][0][3]
    assert "blocked automatically" in title and BOT_UA in msg and "SetEnvIfExpr" in msg
    assert sent[-1][1]["actions"][0]["action"] == "unblock_scraper"
    # the same alarm stays on: nothing new; it recovers and comes back within 24 h: not again (at most one per day)
    assert _check(hid, AUTO)["level"] == "crit" and not spawned
    assert _check(hid, AUTO, NOW + timedelta(hours=2)) is None
    det = {"level": "crit", "family": "x", "user_agents": [BOT_UA], "ips": 6000, "share": 0.9, "total": 8000,
           "minutes": 10, "signals": ["a", "b"], "top_networks": [], "top_paths": [], "per_hour": 1, "baseline": None, "e503": 0}
    with session_scope() as db:
        host = db.get(Host, hid)
        botnet._apply(db, host, det, NOW + timedelta(hours=3), AUTO)
        assert "already blocked automatically" in host.alarm_state["web_botnet"]["detail"]
        botnet._apply(db, host, det, NOW + timedelta(hours=3, minutes=1), AUTO)  # the alarm goes on: the reason stays
        assert host.alarm_state["web_botnet"]["detail"].startswith("Not blocked automatically: it was already blocked")
    assert not spawned and len(started) == 1


def test_auto_block_is_not_started_when_off_warning_only_or_refused(jobs):
    started, spawned, _ = jobs
    hid = _attacked_host("auto2", random.Random(13))
    assert _check(hid, SETTINGS)["level"] == "crit" and not spawned  # setting off (the default)
    with session_scope() as db:
        host = db.get(Host, hid)
        warn = {"level": "warn", "family": "x", "user_agents": [BOT_UA], "ips": 2000, "share": 0.5, "total": 5000,
                "minutes": 10, "signals": ["about 1.0 requests per address"], "top_networks": [], "top_paths": [],
                "per_hour": 1, "baseline": None, "e503": 0}
        host.alarm_state = {}
        botnet._apply(db, host, warn, NOW, AUTO)  # warning only
        assert host.alarm_state["web_botnet"]["level"] == "warn"
    assert not spawned and not started


def test_auto_block_refusals():
    host = Host(id=1, name="forum", kind="linux", address="192.0.2.5", options={})
    ok = botnet.auto_block_refusal(host, [BOT_UA], AUTO, NOW)
    assert ok == ""
    assert "current browser version" in botnet.auto_block_refusal(host, [CURRENT_UA], AUTO, NOW)
    assert "current browser version" in botnet.auto_block_refusal(host, [BOT_UA, CURRENT_UA], AUTO, NOW)
    assert "can date" in botnet.auto_block_refusal(host, [BROWSERS[2][0]], AUTO, NOW)  # Safari: not dated -> never automatic
    assert "only for" in botnet.auto_block_refusal(host, [BOT_UA], {**AUTO, "shield_botnet_auto_block_hosts": ["other"]}, NOW)
    assert botnet.auto_block_refusal(host, [BOT_UA], {**AUTO, "shield_botnet_auto_block_hosts": ["Forum"]}, NOW) == ""
    low = Host(id=2, name="x", kind="linux", address="x", options={"access": {"mode": "gate", "tier": "protect"}})
    assert "'manage'" in botnet.auto_block_refusal(low, [BOT_UA], AUTO, NOW)
    agent = Host(id=3, name="y", kind="linux", address="x", options={"access": {"mode": "agent", "tier": "manage"}})
    assert "push agent" in botnet.auto_block_refusal(agent, [BOT_UA], AUTO, NOW)
    recent = Host(id=4, name="z", kind="linux", address="x",
                  options={"scraper_block": {"auto": True, "at": "2026-12-18T02:00:00Z", "state": "applied"}})
    assert "at most once" in botnet.auto_block_refusal(recent, [BOT_UA], AUTO, NOW)
    assert botnet.auto_block_refusal(recent, [BOT_UA], {**AUTO, "shield_botnet_auto_block_hours": 6}, NOW) == ""
    assert "plain browser" in botnet.auto_block_refusal(host, ['Mozilla/5.0 (X11) Chrome/100.0 "; Require all granted'], AUTO, NOW)


def test_undo_removes_the_rule(jobs):
    started, spawned, _ = jobs
    with session_scope() as db:
        h = Host(name="undo1", address="192.0.2.91", options={"scraper_block": {"auto": True, "state": "applied", "user_agents": [BOT_UA]}})
        db.add(h)
        db.flush()
        hid = h.id
    result = asyncio.run(actions._execute("unblock_scraper", {"host_id": hid}, "alice"))
    assert "removing" in result
    with session_scope() as db:
        assert db.get(Host, hid).options["scraper_block"]["state"] == "removing"
    asyncio.run(spawned.pop())
    assert started[-1] == (hid, "web_scraper_block", {"action": "remove"}, "alice")
    with session_scope() as db:
        sb = db.get(Host, hid).options["scraper_block"]
        assert sb["state"] == "removed" and sb["removed_by"] == "alice"
        assert db.query(AuditLog).filter(AuditLog.target == "undo1", AuditLog.actor == "alice",
                                         AuditLog.action == "shield.scraper_autounblock.done").count() == 1
    assert actions.ACTIONS["unblock_scraper"][1] is True  # lifting protection needs a signed-in operator


def test_automatic_rule_expires_when_the_signature_is_gone(jobs):
    started, spawned, _ = jobs
    rng = random.Random(14)
    old = (NOW - timedelta(days=8)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with session_scope() as db:
        h = Host(name="exp1", address="192.0.2.92",
                 options={"scraper_block": {"auto": True, "state": "applied", "user_agents": [BOT_UA], "at": old, "last_seen": old}})
        db.add(h)
        db.flush()
        hid = h.id
    botnet.forget(hid)
    for line in normal_lines(rng, visitors=100):  # only ordinary visitors: the scraper is gone
        _, info = shield.parse_web_line(line, NOW)
        botnet.observe(hid, info)
    _check(hid, AUTO)
    assert len(spawned) == 1
    asyncio.run(spawned.pop())
    assert started[-1][1:3] == ("web_scraper_block", {"action": "remove"})
    with session_scope() as db:
        assert db.get(Host, hid).options["scraper_block"]["state"] == "removed"
    # still sending (its 403s are in the log): the rule stays and last_seen moves
    with session_scope() as db:
        h = db.get(Host, hid)
        h.options = {**h.options, "scraper_block": {"auto": True, "state": "applied", "user_agents": [BOT_UA], "at": old, "last_seen": old}}
    for line in attack_lines(rng, 50, 50, status=403):
        _, info = shield.parse_web_line(line, NOW)
        botnet.observe(hid, info)
    _check(hid, AUTO)
    assert not spawned
    with session_scope() as db:
        assert db.get(Host, hid).options["scraper_block"]["last_seen"] == NOW.strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.mark.parametrize("before,after,broken", [("200", "403", True), ("503", "403", True), ("200", "503", True),
                                                 ("200", "200", False), ("503", "503", False), ("503", "200", False),
                                                 ("301", "302", False), ("skip", "skip", False), ("403", "403", False)])
def test_playbook_restores_when_an_ordinary_browser_is_refused(before, after, broken):
    script = pbs.render(pbs.PLAYBOOKS["web_scraper_block"], {}, {"user_agents": BOT_UA, "server": "apache"}, "t9")
    assert "NS_NORMAL_UA='Mozilla/5.0 (Windows NT 10.0; Win64; x64)" in script and 'normal_broken "$NB" "$NA"' in script
    fn = script[script.index("normal_broken() {"):script.index("\n}\n", script.index("normal_broken() {")) + 3]
    r = subprocess.run(["sh", "-c", fn + f'normal_broken "{before}" "{after}"'], capture_output=True)
    assert (r.returncode == 0) is broken
