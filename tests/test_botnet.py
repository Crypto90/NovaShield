# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Distributed scrapers: one browser signature from tens of thousands of addresses, a request or two each."""
import random
from datetime import date, datetime, timedelta

import pytest

from novashield import botnet, shield
from novashield.db import session_scope
from novashield.models import Host, Monitor, WebTrafficHour
from novashield.remediation import playbooks as pbs

NOW = datetime(2026, 12, 18, 12, 0, 0)
BOT_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36"
BOT_UA_2 = BOT_UA.replace("146.0", "145.0")
BROWSERS = [  # current browsers of December 2026, weighted roughly like a real site's visitors
    ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36", 35),
    ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36", 10),
    ("Mozilla/5.0 (iPhone; CPU iPhone OS 19_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.1 Mobile/15E148 Safari/604.1", 18),
    ("Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36", 17),
    ("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0", 8),
    ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0", 7),
    ("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", 3),
    ("Mozilla/5.0 (X11; Linux x86_64; rv:162.0) Gecko/20100101 Firefox/162.0", 2),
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
    assert botnet.browser_age(BROWSERS[4][0], NOW.date())[:2] == ("Firefox", 162)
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
CURRENT_UA = BROWSERS[0][0]  # Chrome 159 on Windows: what real visitors use in December 2026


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


def _job(hid, uas, actor="alice", status="success", **params):
    """A run of the playbook."""
    with session_scope() as db:
        j = Job(host_id=hid, playbook="web_scraper_block", status=status, triggered_by=actor,
                params={"action": "install", "user_agents": "\n".join(uas), "cookie": "phpbb3_", "require_no_referer": True, **params})
        db.add(j)
        db.flush()
        return j.id


def _ends(job_id, status):
    with session_scope() as db:
        db.get(Job, job_id).status = status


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
    assert _check(hid, SETTINGS)["level"] == "crit" and not spawned  # setting off
    with session_scope() as db:
        host = db.get(Host, hid)
        warn = {"level": "warn", "family": "x", "user_agents": [BOT_UA], "ips": 2000, "share": 0.5, "total": 5000,
                "minutes": 10, "signals": ["about 1.0 requests per address"], "top_networks": [], "top_paths": [],
                "per_hour": 1, "baseline": None, "e503": 0}
        host.alarm_state = {}
        botnet._apply(db, host, warn, NOW, AUTO)  # warning only
        assert host.alarm_state["web_botnet"]["level"] == "warn"
    assert not spawned and not started


def test_a_new_installation_blocks_scrapers_in_protect_mode_only(jobs):
    from novashield.settings_store import DEFAULTS

    started, spawned, _ = jobs
    assert (DEFAULTS["shield_botnet_auto_block"], DEFAULTS["shield_botnet_auto_block_hours"]) == (True, 1)
    host = Host(id=1, name="forum", kind="linux", address="192.0.2.5", options={})
    for mode in ("monitor", "off"):
        assert f"in {mode} mode" in botnet.auto_block_refusal(host, [BOT_UA], {**DEFAULTS, "shield_mode": mode}, NOW)
    protect = {**DEFAULTS, "shield_mode": "protect"}
    assert botnet.auto_block_refusal(host, [BOT_UA], protect, NOW) == ""
    host.options = {"scraper_block": {"auto": True, "at": "2026-12-18T02:00:00Z", "state": "applied"}}
    at = datetime(2026, 12, 18, 2)
    assert "at most once" in botnet.auto_block_refusal(host, [BOT_UA], protect, at + timedelta(minutes=59))
    assert botnet.auto_block_refusal(host, [BOT_UA], protect, at + timedelta(minutes=61)) == ""  # the scraper came back as another browser
    hid = _attacked_host("auto-monitor", random.Random(17))
    assert _check(hid, {**AUTO, "shield_mode": "monitor"})["level"] == "crit" and not spawned and not started  # the alarm comes all the same
    with session_scope() as db:
        assert "Not blocked automatically: the Active Shield is in monitor mode" in db.get(Host, hid).alarm_state["web_botnet"]["auto_note"]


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
    _job(hid, [BOT_UA], actor=botnet.AUTO_ACTOR)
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
    _job(hid, [BOT_UA], actor=botnet.AUTO_ACTOR)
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
    _job(hid, [BOT_UA], actor=botnet.AUTO_ACTOR)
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


# --------------------------------------------------------------------------- a scraper that changes, one rule per server

QUICK = {**AUTO, "shield_botnet_min_ips": 100, "shield_botnet_min_requests": 100}
ANDROID = BROWSERS[3][0]  # what every phone with Chrome sends
UA_B, UA_C = BOT_UA.replace("146.0", "140.0"), BOT_UA.replace("146.0", "139.0")


def _host(name, uas=(), **block):
    """A server whose rule names these User-Agents; block: what NovaShield remembers of its automatic block."""
    with session_scope() as db:
        h = Host(name=name, address="192.0.2.93", options={"scraper_block": {"auto": True, "state": "applied", **block}} if block else {})
        db.add(h)
        db.flush()
        hid = h.id
    if uas:
        _job(hid, uas)
    botnet.forget(hid)
    return hid


def _feed(hid, at, *lines):
    """These lines (written around NOW), sent around `at` instead."""
    for line in (x for part in lines for x in part):
        _, info = shield.parse_web_line(line, NOW)
        botnet.observe(hid, {**info, "ts": info["ts"] + (at - NOW)})


def _bot(ua, n=400, status=200):
    return attack_lines(random.Random(n), n, n, uas=(ua,), status=status)


def _alarm(hid):
    with session_scope() as db:
        h = db.get(Host, hid)
        return dict((h.alarm_state or {}).get("web_botnet") or {}), dict((h.options or {}).get("scraper_block") or {})


def _finish(spawned):
    while spawned:
        asyncio.run(spawned.pop())


def _drop(spawned):
    while spawned:
        spawned.pop().close()


def test_what_the_rule_turns_away_is_no_traffic_any_more(jobs):
    """The alarm ends when the web server refuses the scraper, and the next signature is a new alarm that adds to the rule."""
    started, spawned, sent = jobs
    hid = _host("turned")
    _feed(hid, NOW, _bot(BOT_UA))
    assert _check(hid, QUICK)["level"] == "crit"
    _finish(spawned)
    _check(hid, QUICK, NOW + timedelta(minutes=1))
    later = NOW + timedelta(minutes=30)
    _feed(hid, later, _bot(BOT_UA, status=403), normal_lines(random.Random(20), visitors=30))
    assert _check(hid, QUICK, later) is None and _alarm(hid)[0] == {}
    assert sent[-1][0][2].startswith("Recovered") and "still tries: the web server turns it away" in sent[-1][0][3]
    # NovaShield starts again: the refused requests are known as such from the first line on
    botnet.forget(hid)
    _feed(hid, later, _bot(BOT_UA, status=403))
    assert _check(hid, QUICK, later) is None
    # a day later the bot comes with another User-Agent, among as many refused requests of the first
    later = NOW + timedelta(hours=30)
    _feed(hid, later, _bot(BOT_UA, status=403), _bot(UA_B))
    assert _check(hid, QUICK, later)["user_agents"] == [UA_B]
    _finish(spawned)
    assert started[-1][2]["user_agents"].splitlines() == [BOT_UA, UA_B]
    assert _alarm(hid)[1]["user_agents"] == [BOT_UA, UA_B] and BOT_UA in sent[-1][0][3] and UA_B in sent[-1][0][3]


def _det(*uas, **kw):
    return {"level": "crit", "family": botnet.family(uas[0]), "user_agents": list(uas), "ips": 6000, "share": 0.9, "total": 8000, "minutes": 10,
            "signals": ["a", "b"], "top_networks": [], "top_paths": [("/viewtopic.php", 9)], "per_hour": 1, "baseline": None, "e503": 0, "spared": "", **kw}


def _judge(hid, det, at, settings=QUICK):
    with session_scope() as db:
        botnet._apply(db, db.get(Host, hid), det, at, settings)


def test_a_running_alarm_tells_and_blocks_another_user_agent(jobs):
    started, spawned, sent = jobs
    hid = _host("switch")
    _judge(hid, _det(BOT_UA), NOW)
    _finish(spawned)
    sent.clear()
    at = lambda minutes: NOW + timedelta(minutes=minutes)
    _judge(hid, _det(BOT_UA), at(5))
    assert _alarm(hid)[0]["auto_note"].startswith("Blocked automatically")  # what came before the rule is still in the window
    for m in range(10, 60, 10):
        _judge(hid, _det(UA_B), at(m))
    assert not sent and "Blocked" not in _alarm(hid)[0]["auto_note"]
    for m in range(60, 300, 10):
        _judge(hid, _det(UA_B), at(m))
    assert [a[2] for a, _ in sent] == ["The scraper on switch goes on with another User-Agent"]
    assert "Not blocked automatically: it was already blocked automatically at" in sent[0][0][3]
    assert sent[0][1]["actions"][0]["params"]["user_agents"] == [UA_B]
    # one that changes all the time is told less and less often
    for i in range(6 * 18):
        _judge(hid, _det(UA_B.replace("140.0", f"{100 + i % 40}.0")), at(300 + 10 * i))
    assert len(sent) == 3  # after 1, 4 and 16 hours
    # a day after the first block the next one is allowed: without a new alarm, and the first User-Agent stays in the rule
    assert not spawned
    _judge(hid, _det(UA_B), at(24 * 60 + 5))
    _finish(spawned)
    assert started[-1][2]["user_agents"].splitlines() == [UA_B, BOT_UA] and _alarm(hid)[0]["auto_note"].startswith("Blocked automatically")
    _judge(hid, _det(UA_B), at(24 * 60 + 10))
    assert not spawned and "blocked automatically on switch" in sent[-1][0][2]


def test_an_alarm_of_an_earlier_version_is_not_told_again(jobs):
    _, spawned, sent = jobs
    hid = _host("before")
    with session_scope() as db:
        db.get(Host, hid).alarm_state = {"web_botnet": {"level": "crit", "title": "Distributed scraper", "since": "2026-12-18T09:00:00Z", "user_agents": [BOT_UA],
                                                        "auto_note": ""}}
    for hours in range(0, 48, 2):
        _judge(hid, _det(BOT_UA), NOW + timedelta(hours=hours), SETTINGS)
    assert not sent
    _judge(hid, _det(UA_B), NOW + timedelta(hours=48), SETTINGS)
    assert len(sent) == 1


def test_automatic_blocking_that_is_switched_on_during_an_alarm(jobs):
    started, spawned, _ = jobs
    hid = _host("lateron")
    _judge(hid, _det(BOT_UA), NOW, SETTINGS)
    assert not spawned
    _judge(hid, _det(BOT_UA), NOW + timedelta(minutes=1))
    _finish(spawned)
    assert started[-1][2]["user_agents"] == BOT_UA


def test_a_failed_attempt_is_said_and_repeated_a_day_later(jobs, monkeypatch):
    started, spawned, sent = jobs
    hid = _host("fails", [UA_C], user_agents=[UA_C], at="2026-12-10T12:00:00Z", last_seen="2026-12-18T12:00:00Z")

    def refuse(*a):
        raise pbs.PlaybookError("no way")

    with monkeypatch.context() as m:
        m.setattr(runner, "start_job", refuse)
        _judge(hid, _det(BOT_UA), NOW)
        _finish(spawned)
    assert "did not apply" in sent[-1][0][2]
    assert _alarm(hid)[1]["state"] == "applied" and _alarm(hid)[1]["user_agents"] == [UA_C]  # the rule from before is still there, and expires
    _judge(hid, _det(BOT_UA), NOW + timedelta(minutes=1))
    assert not spawned and "the attempt at 2026-12-18T12:00:00Z UTC failed" in _alarm(hid)[0]["auto_note"]
    _judge(hid, _det(BOT_UA), NOW + timedelta(hours=1), {**QUICK, "shield_botnet_auto_block_hours": 0})  # "no limit" is no loop
    assert len(spawned) == 1
    _drop(spawned)


def test_what_a_person_takes_out_of_the_rule_is_not_put_back(jobs):
    started, spawned, sent = jobs
    hid = _host("undone")
    _judge(hid, _det(BOT_UA), NOW)
    _finish(spawned)
    asyncio.run(actions._execute("unblock_scraper", {"host_id": hid}, "alice"))
    _finish(spawned)
    assert started[-1][1:] == ("web_scraper_block", {"action": "remove"}, "alice")
    _judge(hid, _det(BOT_UA), NOW + timedelta(days=2))
    assert not spawned and "alice has taken it out of the rule" in _alarm(hid)[0]["auto_note"]
    # the next alarm names it together with another version: only that one is blocked, and both messages say so
    _judge(hid, _det(BOT_UA, UA_B, shares={BOT_UA: 0.7, UA_B: 0.2}), NOW + timedelta(days=2, minutes=10))
    note = _alarm(hid)[0]["auto_note"]
    assert note.startswith("Blocked automatically") and note.endswith(f"Not with it: alice has taken it out of the rule on the server: {BOT_UA}.")
    _finish(spawned)
    assert started[-1][2]["user_agents"] == UA_B and _alarm(hid)[1]["user_agents"] == [UA_B]
    assert "send at least 20% of the signature's requests" in sent[-1][0][3] and BOT_UA not in sent[-1][0][3]
    _judge(hid, _det(BOT_UA, UA_B, shares={BOT_UA: 0.7, UA_B: 0.2}), NOW + timedelta(days=2, minutes=11))
    assert not spawned and _alarm(hid)[0]["auto_note"] == note  # the requests from before the rule
    # rules written since then (an allowlist that changed) make no difference
    for _ in range(12):
        _job(hid, [UA_B])
    _judge(hid, _det(BOT_UA), NOW + timedelta(days=9))
    assert not spawned and "alice has taken it out of the rule" in _alarm(hid)[0]["auto_note"]
    # until somebody puts it back
    _job(hid, [UA_B, BOT_UA], actor="bob")
    _job(hid, [UA_B], actor=botnet.AUTO_ACTOR)
    _judge(hid, _det(BOT_UA), NOW + timedelta(days=9, minutes=1))
    assert len(spawned) == 1
    _drop(spawned)


def test_a_block_adds_to_the_rule_of_the_server(jobs):
    started, _, _ = jobs
    press = lambda hid, *uas, cookie="phpbb3_": asyncio.run(actions._execute("block_scraper", {"host_id": hid, "user_agents": list(uas), "cookie": cookie}, "bob"))
    hid = _host("adds", [BOT_UA])
    assert "started" in press(hid, UA_B) and started[-1][2] == {"action": "install", "user_agents": f"{BOT_UA}\n{UA_B}", "cookie": "phpbb3_", "require_no_referer": True}
    assert "names these User-Agents already" in press(hid, UA_B)
    assert "another cookie (phpbb3_, not PHPSESSID)" in press(hid, UA_C, cookie="PHPSESSID")
    assert "started" in press(hid, UA_C, cookie="") and started[-1][2]["cookie"] == "phpbb3_"  # signed-in visitors keep passing
    assert "with a Referer" in press(_strict(), UA_B)
    # automatic ones that nobody sends any more make room, what a person added stays
    old = [BOT_UA.replace("146.0", f"{v}.0") for v in range(100, 109)]
    hid = _host("full", [UA_C, *old], user_agents=old)
    press(hid, BOT_UA, UA_B)
    assert started[-1][2]["user_agents"].splitlines() == [UA_C, BOT_UA, UA_B, *old[:7]]
    # as long as they all still come, one would only be swapped for another
    hid = _host("busy", old + [UA_C], user_agents=old)
    _feed(hid, NOW, *(_bot(ua, n=5, status=403) for ua in old))
    assert "the rule on the server is full" in press(hid, BOT_UA)
    # a button of an earlier version that names what visitors send
    major = botnet.expected_major("Chrome", date.today())
    now = CURRENT_UA.replace("159.0", f"{major}.0")
    assert press(_host("visitors"), now).startswith(f"refused: Chrome {major} is a current browser version")
    press(_host("mixed"), now, BOT_UA)
    assert started[-1][2]["user_agents"] == BOT_UA


def test_two_blocks_one_after_the_other(jobs):
    """The jobs of a server run one after the other, and each one replaces the rule: the second starts from what the first will write."""
    started, spawned, _ = jobs
    press = lambda hid, ua: asyncio.run(actions._execute("block_scraper", {"host_id": hid, "user_agents": [ua], "cookie": "phpbb3_"}, "bob"))
    for status in ("queued", "running"):
        hid = _host(f"two-{status}", [UA_C], user_agents=[UA_C])
        first = _job(hid, [UA_C, BOT_UA], status=status, actor="bob")
        assert "started" in press(hid, UA_B) and started[-1][2]["user_agents"].splitlines() == [BOT_UA, UA_B, UA_C]
        asyncio.run(actions._execute("unblock_scraper", {"host_id": hid}, "alice"))  # nor does Undo lose any of them
        _finish(spawned)
        assert started[-1][2]["user_agents"].splitlines() == [BOT_UA, UA_B]
        _ends(first, "success")
    # one that failed has written nothing
    hid = _host("two-failed", [UA_C])
    _job(hid, [UA_C, BOT_UA], status="failed")
    press(hid, UA_B)
    assert started[-1][2]["user_agents"].splitlines() == [UA_C, UA_B]


def _strict():
    hid = _host("strict")
    _job(hid, [BOT_UA], require_no_referer=False)
    return hid


def test_expiry_takes_away_only_what_was_blocked_automatically(jobs):
    started, spawned, sent = jobs
    old = (NOW - timedelta(days=8)).strftime("%Y-%m-%dT%H:%M:%SZ")
    gone = {"user_agents": [BOT_UA], "at": old, "last_seen": old}
    # somebody has written a rule of their own since: it stays, nothing is done
    hid = _host("own", [UA_B], **gone)
    _feed(hid, NOW, normal_lines(random.Random(21), visitors=20))
    _check(hid, QUICK)
    assert not spawned and _alarm(hid)[1]["state"] == "by hand"
    # both in one rule: the automatic part goes
    hid = _host("both", [UA_B, BOT_UA], **gone)
    _feed(hid, NOW, normal_lines(random.Random(21), visitors=20))
    _check(hid, QUICK)
    _finish(spawned)
    assert started[-1][2]["user_agents"] == UA_B and started[-1][2]["action"] == "install"
    assert "Scraper rule on both removed" in sent[-1][0][2] and "still refused" in sent[-1][0][3] and UA_B in sent[-1][0][3]
    # the same rule once more, but a person runs the playbook with it now
    hid = _host("taken", [BOT_UA], **gone)
    asyncio.run(botnet.by_hand(hid, _job(hid, [BOT_UA])))
    _check(hid, QUICK)
    assert not spawned
    assert "somebody has changed" in asyncio.run(actions._execute("unblock_scraper", {"host_id": hid}, "alice")) and not spawned


@pytest.mark.parametrize("status", ["success", "failed"])
def test_the_playbook_page_makes_the_rule_a_persons_own_when_it_has_worked(jobs, monkeypatch, status):
    from types import SimpleNamespace

    from novashield.api import host_routes

    started, spawned, _ = jobs
    old = (NOW - timedelta(days=8)).strftime("%Y-%m-%dT%H:%M:%SZ")
    hid = _host(f"page-{status}", [BOT_UA], user_agents=[BOT_UA], at=old, last_seen=old)
    body = host_routes.JobIn(host_id=hid, playbook="web_scraper_block", params={"user_agents": BOT_UA})
    with monkeypatch.context() as m:
        m.setattr(runner, "start_job", lambda host_id, playbook, params, actor: _job(host_id, [BOT_UA], status="running"))
        m.setattr(botnet, "JOB_WAIT_S", 0.02)
        jid = asyncio.run(host_routes.create_job(body, SimpleNamespace(username="alice", has=lambda role: True)))["id"]
        assert _alarm(hid)[1]["state"] == "applied"  # it has only been started

        async def later():  # it waits behind other jobs of the server
            waiting = asyncio.create_task(spawned.pop())
            await asyncio.sleep(0.1)
            _ends(jid, status)
            await waiting
        asyncio.run(later())
    assert _alarm(hid)[1]["state"] == ("by hand" if status == "success" else "applied")
    _feed(hid, NOW, normal_lines(random.Random(21), visitors=20))
    _check(hid, QUICK)
    assert len(spawned) == (0 if status == "success" else 1)  # what is still automatic expires
    _drop(spawned)


def test_an_expiry_that_fails_is_tried_once_a_day(jobs):
    _, spawned, _ = jobs
    old = (NOW - timedelta(days=8)).strftime("%Y-%m-%dT%H:%M:%SZ")
    hid = _host("stuck", [BOT_UA], user_agents=[BOT_UA], at=old, last_seen=old)
    _feed(hid, NOW, normal_lines(random.Random(22), visitors=20))
    for minutes in (0, 1, 60, 12 * 60):
        _check(hid, QUICK, NOW + timedelta(minutes=minutes))
        with session_scope() as db:
            botnet._set_block(db.get(Host, hid), state="applied")  # the job has failed
    assert len(spawned) == 1
    _check(hid, QUICK, NOW + timedelta(hours=25))
    assert len(spawned) == 2
    _drop(spawned)


# --------------------------------------------------------------------------- ordinary visitors


def _visits(rng, ua, n, path, each=1, referer=0.0):
    out = []
    for i in range(n):
        ref = "https://www.example.org/" if rng.random() < referer else "-"
        out += [_line(f"2001:db8:{i:x}::1", _ts(rng), path.format(rng.randrange(99)), ua, ref) for _ in range(each)]
    return out


@pytest.mark.parametrize("ua,path,each,said", [
    ("ShopApp/4.2.1 (Android 15) okhttp/4.12.0", "/api/items/{}", 2, "an app, a feed reader, the preview of a messenger"),
    (ANDROID, "/news/today", 1, "Chrome 159 is a current browser version")])
def test_apps_and_shared_links_are_no_critical_alarm_and_no_block_is_offered(jobs, ua, path, each, said):
    """Many addresses, a request or two each, no Referer: an app's requests, or a link in a messenger with the images on a CDN."""
    _, spawned, sent = jobs
    rng = random.Random(23)
    hid = _host(f"visits{each}")
    _feed(hid, NOW, _visits(rng, ua, 1500, path, each, referer=0.05), normal_lines(rng, visitors=120))
    det = _check(hid, AUTO)
    assert det["level"] == "warn" and det["user_agents"] == [ua] and len(det["signals"]) >= 2 and not spawned
    (_, severity, title, text), kw = sent[-1]
    assert severity == "high" and title.startswith("Possible distributed scraper") and kw["actions"] is None
    assert "No block is offered" in text and said in text and "SetEnvIfExpr" not in text
    assert ("name it yourself in the playbook" in text) is not (ua == ANDROID) and ("NovaShield writes no such rule" in text) is (ua == ANDROID)
    assert _alarm(hid)[0]["user_agents"] == []  # nor is the playbook's form filled in with it


def test_only_outdated_versions_are_named_and_the_text_says_how_much_that_is(jobs):
    _, _, sent = jobs
    rng = random.Random(24)
    windows = CURRENT_UA.replace("159.0", "146.0")
    hid = _host("sameplatform")
    _feed(hid, NOW, attack_lines(rng, 1500, 1300, uas=(windows,)), normal_lines(rng, visitors=60, mix=[(CURRENT_UA, 1)]), normal_lines(rng, visitors=60))
    det = _check(hid, SETTINGS)
    assert det["level"] == "crit" and det["user_agents"] == [windows] and 0.6 < det["covers"] < 0.9
    assert sent[-1][1]["actions"][0]["params"]["user_agents"] == [windows] and CURRENT_UA not in sent[-1][0][3]
    assert "its other versions still get through" in sent[-1][0][3] and "still uses exactly such an old version" in sent[-1][0][3]
    # one that spreads over many versions: as many as a rule takes, and no promise
    many = [CURRENT_UA.replace("159.0", f"{v}.0") for v in range(118, 143)]
    det = _detect(attack_lines(rng, 5000, 4000, uas=many))
    assert det["level"] == "crit" and len(det["user_agents"]) == 10 and set(det["user_agents"]) <= set(many) and 0.1 < det["covers"] < 0.5
    pbs.scraper_params({"user_agents": det["user_agents"]})


def test_versions_of_other_browsers_are_not_dated():
    """Samsung Internet, a WebView, Opera are built on some Chrome and current all the same; Debian ships Firefox ESR."""
    day = NOW.date()
    for ua in ("Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/28.0 Chrome/130.0.0.0 Mobile Safari/537.36",
               "Mozilla/5.0 (Linux; Android 14; SM-S911B Build/UP1A.231005.007; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/130.0.6723.58 Mobile Safari/537.36",
               "Mozilla/5.0 (Linux; Android 10; K; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/146.0.0.0 Mobile Safari/537.36",
               CURRENT_UA.replace("159.0", "130.0") + " OPR/115.0.0.0", "WhatsApp/2.24.20.89 A", BROWSERS[6][0]):
        assert botnet.browser_age(ua, day) is None and botnet.spared(ua, {}, day)
    assert "current browser version" in botnet.spared("Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", {}, day)
    assert botnet.spared(BOT_UA, {}, day) == botnet.spared("Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0", {}, day) == ""
    # the releases of the last years: at most one off
    for name, major, on in (("Chrome", 138, (2025, 6, 24)), ("Chrome", 152, (2026, 8, 25)), ("Chrome", 159, (2026, 12, 8)), ("Chrome", 161, (2027, 1, 19)),
                            ("Firefox", 145, (2025, 11, 11)), ("Firefox", 155, (2026, 9, 1)), ("Firefox", 162, (2026, 12, 8)), ("Firefox", 164, (2027, 1, 26))):
        assert abs(botnet.expected_major(name, datetime(*on).date()) - major) <= 1, (name, major)


@pytest.mark.parametrize("behind", [0, 2, 3, 11, "esr", "WhatsApp/2.2587.9 W", "ShopApp/4.2.1 (Android 15) okhttp/4.12.0"])
def test_the_alarm_names_the_playbook_only_where_it_takes_the_user_agent(behind):
    today = date.today()
    ua = (CURRENT_UA.replace("159.0", f"{botnet.expected_major('Chrome', today) - behind}.0") if isinstance(behind, int) else
          BROWSERS[4][0].replace("162", "140") if behind == "esr" else behind)
    t = botnet.Traffic(0)
    shield.parse_log_batch([], _visits(random.Random(26), ua, 1500, "/news/today"), "+0000", NOW, 0, 0, traffic=t.add)
    text = botnet.describe(botnet.analyse(t.window(NOW, 10), SETTINGS, today, None, 10), "web")
    try:
        pbs.render(pbs.PLAYBOOKS["web_scraper_block"], {}, {"user_agents": ua}, "t9")
        taken = True
    except pbs.PlaybookError:
        taken = False
    assert taken is (behind in (3, 11) or behind == "ShopApp/4.2.1 (Android 15) okhttp/4.12.0")
    assert "No block is offered" in text and ("name it yourself in the playbook" in text) is taken and ("NovaShield writes no such rule" in text) is not taken


def test_a_rule_that_names_a_current_version_already_can_still_be_written(jobs):
    """Rules from before 0.6.4 may: the allowlist, another block and the expiry write them again."""
    started, spawned, sent = jobs
    now = CURRENT_UA.replace("159.0", f"{botnet.expected_major('Chrome', date.today())}.0")
    esr = BROWSERS[4][0].replace("162", "140")
    old = (NOW - timedelta(days=9)).strftime("%Y-%m-%dT%H:%M:%SZ")
    hid = _host("earlier", [now, esr, BOT_UA], user_agents=[BOT_UA], at=old, last_seen=old)

    def rendered():
        host_id, playbook, params, _ = started[-1]
        with session_scope() as db:
            info = runner.host_info(db, db.get(Host, host_id), playbook)
        return pbs.render(pbs.PLAYBOOKS[playbook], {**info, "scraper_rule": before}, params, "t9")

    with session_scope() as db:
        before = botnet.installed_rule(db, hid)
    assert now in pbs.render(pbs.PLAYBOOKS["web_scraper_block"], {"scraper_rule": before}, before, "t9")  # as after a change of the allowlist
    assert "started" in asyncio.run(actions._execute("block_scraper", {"host_id": hid, "user_agents": [UA_B], "cookie": "phpbb3_"}, "bob"))
    assert UA_B in rendered() and now in rendered()
    _feed(hid, NOW, normal_lines(random.Random(27), visitors=20))
    _check(hid, QUICK)
    _finish(spawned)
    assert BOT_UA not in rendered() and esr in rendered() and "removed" in sent[-1][0][2]
    with pytest.raises(pbs.PlaybookError, match="current browser version"):  # one more is refused as before
        pbs.render(pbs.PLAYBOOKS["web_scraper_block"], {"scraper_rule": before}, {**before, "user_agents": f"{esr}\n{now.replace('Windows NT 10.0; Win64; x64', 'X11; Linux x86_64')}"}, "t9")


def test_the_playbook_says_what_it_replaces_and_whom_it_hits():
    pb = pbs.PLAYBOOKS["web_scraper_block"]
    now = CURRENT_UA.replace("159.0", f"{botnet.expected_major('Chrome', date.today()) - 1}.0")
    with pytest.raises(pbs.PlaybookError, match="current browser version"):
        pbs.render(pb, {}, {"user_agents": f"{BOT_UA}\n{now}"}, "t9")
    info = {"scraper": {"user_agents": [UA_B], "cookie": "phpbb3_"}, "scraper_rule": {"user_agents": BOT_UA, "cookie": "", "require_no_referer": True, "server": "nginx"}}
    form = {p["name"]: p["default"] for p in pb.meta(info)["params"]}
    assert form["user_agents"] == f"{BOT_UA}\n{UA_B}" and form["cookie"] == "phpbb3_" and form["server"] == "nginx"
    assert "still to be turned away" in pb.meta(info)["notes"][0]
    assert pb.notes_for(info, {"user_agents": UA_B}) == [f"This server has a scraper rule already. The new one replaces it: these get through again: {BOT_UA}"]
    assert "an app, a feed reader" in pb.notes_for(info, {"user_agents": f"{BOT_UA}\nShopApp/4.2.1 (Android 15) okhttp/4.12.0"})[-1]
    assert pb.notes_for({"scraper": {}, "scraper_rule": {}}, {"user_agents": BOT_UA}) == []
