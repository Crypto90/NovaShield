# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Search engine crawlers are never blocked - the genuine ones, known by the operator's address list, not by what they call themselves."""
import asyncio
import json
import time
from datetime import datetime, timedelta

import httpx
import pytest

from novashield import crawlers, netutil, shield
from novashield.db import session_scope
from novashield.models import AuditLog, Host, Setting, ThreatIP
from novashield.settings_store import DEFAULTS

NOW = datetime(2026, 12, 5, 12, 0, 0)
GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
GENUINE, GENUINE6, FAKE = "192.0.2.65", "2001:db8:66:1::9", "203.0.113.65"  # the lists of these tests hold documentation addresses
SETTINGS = {**DEFAULTS, "shield_mode": "protect", "shield_single_host_block_limit": 0}


def answer(*nets: str) -> str:
    return json.dumps({"creationTime": "2026-12-05T10:00:00", "prefixes": [{"ipv6Prefix" if ":" in n else "ipv4Prefix": n} for n in nets]})


def _forget():
    with session_scope() as db:
        db.query(Setting).filter(Setting.key == crawlers.KEY).delete()
        db.query(ThreatIP).filter(ThreatIP.ip.in_((GENUINE, FAKE, "2001:db8:66:1::"))).delete()


@pytest.fixture(autouse=True)
def lists(monkeypatch):
    """What the operators answer: {part of the URL: text or status}. The documentation networks count as public here."""
    monkeypatch.setattr(shield, "PRIVATE", [n for n in shield.PRIVATE if not any(n.overlaps(netutil.net_obj(x)) for x in ("192.0.2.0/24",) if n.version == 4)
                                            and str(n) != "2001:db8::/32"])
    said: dict[str, object] = {"google": answer("192.0.2.64/27", "2001:db8:66:1::/64")}

    def reply(request: httpx.Request) -> httpx.Response:
        what = next((v for k, v in said.items() if k in request.url.host), 503)
        return what if isinstance(what, httpx.Response) else httpx.Response(what) if isinstance(what, int) else httpx.Response(200, text=what)
    real = netutil.Client

    async def anywhere(request):  # no name is looked up in a test
        return None
    monkeypatch.setattr(netutil, "guard_request", anywhere)
    monkeypatch.setattr(netutil, "Client", lambda **kw: real(transport=httpx.MockTransport(reply), **kw))
    _forget()
    yield said
    _forget()


def refresh():
    asyncio.run(asyncio.wait_for(crawlers.refresh(), 20))


def known() -> dict[str, int]:
    with session_scope() as db:
        return {x["name"]: x["networks"] for x in crawlers.status(db)}


def web(ip: str, n: int, status: int = 404, path: str = "/old/{i}", ua: str = GOOGLEBOT, every: float = 1.0) -> list[str]:
    return [f'{ip} - - [{NOW - timedelta(seconds=285 - i * every):%d/%b/%Y:%H:%M:%S} +0000] "GET {path.format(i=i)} HTTP/1.1" {status} 1 "-" "{ua}"' for i in range(n)]


def report(lines: list[str], settings=SETTINGS) -> dict[str, ThreatIP]:
    """A web server reports these lines: {address: (status, note, kinds)} afterwards."""
    events, _, _ = shield.parse_log_batch([], lines, "+0000", NOW, 0, 0)
    with session_scope() as db:
        host = db.query(Host).filter(Host.name == "crawled").first() or Host(name="crawled", address="198.18.7.7")
        db.add(host)
        db.flush()
        res = shield.ingest(db, host, events, settings, NOW)
        shield.evaluate(db, settings, res.touched, NOW)
        return {t.ip: (t.status, t.note, t.kinds) for t in db.query(ThreatIP).filter(ThreatIP.ip.in_((GENUINE, FAKE, "2001:db8:66:1::")))}


@pytest.mark.parametrize("lines", [
    lambda ip: web(ip, 100), lambda ip: web(ip, 1600, 200, every=0.17), lambda ip: web(ip, 5, 200, "/p?id=1%27%20union%20select%201,2,{i}")], ids=["404", "flood", "injection"])
def test_a_genuine_crawler_is_listed_but_not_blocked_and_a_fake_one_is(lines):
    refresh()
    got = report(lines(GENUINE) + lines(FAKE))
    assert got[GENUINE][0] == "observed" and got[GENUINE][1] == "protected" and got[GENUINE][2]  # what it did is still shown
    assert got[FAKE][0] == "blocked"


def test_a_genuine_crawler_on_ipv6(lists):
    refresh()
    assert report(web(GENUINE6, 100))["2001:db8:66:1::"][0] == "observed"


def test_without_a_list_the_name_alone_does_not_help(lists):
    lists.clear()  # no internet access: every download fails
    refresh()
    assert known()["Google"] == 0 and report(web(GENUINE, 100))[GENUINE][0] == "blocked"


def test_switched_off_it_is_blocked_like_everybody():
    refresh()
    assert report(web(GENUINE, 100), {**SETTINGS, "shield_protect_search_engines": False})[GENUINE][0] == "blocked"


def test_an_ai_crawler_is_still_blocked():
    refresh()
    assert report(web(FAKE, 10, 200, ua="Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)"))[FAKE][0] == "blocked"
    # Google's user-triggered fetchers send what any customer of its cloud wants, DuckAssistBot is an AI crawler: their lists are not used
    assert not any(word in url for url in crawlers.SOURCES.values() for word in ("special", "user-triggered", "duckassist"))


def test_googles_ai_crawler_shares_the_addresses_of_googlebot():
    """Blocking it by address would take the site out of the search: it is listed, and robots.txt is the way to refuse it."""
    refresh()
    status, note, kinds = report(web(GENUINE, 10, 200, ua="Mozilla/5.0 (compatible; Google-CloudVertexBot; +https://cloud.google.com/)"))[GENUINE]
    assert (status, note, kinds) == ("observed", "protected", {"web_ai_crawler": 10})


@pytest.mark.parametrize("bad", [503, "<html>moved</html>", "[]", "{}", answer(), answer("0.0.0.0/0", "10.0.0.0/24", "x"), answer(*["192.0.2.1/32"] * 2001),
                                 httpx.Response(302, headers={"Location": "http://developers.google.com/list.json"})],
                         ids=["error", "html", "list", "empty", "no-nets", "only-bad-nets", "too-many", "http"])
def test_an_answer_that_makes_no_sense_keeps_the_previous_list(lists, bad):
    refresh()
    lists["google"] = bad
    refresh()
    assert known() == {"Google": 2, "Bing": 0, "Apple": 0, "DuckDuckGo": 0}


def test_entries_that_would_exempt_strangers_are_left_out(lists):
    assert crawlers.parse(answer("192.0.2.64/27", "192.0.0.0/8", "10.1.0.0/24", "::/0", "192.0.2.64/27")) == ["192.0.2.64/27"]


def test_a_list_that_was_not_renewed_lapses():
    refresh()
    with session_scope() as db:
        old = db.get(Setting, crawlers.KEY)
        old.value = {k: {**v, "at": int(time.time()) - crawlers.MAX_AGE_S - 1} for k, v in old.value.items()}
    assert known()["Google"] == 0 and report(web(GENUINE, 100))[GENUINE][0] == "blocked"


def test_blocks_from_before_are_lifted_and_a_feed_does_not_reach_crawlers():
    with session_scope() as db:
        until = datetime.now() + timedelta(days=9)
        db.add_all([ThreatIP(ip=GENUINE, status="blocked", source="logs", blocked_until=until), ThreatIP(ip=FAKE, status="blocked", source="logs", blocked_until=until)])
    refresh()
    with session_scope() as db:
        wide, theirs = [netutil.net_obj("192.0.2.0/24")], netutil.net_obj("192.0.2.64/27")  # e.g. a country block

        def reached(settings) -> bool:
            return any(netutil.net_obj(n).overlaps(theirs) for n in shield.desired_sets(db, settings, listed=wide)["block4"])
        assert reached({**SETTINGS, "shield_protect_search_engines": False}) and not reached(SETTINGS)
        assert GENUINE in shield.release_crawlers(db, SETTINGS, force=True)
        assert db.query(ThreatIP).filter(ThreatIP.ip == FAKE).one().status == "blocked"
        assert db.query(AuditLog).filter(AuditLog.action == "shield.unblock_crawler").count() >= 1
        assert shield.protected_reason(GENUINE, shield.protected_entries(db, SETTINGS)) == "search engine crawler (Google)"


def test_the_published_formats_are_read():
    """One entry of each list as the operators had them in December 2026."""
    assert crawlers.parse('{"creationTime": "2026-12-30T15:56:00.000000", "prefixes": [{"ipv6Prefix": "2001:4860:4801:10::/64"}, {"ipv4Prefix": "192.178.4.0/27"}]}') == [
        "192.178.4.0/27", "2001:4860:4801:10::/64"]
    assert crawlers.parse(answer("157.55.39.0/24", "17.241.208.160/27", "104.43.54.127/32")) == ["104.43.54.127/32", "157.55.39.0/24", "17.241.208.160/27"]


def test_the_visitor_check_says_whether_search_engines_are_exempt():
    """The hint in the list of playbooks is about the same lists as the script."""
    from novashield.api.host_routes import list_playbooks

    with session_scope() as db:
        host = Host(name="hint", address="198.51.100.77")
        db.add(host)
        db.flush()
        hid = host.id

    def missing() -> bool:
        with session_scope() as db:
            pb = next(p for p in list_playbooks(hid, None, db) if p["id"] == "visitor_check")
            return any("search engines" in n for n in pb["notes"])
    try:
        assert missing()
        refresh()
        assert not missing()
    finally:
        with session_scope() as db:
            db.delete(db.get(Host, hid))
