# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Distributed scrapers: one bot spread over thousands of addresses, each sending only a request or two.

Every other web detection counts per address, so a crawler that rents a residential/mobile botnet and sends
one or two requests from each of 300,000 addresses never crosses any of them - while its new PHP session per
request still takes the site down. This module looks at one server's web traffic as a whole:

* which browser signature (User-Agent, version numbers folded) sends what share of the requests, from how
  many distinct addresses, and how those requests look: no Referer, no CSS/JS/images (pages only), a session
  ID in the URL (the client keeps no cookies), a browser version far behind the current one, about one request
  per address;
* the request rate against the median of the same hour on the previous seven days.

A signature that carries most of the traffic from more than ``shield_botnet_min_ips`` addresses and looks like
that raises an alarm on the server with the evidence, the top networks and - for outdated browser versions - a
ready-made web server rule (playbook ``web_scraper_block``: User-Agent + no Referer + no application cookie -> 403).
Blocking the addresses in the firewall is no answer: there are too many and each one is gone after a request.

An app, a feed or a link shared in a messenger brings thousands of addresses with a request or two and no Referer as
well: without a sign that only a bot gives, the alarm stays a warning. For a User-Agent that real visitors may send (a
current browser, anything NovaShield cannot date) no block is offered (spared). An administrator can still name it in
the playbook, except for a version that is current: for that one NovaShield writes no rule at all.

A server has one rule file: what is added comes to what is there (extended_rule), and what the rule turns away is no
longer counted as traffic (Traffic.refused).

Nothing here scores or blocks addresses - the per-address Active Shield stays as it is.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import re
import statistics
import threading
import time
from array import array
from collections import Counter
from datetime import date, datetime, timedelta
from typing import Any

from .models import Host, utcnow
from .netutil import ip_obj

log = logging.getLogger("novashield.botnet")

BUCKET_S = 60  # one bucket per minute of log time
KEEP_MIN = 60  # minutes of buckets kept per server until check() knows how many the judged window needs
MAX_FAMILIES = 200  # browser signatures per bucket; beyond, the rarest makes room and only its totals are kept
MAX_MEMBERS = 50  # exact User-Agents and paths remembered per signature and bucket (the rarest are dropped beyond)
MAX_NETS = 512  # /16 networks per signature and bucket (the rarest are dropped beyond)
PACK_EVERY = 20000  # requests after which minutes that are over are packed again (late lines)
PACKED = 50  # signatures kept of a minute that is over ...
PACKED_ALL = 20000  # ... and at most this many of all minutes and servers together
CHECK_EVERY_S = 30  # the realtime stream judges a server at most this often

ASSET = re.compile(r"\.(css|js|mjs|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf|eot|map|mp4|webm)(\?|$)", re.I)
# the application appends its session to every link: the client did not keep the cookie (phpBB sid=, PHP, Java ...)
SESSION_IN_URL = re.compile(r"[?&;](sid|phpsessid|jsessionid|session_?id|s)=[0-9a-z]{16,}", re.I)
VERSION = re.compile(r"\d+(?:[._]\d+)*")
BROWSER = [  # (name, pattern, [(reference major, its release, days per major release from then on)])
    ("Chrome", re.compile(r"\b(?:Chrome|CriOS|Edg|EdgA|EdgiOS)/(\d+)\."),
     [(120, date(2023, 12, 5), 31.5), (153, date(2026, 9, 8), 15.2)]),  # every two weeks since then, with breaks
    ("Firefox", re.compile(r"\b(?:Firefox|FxiOS)/(\d+)\."), [(121, date(2023, 12, 19), 29.0), (154, date(2026, 8, 18), 15.2)]),
]
FIREFOX_ESR = {140, 153}  # extended support releases: Debian and companies use them for more than a year
# What Chrome, Edge and Firefox themselves put before a "/". Anything else (SamsungBrowser/, OPR/, Build/ of a WebView, an app) has
# versions of its own and may be built on an old Chrome although it is current
OWN_TOKENS = {"Mozilla", "AppleWebKit", "Chrome", "CriOS", "Edg", "EdgA", "EdgiOS", "Mobile", "Safari", "Version", "Gecko", "Firefox", "FxiOS"}
TOKEN = re.compile(r"([A-Za-z][\w.\-]*)/")
OUTDATED = 12  # major versions behind that count as outdated by default: half a year
CURRENT = 3  # fewer versions behind: no rule, whoever asks for it
MAX_UAS = 10  # User-Agents in one rule (playbooks.scraper_params)
OTHER = "(other user agents, group 0)"  # with a digit: family() leaves none, so no User-Agent has this name


# --------------------------------------------------------------------------- small building blocks


class Distinct:
    """Distinct-count sketch (k minimum values): exact up to K values, about 3 % off beyond, fixed memory,
    mergeable across minutes - a botnet with millions of addresses cannot grow it."""

    K = 1024
    __slots__ = ("vals", "full")

    def __init__(self) -> None:
        self.vals: set[int] | array = set()
        self.full = False  # values were dropped: the K smallest stand for all of them

    @staticmethod
    def _h(key: str) -> int:
        return int.from_bytes(hashlib.blake2b(key.encode(), digest_size=8).digest(), "big")

    def _prune(self) -> None:
        if len(self.vals) > 2 * self.K:
            self.vals, self.full = set(sorted(self.vals)[: self.K]), True

    def pack(self) -> None:
        """The same in a tenth of the memory."""
        self.full = self.full or len(self.vals) > self.K
        self.vals = array("Q", sorted(self.vals)[: self.K])

    def _open(self) -> None:
        if not isinstance(self.vals, set):
            self.vals = set(self.vals)

    def add(self, key: str) -> None:
        self._open()
        self.vals.add(self._h(key))
        self._prune()

    def update(self, other: "Distinct") -> None:
        self._open()
        self.vals.update(other.vals)
        self.full = self.full or other.full
        self._prune()

    def count(self) -> int:
        if not self.full or len(self.vals) < self.K:
            return len(self.vals)
        kth = sorted(self.vals)[self.K - 1]
        return int((self.K - 1) / ((kth + 1) / 2 ** 64))


def network(ip: str) -> str:
    """The /16 (IPv4) or /32 (IPv6) an address belongs to - how botnets of mobile and residential lines cluster."""
    addr = ip_obj(ip)
    if addr is None:
        return "?"
    if addr.version == 4:
        a, b = str(addr).split(".")[:2]
        return f"{a}.{b}.0.0/16"
    groups = addr.exploded.split(":")
    return f"{int(groups[0], 16):x}:{int(groups[1], 16):x}::/32"


def family(ua: str) -> str:
    """User-Agent with every version number folded: Chrome 145 and 146 on the same platform are one signature."""
    return VERSION.sub("#", ua.strip())[:300] or "(empty)"


def expected_major(name: str, today: date) -> int | None:
    for n, _, steps in BROWSER:
        if n == name:
            major, ref, days = [x for x in steps if x[1] <= today][-1]
            return major + int((today - ref).days / days)
    return None


def browser_age(ua: str, today: date) -> tuple[str, int, int] | None:
    """(browser, major version, majors behind the current release) - estimated from the release cadence. None: not a plain Chrome,
    Edge or Firefox. (The WebView in an app sends "; wv)", from Android 17 on without Build/.)"""
    if not set(TOKEN.findall(ua)) <= OWN_TOKENS or "; wv)" in ua:
        return None
    for name, rx, _ in BROWSER:
        m = rx.search(ua)
        if m:
            v = int(m.group(1))
            return name, v, 0 if name == "Firefox" and v in FIREFOX_ESR else expected_major(name, today) - v
    return None


def current(ua: str, today: date) -> str:
    """Which current browser version a User-Agent is ("": none, or one NovaShield cannot date)."""
    age = browser_age(ua, today)
    return f"{age[0]} {age[1]}" if age and age[2] < CURRENT else ""


def spared(ua: str, settings: dict[str, Any], today: date) -> str:
    """Why NovaShield does not offer to block a User-Agent: real visitors may send it ("": only an outdated browser version does)."""
    from .remediation.playbooks import SCRAPER_UA_RE

    if not SCRAPER_UA_RE.match(ua):
        return f"the User-Agent is not a plain browser string: {ua[:80]!r}"
    age = browser_age(ua, today)
    if age is None:
        return (f"{ua[:80]!r} is no Chrome/Edge/Firefox version NovaShield can date - an app, a feed reader, the preview of a messenger "
                "or another current browser may send it")
    if age[2] < _num(settings, "shield_botnet_outdated_versions", OUTDATED):
        return f"{age[0]} {age[1]} is a current browser version (about {max(0, age[2])} behind) - real visitors use it"
    return ""


def _count(c: Counter, key: str, limit: int) -> None:
    c[key] += 1
    if len(c) > limit:
        _most(c, limit // 2)


def _most(c: Counter, n: int) -> None:
    if len(c) > n:
        keep = c.most_common(n)
        c.clear()
        c.update(dict(keep))


class _Group:
    """One browser signature within one minute."""

    __slots__ = ("req", "noref", "assets", "sid", "err5", "ips", "nets", "members", "paths", "trap", "base")

    def __init__(self) -> None:
        self.req = self.noref = self.assets = self.sid = self.err5 = self.trap = 0
        self.base = 0  # rank of the signature that made room for this one (see _Bucket.group)
        self.ips = Distinct()
        self.nets: Counter = Counter()
        self.members: Counter = Counter()
        self.paths: Counter = Counter()

    def add(self, ip: str, ua: str, ref: str, path: str, status: int, trap: bool = False) -> None:
        self.req += 1
        self.trap += trap
        self.noref += not ref
        self.assets += bool(ASSET.search(path.split("#")[0]))
        self.sid += bool(SESSION_IN_URL.search(path))
        self.err5 += status >= 500
        self.ips.add(ip)
        _count(self.nets, network(ip), MAX_NETS)
        _count(self.members, ua, MAX_MEMBERS)
        _count(self.paths, path.split("?")[0][:80], MAX_MEMBERS)

    def totals(self, o: "_Group") -> None:
        self.req += o.req
        self.noref += o.noref
        self.assets += o.assets
        self.sid += o.sid
        self.err5 += o.err5
        self.trap += o.trap

    def update(self, o: "_Group") -> None:
        self.totals(o)
        self.ips.update(o.ips)
        self.nets.update(o.nets)
        self.members.update(o.members)
        self.paths.update(o.paths)

    def pack(self) -> None:
        self.ips.pack()
        _most(self.nets, 20)
        _most(self.members, 10)
        _most(self.paths, 10)


class _Bucket:
    """One minute. The requests of signatures that had to make room are in the group OTHER, as totals only."""

    __slots__ = ("total", "ips", "err5", "e503", "groups", "packed")

    def __init__(self) -> None:
        self.total = self.err5 = self.e503 = 0
        self.ips = Distinct()
        self.groups: dict[str, _Group] = {}
        self.packed = False

    def _drop(self, fam: str) -> _Group:
        g = self.groups.pop(fam)
        self.groups.setdefault(OTHER, _Group()).totals(g)
        return g

    def group(self, fam: str) -> _Group:
        """The group of a signature. When all places are taken, the one with the lowest rank makes room and the new one
        starts with that rank: a signature with a real share of the requests stays, however many rare ones come."""
        g = self.groups.get(fam)
        if g is None:
            g = _Group()
            named = [f for f in self.groups if f != OTHER]
            if len(named) >= MAX_FAMILIES:
                last = self._drop(min(named, key=lambda f: self.groups[f].base + self.groups[f].req))
                g.base = last.base + last.req
            self.groups[fam] = g
        return g

    def pack(self, keep: int) -> None:
        """The minute is over: its biggest signatures, each with its most frequent values."""
        named = sorted((f for f in self.groups if f != OTHER), key=lambda f: -self.groups[f].req)
        for fam in named[keep:]:
            self._drop(fam)
        for g in self.groups.values():
            g.pack()
        self.ips.pack()
        self.packed = True


# --------------------------------------------------------------------------- per-server window


class Traffic:
    """The recent web requests of one server, per minute and browser signature."""

    def __init__(self, host_id: int) -> None:
        self.host_id = host_id
        self.keep = KEEP_MIN  # minutes of buckets: check() lowers it to what the window needs
        self.watched: dict[str, int] = {}  # exact User-Agents seen() was asked for -> minute of their last request
        self.refused: set[str] | None = None  # those the scraper rule of this server names (None: not looked up yet)
        self.buckets: dict[int, _Bucket] = {}
        self.hours: Counter = Counter()  # hour (epoch // 3600) -> requests not yet written to the database
        self.latest = 0
        self.unpacked = 0  # requests since the last _tidy()
        self.last_check = 0.0
        self.lock = threading.Lock()

    def add(self, info: dict[str, Any]) -> None:
        ts: datetime = info["ts"]
        minute = int((ts - EPOCH).total_seconds() // BUCKET_S)
        status = int(info.get("status") or 0)
        ua = str(info.get("ua") or "")[:512]
        with self.lock:
            if status == 403 and self.refused and ua in self.refused:
                # turned away by the web server: no traffic of the site any more, only a sign that the scraper still tries (seen)
                self.watched[ua] = max(self.watched.get(ua, 0), minute)
                return
            self.hours[minute * BUCKET_S // 3600] += 1
            if ua in self.watched:
                self.watched[ua] = max(self.watched[ua], minute)
            if minute < self.latest - self.keep:
                return  # older than the window: counts for the hourly baseline only
            self.unpacked += 1
            if minute > self.latest or self.unpacked >= PACK_EVERY:
                self.latest = max(self.latest, minute)
                self._tidy()
            b = self.buckets.get(minute)
            if b is None:
                b = self.buckets[minute] = _Bucket()
            b.total += 1
            b.ips.add(info["ip"])
            b.err5 += status >= 500
            b.e503 += status == 503
            b.packed = False
            b.group(family(ua)).add(info["ip"], ua, str(info.get("ref") or ""), str(info.get("path") or ""), status, bool(info.get("trap")))

    def _tidy(self) -> None:
        """Forget the minutes that are too old and pack those that are over."""
        self.unpacked = 0
        share = max(10, min(PACKED, PACKED_ALL // (max(1, len(_traffic)) * self.keep)))
        for k in list(self.buckets):
            if k < self.latest - self.keep:
                del self.buckets[k]
            elif k < self.latest and not self.buckets[k].packed:
                self.buckets[k].pack(share)

    def window(self, now: datetime, minutes: float) -> dict[str, Any]:
        """Everything seen in the last `minutes` before `now`, merged."""
        end = int((now - EPOCH).total_seconds() // BUCKET_S)
        start = end - max(1, int(minutes)) + 1
        total = err5 = e503 = 0
        ips = Distinct()
        groups: dict[str, _Group] = {}
        with self.lock:
            for minute, b in self.buckets.items():
                if not start <= minute <= end + 2:  # +2: a server clock a little ahead
                    continue
                total += b.total
                err5 += b.err5
                e503 += b.e503
                ips.update(b.ips)
                for fam, g in b.groups.items():
                    acc = groups.get(fam)
                    if acc is None:
                        acc = groups[fam] = _Group()
                    acc.update(g)
        return {"total": total, "err5": err5, "e503": e503, "ips": ips.count(), "groups": groups}

    def seen(self, uas: list[str]) -> bool:
        """Whether any of these exact User-Agents sent requests in the last hour (blocked 403s count too)."""
        with self.lock:
            for ua in uas:
                if ua not in self.watched:  # first question: what the minutes still know, from now on every request counts
                    self.watched[ua] = max((k for k, b in self.buckets.items() if any(ua in g.members for g in b.groups.values())), default=0)
            self.watched = {ua: m for ua, m in self.watched.items() if ua in uas or ua in (self.refused or ())}
            return any(m and m >= self.latest - KEEP_MIN for ua, m in self.watched.items() if ua in uas)

    def take_hours(self) -> dict[int, int]:
        with self.lock:
            out, self.hours = dict(self.hours), Counter()
        return out


EPOCH = datetime(1970, 1, 1)
_traffic: dict[int, Traffic] = {}
_traffic_lock = threading.Lock()
_active: dict[int, dict[str, Any]] = {}  # host id -> the detection that is on right now (for uptime monitors)


def traffic(host_id: int) -> Traffic:
    with _traffic_lock:
        t = _traffic.get(host_id)
        if t is None:
            t = _traffic[host_id] = Traffic(host_id)
        return t


def observe(host_id: int, info: dict[str, Any]) -> None:
    """One access log request (parse_web_line's info) of a server."""
    if info.get("waf") or not info.get("ts") or not info.get("ip"):
        return
    t = traffic(host_id)
    if t.refused is None:  # the first request since the start: check() keeps it up to date from now on
        from .db import session_scope

        with session_scope() as db:
            t.refused = set(rule_uas(installed_rule(db, host_id)))
    t.add(info)


def forget(host_id: int) -> None:
    with _traffic_lock:
        _traffic.pop(host_id, None)
    _active.pop(host_id, None)


# --------------------------------------------------------------------------- judging


def _num(settings: dict[str, Any], key: str, default: float) -> float:
    try:
        v = float(settings.get(key, default))
    except (TypeError, ValueError):
        return default
    return v if v == v else default  # NaN


def analyse(snap: dict[str, Any], settings: dict[str, Any], today: date, baseline: float | None = None,
            minutes: float = 10) -> dict[str, Any] | None:
    """The verdict on one window of traffic (None: nothing to report). Pure - the tests call it directly."""
    from .remediation.playbooks import SCRAPER_UA_RE

    total = snap["total"]
    min_req = _num(settings, "shield_botnet_min_requests", 600)
    if total < max(1, min_req):
        return None
    share_min = _num(settings, "shield_botnet_ua_share", 0.4)
    min_ips = _num(settings, "shield_botnet_min_ips", 1000)
    behind_min = _num(settings, "shield_botnet_outdated_versions", OUTDATED)
    factor = _num(settings, "shield_botnet_spike_factor", 3.0)
    per_hour = total * 60.0 / max(1.0, minutes)
    spike = bool(baseline and factor > 0 and per_hour >= factor * baseline)
    best = None
    for fam, g in snap["groups"].items():
        if fam == OTHER:
            continue
        if best is None or g.req > best[1].req:
            best = (fam, g)
    result: dict[str, Any] = {"total": total, "per_hour": round(per_hour), "baseline": round(baseline) if baseline else None,
                              "spike": spike, "ips_total": snap["ips"], "e503": snap["e503"], "err5": snap["err5"],
                              "minutes": minutes, "level": "ok"}
    if best is not None:
        fam, g = best
        ips = g.ips.count()
        share = g.req / total
        signals: list[str] = []
        strong = 0  # signals that only a bot gives; the others come with an app, a feed or a link in a messenger as well
        noref = g.noref / g.req
        if noref >= 0.8:
            signals.append(f"{noref:.0%} of its requests carry no Referer")
        rest_req = sum(o.req for f, o in snap["groups"].items() if f != fam)
        rest_assets = sum(o.assets for f, o in snap["groups"].items() if f != fam)
        # only where the site's other visitors do load assets from it (not when a CDN serves them)
        if g.assets / g.req <= 0.02 and g.req >= 50 and rest_req >= 50 and rest_assets / rest_req >= 0.1:
            signals.append("it fetches pages only - no CSS, scripts or images, unlike the other visitors")
        if g.sid / g.req >= 0.3:
            signals.append(f"{g.sid / g.req:.0%} carry a session ID in the URL - the client keeps no cookies, "
                           "so every request opens a new session")
            strong += 1
        if g.trap >= 3:
            strong += 1
            signals.append(f"{g.trap} of its requests went to the trap path that robots.txt forbids")
        if ips and g.req / ips <= 2:
            signals.append(f"about {g.req / ips:.1f} requests per address")
        members = g.members.most_common()
        old = [(ua, n, a) for ua, n in members for a in [browser_age(ua, today)] if a and a[2] >= behind_min]
        old_req = sum(n for _, n, _ in old)
        outdated = bool(old) and old_req >= 0.5 * sum(n for _, n in members)
        if outdated:
            strong += 1
            name = old[0][2][0]
            versions = sorted({a[1] for _, _, a in old})
            signals.append(f"outdated {name} {'/'.join(map(str, versions))} - about {old[0][2][2]} versions behind "
                           f"the current {expected_major(name, today)}")
        if spike:
            signals.append(f"traffic is {per_hour / baseline:.1f}x the usual for this hour")
        candidate = share >= share_min and ips >= min_ips
        if outdated:  # visitors with a current version of the same browser are in the signature as well: never named
            uas = [ua for ua, n, _ in old if n >= 0.02 * old_req][:MAX_UAS]
        else:
            uas = [ua for ua, n in members if n >= 0.1 * g.req][:5] or [ua for ua, _ in members[:1]]
        result.update({
            "family": fam, "user_agents": uas, "covers": round(sum(g.members[ua] for ua in uas) / g.req, 3), "shares": {ua: g.members[ua] / g.req for ua in uas},
            "spared": next((why for ua in uas if (why := spared(ua, settings, today))), ""),
            "playbook": all(SCRAPER_UA_RE.match(ua) and not current(ua, today) for ua in uas),  # the playbook would take them
            "requests": g.req, "share": round(share, 3), "ips": ips,
            "signals": signals, "noref": round(noref, 3), "top_networks": g.nets.most_common(5),
            "top_paths": g.paths.most_common(5), "candidate": candidate,
        })
        if candidate and strong and len(signals) >= 2:
            result["level"] = "crit"
        elif candidate and signals:
            result["level"] = "warn"
    if result["level"] == "ok" and spike:
        result["level"] = "spike"
    return result if result["level"] != "ok" else None


def cookie_hint(paths: list[tuple[str, int]]) -> str:
    """The session cookie of the application the scraper crawls, if the paths say which one it is."""
    text = " ".join(p for p, _ in paths)
    if re.search(r"(viewtopic|viewforum|memberlist|index|ucp)\.php", text):
        return "phpbb"  # phpBB names its cookies <prefix>_sid / _u / _k, the prefix defaults to phpbb3_
    if re.search(r"/wp-|/\?p=|/feed/", text):
        return "wordpress_"
    if ".php" in text:
        return "PHPSESSID"
    return ""


def rule_text(det: dict[str, Any], cookie: str = "") -> dict[str, str]:
    """Web server rules a human can paste: User-Agent + no Referer (+ no application cookie) -> 403."""
    uas = det.get("user_agents") or []
    esc_a = ", ".join("'" + ua.replace("\\", "\\\\").replace("'", "\\'") + "'" for ua in uas)
    cond = f"%{{HTTP_USER_AGENT}} in {{ {esc_a} }} && -z %{{HTTP_REFERER}}"
    if cookie:
        cond += f" && %{{HTTP_COOKIE}} !~ /{re.escape(cookie)}/"
    apache = (f'SetEnvIfExpr "{cond}" ns_scraper\n'
              '<Location "/">\n    AuthMerging And\n    <RequireAll>\n        Require all granted\n'
              '        Require not env ns_scraper\n    </RequireAll>\n</Location>')
    ua_lines = "\n".join('    "' + ua.replace("\\", "\\\\").replace('"', '\\"') + '" 1;' for ua in uas)
    nginx = ("map $http_user_agent $ns_scraper_ua {\n    default 0;\n" + ua_lines + "\n}\n"
             'map "$ns_scraper_ua:$http_referer" $ns_scraper {\n    default 0;\n    "1:" 1;\n}\n')
    if cookie:
        nginx += (f'map $http_cookie $ns_app_cookie {{\n    default 0;\n    "~{cookie}" 1;\n}}\n'
                  'map "$ns_scraper$ns_app_cookie" $ns_scraper_block {\n    default 0;\n    "10" 1;\n}\n'
                  "# in each server block:\nif ($ns_scraper_block) { return 403; }")
    else:
        nginx += "# in each server block:\nif ($ns_scraper) { return 403; }"
    return {"apache": apache, "nginx": nginx}


def _covers(det: dict[str, Any]) -> str:
    """How much of the signature a rule with the named User-Agents reaches, where it is not (nearly) everything."""
    share = det.get("covers", 1)
    return "" if share >= 0.9 else f"These User-Agents send at least {share:.0%} of the signature's requests; its other versions still get through. "


def describe(det: dict[str, Any], host_name: str, cookie: str = "") -> str:
    lines = []
    if det.get("family"):
        lines.append(f"{det['share']:.0%} of the {det['total']:,} requests in the last {det['minutes']:g} min come from "
                     f"{det['ips']:,} different addresses with the same browser signature:")
        for ua in det["user_agents"]:
            lines.append(f"  {ua[:200]}")
        if det["signals"]:
            lines.append("Why it looks like a bot: " + "; ".join(det["signals"]) + ".")
        if det["top_networks"]:
            lines.append("Top networks: " + ", ".join(f"{n} ({c:,})" for n, c in det["top_networks"]))
        if det["top_paths"]:
            lines.append("Most requested: " + ", ".join(f"{p} ({c:,})" for p, c in det["top_paths"][:3]))
    if det.get("baseline"):
        lines.append(f"Request rate: {det['per_hour']:,}/h, usually {det['baseline']:,}/h at this hour.")
    if det.get("e503") and det["total"]:
        lines.append(f"The server answered 503 to {det['e503'] / det['total']:.0%} of all requests - visitors and uptime "
                     "monitors are affected (e.g. phpBB's session limit or an exhausted PHP worker pool).")
    if det.get("family") and det.get("spared"):
        lines.append(f"No block is offered: {det['spared']}. A rule would turn away those of them who come without a Referer, for example from "
                     "a messenger, an app or a bookmark. " + ("If you know that only a bot sends it, name it yourself in the playbook 'Block a "
                     f"distributed scraper' on {host_name}." if det.get("playbook") else "NovaShield writes no such rule, not with its playbook either.")
                     + " (Blocking the addresses does not help: too many, each used once or twice.)")
    elif det.get("family"):
        lines.append("Blocking the addresses does not help (too many, each used once or twice). Block the signature at "
                     f"the web server instead: playbook 'Block a distributed scraper' on {host_name} (configtest, graceful "
                     "reload, automatic restore on error), or add this rule yourself. " + _covers(det) + "It also turns away a visitor who "
                     "still uses exactly such an old version and comes without a Referer" + (" and without the cookie" if cookie else "") + ":")
        lines.append(rule_text(det, cookie)["apache"])
    return "\n".join(lines)


def _baseline(db, host_id: int, now: datetime) -> float | None:
    """Median requests of this hour of the day on the previous seven days (None: fewer than three days known)."""
    from .models import WebTrafficHour

    hour = now.replace(minute=0, second=0, microsecond=0)
    wanted = [hour - timedelta(days=d) for d in range(1, 8)]
    rows = db.query(WebTrafficHour).filter(WebTrafficHour.host_id == host_id, WebTrafficHour.hour.in_(wanted)).all()
    vals = [r.requests for r in rows]
    return float(statistics.median(vals)) if len(vals) >= 3 else None


def _store_hours(db, host_id: int, hours: dict[int, int], now: datetime) -> None:
    from .models import WebTrafficHour

    floor = now - timedelta(days=8)
    for h, n in hours.items():
        stamp = EPOCH + timedelta(hours=h)
        if stamp < floor or stamp > now + timedelta(hours=2):
            continue
        row = db.query(WebTrafficHour).filter(WebTrafficHour.host_id == host_id, WebTrafficHour.hour == stamp).first()
        if row is None:
            db.add(WebTrafficHour(host_id=host_id, hour=stamp, requests=n))
        else:
            row.requests = (row.requests or 0) + n
    db.query(WebTrafficHour).filter(WebTrafficHour.host_id == host_id, WebTrafficHour.hour < floor).delete()


def check(db, host: Host, settings: dict[str, Any], now: datetime | None = None, force: bool = False) -> dict[str, Any] | None:
    """Judge one server's recent web traffic: alarm on the server, notification, recovery. Returns the detection."""
    if settings.get("shield_botnet_detection") is False:
        return None
    t = _traffic.get(host.id)
    if t is None:
        return None
    mono = time.monotonic()
    if not force and mono - t.last_check < CHECK_EVERY_S:
        return _active.get(host.id)
    t.last_check = mono
    now = now or utcnow()
    t.refused = set(rule_uas(installed_rule(db, host.id)))
    hours = t.take_hours()
    if hours:
        _store_hours(db, host.id, hours, now)
        db.flush()
    minutes = max(1.0, min(float(KEEP_MIN), _num(settings, "shield_botnet_window_minutes", 10)))
    ahead = t.latest - int((now - EPOCH).total_seconds() // BUCKET_S)  # the server's clock, in minutes
    t.keep = int(minutes) + 5 + max(0, min(KEEP_MIN, ahead))  # minutes are kept by its clock and judged by this one
    det = analyse(t.window(now, minutes), settings, now.date(), _baseline(db, host.id, now), minutes)
    _apply(db, host, det, now, settings)
    _expire(db, host, t, settings, now)
    return det


ALARM_KEY = "web_botnet"
MAX_TOLD = 50  # signatures and User-Agents an alarm remembers


def _apply(db, host: Host, det: dict[str, Any] | None, now: datetime, settings: dict[str, Any] | None = None) -> None:
    from .notify import notify

    state = dict(host.alarm_state or {})
    prev = state.get(ALARM_KEY) or {}
    level = {"crit": "crit", "warn": "warn", "spike": "warn"}.get((det or {}).get("level", ""), "ok")
    link = f"/#/hosts/{host.id}"
    if level == "ok":
        _active.pop(host.id, None)
        if prev:
            state.pop(ALARM_KEY, None)
            host.alarm_state = state
            t = _traffic.get(host.id)
            notify("health", "low", f"Recovered: web traffic on {host.name} is back to normal",
                   f"The distributed scraper / traffic spike reported at {prev.get('since', '?')} UTC is over."
                   + (" The scraper still tries: the web server turns it away with 403." if t is not None and t.refused and t.seen(list(t.refused)) else ""),
                   host=host.name, dedup_key=f"botnet:{host.id}:ok", link_path=link)
        return
    cookie = cookie_hint(det.get("top_paths") or [])
    cookie_rule = "phpbb3_" if cookie == "phpbb" else cookie
    is_bot = bool(det.get("family")) and det["level"] in ("crit", "warn")
    title = (f"{'Distributed' if level == 'crit' else 'Possible distributed'} scraper on {host.name}: {det['ips']:,} addresses, one browser signature" if is_bot else
             f"Web traffic spike on {host.name}: {det['per_hour']:,}/h (usually {det['baseline'] or 0:,}/h)")
    text = describe(det, host.name, cookie_rule) if is_bot else describe({**det, "family": None}, host.name)
    down = monitors_down_for(db, host)
    if down:
        text = f"Uptime monitors down right now: {', '.join(down)} - most likely because of this.\n" + text
    kind_title = "Distributed scraper" if is_bot else "Web traffic spike"
    uas = det.get("user_agents") or []
    changed = not (prev.get("level") == level and prev.get("title") == kind_title)
    # a scraper that goes on with another User-Agent is news in a running alarm, too: after 1, 4, 16 and then every 24 hours at most
    told = prev.get("told") or [x for ua in prev.get("user_agents") or [] for x in (family(ua), ua)]
    signs = [det["family"], *([] if det.get("spared") else uas)] if is_bot else []
    times = 0 if changed else prev.get("told_again", 0)
    again = not changed and any(x not in told for x in signs) and now - _time(prev.get("told_at"), now) >= timedelta(hours=min(4 ** times, 24))
    new = changed or again
    auto_note, auto_params = "", None
    if is_bot and level == "crit" and (settings or {}).get("shield_botnet_auto_block"):
        cur, gone = (host.options or {}).get(AUTO_KEY) or {}, _taken_out(db, host.id)
        left_out = "; ".join(f"{gone[ua]} has taken it out of the rule on the server: {ua}" for ua in uas if ua in gone)
        mine = [ua for ua in uas if ua not in gone]
        if mine and (prev.get("auto_note") or "").startswith("Blocked") and set(mine) <= set(_automatic(host)) and cur.get("result") in (None, "success") \
                and now - _time(cur.get("at"), EPOCH) < timedelta(minutes=det["minutes"] + 5):
            auto_note = prev["auto_note"]  # the requests from before the rule are still in the window
        else:
            why = left_out if left_out and not mine else auto_block_refusal(host, mine, settings or {}, now)
            if not why:
                auto_params, why = extended_rule(db, host, mine, cookie_rule)
            auto_note = (f"Not blocked automatically: {why}." if why else
                         f"Blocked automatically at the web server ({_stamp(now)} UTC) - a second message reports the result."
                         + (f" Not with it: {left_out}." if left_out else ""))
    if auto_note:
        text = auto_note + "\n" + text
    entry = {"level": level, "since": prev.get("since") or _stamp(now), "title": kind_title,
             "value": det.get("ips") if is_bot else det.get("per_hour"), "unit": " addresses" if is_bot else " requests/h",
             "detail": text[:4000], "user_agents": [] if det.get("spared") else uas, "cookie": cookie_rule, "auto_note": auto_note,
             "told": list(dict.fromkeys(told + signs))[-MAX_TOLD:] if new else told, "told_again": times + again,
             "told_at": _stamp(now) if new else prev.get("told_at") or _stamp(now)}
    state[ALARM_KEY] = entry
    host.alarm_state = state
    _active[host.id] = {"host": host.name, "title": title, "summary": text.split("\n")[0][:300], "since": entry["since"],
                        "e503": det.get("e503", 0), "total": det.get("total", 0), "domains": _domains(host)}
    if auto_params:
        _start_auto_block(db, host, mine, auto_params, round(sum(det["shares"][ua] for ua in mine), 3) if det.get("shares") else 1, now)
    if not new:
        return  # already reported, nothing changed
    if again and level == "crit":
        title = f"The scraper on {host.name} goes on with another User-Agent"
    actions = []
    if is_bot and host.kind == "linux" and uas and not det.get("spared") and not auto_params:
        actions.append({"action": "block_scraper", "label": "Block at the web server (403)",
                        "params": {"host_id": host.id, "user_agents": uas, "cookie": cookie_rule}})
    severity = "critical" if level == "crit" else ("high" if is_bot else "medium")
    notify("attack_detected" if is_bot else "health", severity, title, text, host=host.name,
           dedup_key=f"botnet-ua:{host.id}:{_stamp(now)}" if again else f"botnet:{host.id}:{level}", link_path=link, actions=actions or None)


def _domains(host: Host) -> list[str]:
    facts = host.facts or {}
    out = [str(d).lower() for d in (facts.get("websites") or []) if d]
    if host.address:
        out.append(str(host.address).lower())
    return out


def monitors_down_for(db, host: Host) -> list[str]:
    """Names of uptime monitors that are down and point at a site this server hosts."""
    from urllib.parse import urlsplit

    from .models import Monitor

    doms = set(_domains(host))
    out = []
    for m in db.query(Monitor).filter(Monitor.status == "down").all():
        target = str(m.target or "")
        hostname = (urlsplit(target if "://" in target else "//" + target).hostname or "").lower()
        if m.host_id == host.id or (hostname and hostname in doms):
            out.append(m.name)
    return out


def explain_monitor(target: str, host_id: int | None = None) -> str:
    """Why an uptime monitor may be down: a distributed scraper on the server behind it (or '' if none is known)."""
    from urllib.parse import urlsplit

    hostname = (urlsplit(target if "://" in target else "//" + target).hostname or "").lower()
    hits = [a for hid, a in _active.items() if hid == host_id or (hostname and hostname in a.get("domains", []))]
    if not hits:
        return ""
    a = hits[0]
    share = f" - its web server answered 503 to {a['e503'] / a['total']:.0%} of requests" if a.get("e503") and a.get("total") else ""
    return f"Likely cause: {a['title']} (since {a['since']} UTC){share}. {a['summary']}"


# --------------------------------------------------------------------------- the scraper rule of a server


def _rule_jobs(db, host_id: int, n: int) -> list[Any]:
    """(parameters, who started it) of the last jobs that wrote or removed the rule, or are about to: the jobs of a server run one
    after the other, so the next one replaces what the one before it writes."""
    from .models import Job

    return (db.query(Job.params, Job.triggered_by).filter(Job.host_id == host_id, Job.playbook == "web_scraper_block", Job.status.in_(("success", "running", "queued")))
            .order_by(Job.id.desc()).limit(n).all())


def installed_rule(db, host_id: int) -> dict[str, Any]:
    """The parameters of the rule the server has, or gets from a job that is on its way ({}: none)."""
    last = next(iter(_rule_jobs(db, host_id, 1)), None)
    return dict(last.params or {}) if last is not None and (last.params or {}).get("action") != "remove" else {}


def rule_uas(rule: dict[str, Any]) -> list[str]:
    raw = rule.get("user_agents") or []
    return [ua for x in (raw if isinstance(raw, list) else str(raw).splitlines()) if (ua := str(x).strip())]


def extended_rule(db, host: Host, uas: list[str], cookie: str) -> tuple[dict[str, Any] | None, str]:
    """The parameters of a job that adds these User-Agents to the rule the server has - there is one file, and a new rule replaces it.
    Or why that is not possible. When there are too many, automatic ones that nobody sends any more make room, never what a person added."""
    rule = installed_rule(db, host.id)
    have = rule_uas(rule)
    if set(uas) <= set(have):
        return None, ("the rule on the server names these User-Agents already - if their requests still get through some minutes after its job, "
                      "check whether every website has the rule")
    if have and str(rule.get("require_no_referer", True)).lower() not in ("true", "1", "yes", "on"):
        return None, "the rule on the server also turns away requests with a Referer - add these User-Agents to it yourself, in the playbook"
    other = str(rule.get("cookie") or "")
    if other and cookie and other != cookie:
        return None, f"the rule on the server looks for another cookie ({other}, not {cookie}) - add these User-Agents to it yourself, in the playbook"
    auto, t = _automatic(host), _traffic.get(host.id)
    stay = [ua for ua in have if ua not in auto or t is not None and t.seen([ua])]
    merged = list(dict.fromkeys(stay + uas + have))[:MAX_UAS]
    if not set(uas) & set(merged):
        return None, f"the rule on the server is full ({MAX_UAS} User-Agents that still come or that a person added)"
    return {**rule, "action": "install", "user_agents": "\n".join(merged), "cookie": other or cookie, "require_no_referer": True}, ""


def _automatic(host: Host) -> list[str]:
    """The User-Agents NovaShield itself has put into the rule."""
    cur = (host.options or {}).get(AUTO_KEY) or {}
    return [] if cur.get("state") in ("by hand", "removed", "failed") else cur.get("user_agents") or []


def _taken_out(db, host_id: int) -> dict[str, str]:
    """The User-Agents somebody took out of the rule, and who: they are not put back automatically."""
    out: dict[str, str] = {}
    after = ""  # who wrote the rule after the one looked at
    for params, who in _rule_jobs(db, host_id, 100):
        for ua in rule_uas(params or {}) if (params or {}).get("action") != "remove" else []:
            out.setdefault(ua, after)
        after = who
    return {ua: who for ua, who in out.items() if who not in ("", AUTO_ACTOR)}


async def by_hand(host_id: int, job_id: int) -> None:
    """Somebody runs the playbook on this server: once that has worked the rule is theirs, and nothing of it expires."""
    from .db import session_scope

    while (status := await _wait_job(job_id)) == "timeout":  # other jobs of the server come first
        pass
    with session_scope() as db:
        host = db.get(Host, host_id)
        if status == "success" and host is not None and (host.options or {}).get(AUTO_KEY):
            _set_block(host, state="by hand")


def without_automatic(db, host: Host) -> dict[str, Any] | None:
    """The parameters of a job that takes away what was blocked automatically and leaves what a person added (None: nothing of
    it is left in the rule)."""
    auto, rule = set(_automatic(host)), installed_rule(db, host.id)
    if not auto & set(rule_uas(rule)):
        return None
    rest = [ua for ua in rule_uas(rule) if ua not in auto]
    return {**rule, "user_agents": "\n".join(rest)} if rest else {"action": "remove"}


# --------------------------------------------------------------------------- automatic blocking (opt-in)

AUTO_KEY = "scraper_block"  # host.options: the scraper rule NovaShield put on this server's web server
AUTO_ACTOR = "shield (automatic scraper block)"
START_DELAY_S = 2.0  # lets the alarm's own database write finish before the job writes its records
JOB_POLL_S = 3.0
JOB_WAIT_S = 420.0


def auto_block_refusal(host: Host, uas: list[str], settings: dict[str, Any], now: datetime) -> str:
    """Why a critical scraper alarm must NOT be blocked automatically on this server ("" = it may)."""
    from . import engine, gate

    names = [str(n).strip().lower() for n in settings.get("shield_botnet_auto_block_hosts") or [] if str(n).strip()]
    if names and host.name.lower() not in names:
        return "automatic blocking is switched on only for " + ", ".join(names)
    if (mode := settings.get("shield_mode", "protect")) != "protect":  # monitor promises to watch only
        return f"the Active Shield is in {mode} mode - it blocks in protect mode only"
    if host.kind != "linux":
        return "it is not an SSH-managed Linux server"
    access = engine.access_of(host)
    if not gate.allows(access, "run"):
        if access.get("mode") == "agent":
            return "the server uses the push agent - NovaShield cannot change its web server"
        return (f"the server grants NovaShield the '{access.get('tier', 'monitor')}' tier - changing the web server needs "
                "'manage' (on the server: novashield-gate set-tier manage)")
    if not uas:
        return "no exact User-Agent to block"
    for ua in uas:
        if why := spared(ua, settings, now.date()):
            return why
    hours = max(1.0, _num(settings, "shield_botnet_auto_block_hours", 1))  # asked at every check: not again while a job runs or right after it failed
    prev = (host.options or {}).get(AUTO_KEY) or {}
    if prev.get("auto") and now - _time(prev.get("at"), EPOCH) < timedelta(hours=hours):
        failed = prev.get("result") not in (None, "success")
        return (f"the attempt at {prev['at']} UTC failed" if failed else f"it was already blocked automatically at {prev['at']} UTC") + f" (at most once in {hours:g} h per server)"
    return ""


def _stamp(now: datetime) -> str:
    return now.strftime("%Y-%m-%dT%H:%M:%SZ")


def _time(stamp: Any, default: datetime) -> datetime:
    try:
        return datetime.strptime(str(stamp), "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return default


def _set_block(host: Host, **changes: Any) -> dict[str, Any]:
    cur = {**((host.options or {}).get(AUTO_KEY) or {}), **changes}
    host.options = {**(host.options or {}), AUTO_KEY: cur}
    return cur


_tasks: set = set()


def _spawn(coro) -> None:
    """Run on NovaShield's event loop - from the loop itself or from the log-processing thread."""
    from . import notify as nt

    try:
        running = asyncio.get_running_loop()
    except RuntimeError:
        running = None
    if running is not None:
        task = running.create_task(coro)
        _tasks.add(task)
        task.add_done_callback(_tasks.discard)
    elif nt._loop is not None and not nt._loop.is_closed():
        asyncio.run_coroutine_threadsafe(coro, nt._loop)
    else:
        coro.close()
        log.warning("no event loop - automatic scraper block not started")


def _start_auto_block(db, host: Host, uas: list[str], params: dict[str, Any], covers: float, now: datetime) -> None:
    from .audit import audit

    have, before = rule_uas(installed_rule(db, host.id)), _automatic(host)
    mine = [ua for ua in rule_uas(params) if ua in before or ua not in have]  # what expires one day: not what a person has put into the rule
    _set_block(host, state="pending", auto=True, at=_stamp(now), last_seen=_stamp(now), user_agents=mine, cookie=params["cookie"], covers=covers,
               job=None, result=None)
    audit(db, AUTO_ACTOR, "shield.scraper_autoblock", host.name,
          f"critical distributed-scraper alarm: blocking {uas} (no Referer, no cookie {params['cookie'] or '-'}) at the web server")
    _spawn(_run_block_job(host.id, host.name, params, "install"))


async def _wait_job(job_id: int) -> str:
    from .db import session_scope
    from .models import Job

    waited = 0.0
    while waited < JOB_WAIT_S:
        with session_scope() as db:
            j = db.get(Job, job_id)
            status = j.status if j else "missing"
        if status not in ("queued", "running"):
            return status
        await asyncio.sleep(JOB_POLL_S)
        waited += max(JOB_POLL_S, 0.01)
    return "timeout"


async def _run_block_job(host_id: int, name: str, params: dict[str, Any], what: str, reason: str = "",
                         actor: str = AUTO_ACTOR) -> str:
    """Install (or remove) the scraper rule through the playbook, wait for it, record and report the outcome."""
    from .audit import audit
    from .db import session_scope
    from .notify import notify
    from .remediation import playbooks as pbs
    from .remediation import runner

    await asyncio.sleep(START_DELAY_S)
    try:
        jid = runner.start_job(host_id, "web_scraper_block", params, actor)
        status = await _wait_job(jid)
    except pbs.PlaybookError as exc:
        jid, status = None, f"refused: {exc}"
    except Exception as exc:  # noqa: BLE001 - reported, never raised into the loop
        log.exception("automatic scraper %s on %s failed", what, name)
        jid, status = None, f"error: {exc}"
    ok = status == "success"
    with session_scope() as db:
        host = db.get(Host, host_id)
        if host is None:
            return status
        now = utcnow()
        if what == "install":
            cur = _set_block(host, state="applied" if ok else "failed", job=jid, result=status, applied_at=_stamp(now) if ok else None)
            kept = [ua for ua in cur.get("user_agents") or [] if ua in rule_uas(installed_rule(db, host_id))]
            if not ok and kept:  # the rule from before is still there
                cur = _set_block(host, state="applied", user_agents=kept)
        else:
            cur = _set_block(host, state="removed" if ok else "applied", removed_job=jid, removed_at=_stamp(now) if ok else None,
                             result=status)
        audit(db, actor, f"shield.scraper_auto{'block' if what == 'install' else 'unblock'}.{'done' if ok else 'failed'}",
              name, f"job #{jid}: {status}{' - ' + reason if reason else ''}")
        uas, cookie = rule_uas(params), params.get("cookie") or ""
    link = f"/#/jobs/{jid}" if jid else f"/#/hosts/{host_id}"
    if what == "install":
        rule = rule_text({"user_agents": uas}, cookie)["apache"]
        if ok:
            notify("job", "high", f"Distributed scraper blocked automatically on {name}",
                   "Requests with these exact User-Agents, no Referer" + (f" and no cookie matching '{cookie}'" if cookie else "")
                   + " now get 403 from the web server (checked: configtest, the site still answers a normal browser):\n"
                   + "\n".join(f"  {u}" for u in uas) + f"\n\n{_covers(cur)}".rstrip() + f"\n\nRule:\n{rule}", host=name,
                   dedup_key=f"autoblock:{host_id}", link_path=link,
                   actions=[{"action": "unblock_scraper", "label": "Undo (remove the rule)", "params": {"host_id": host_id}}])
        else:
            notify("job", "high", f"Automatic scraper block on {name} did not apply: {status}",
                   "The web server configuration was restored. Block it by hand from the alarm, or check the job output.",
                   host=name, dedup_key=f"autoblock-failed:{host_id}", link_path=link)
    else:
        notify("job", "medium" if ok else "high",
               f"Scraper rule on {name} {'removed' if ok else 'could NOT be removed: ' + status}",
               reason + (". What was added by hand is still refused:\n" + "\n".join(f"  {u}" for u in uas) if uas else ""),
               host=name, dedup_key=f"autounblock:{host_id}", link_path=link)
    return status


def _expire(db, host: Host, t: "Traffic", settings: dict[str, Any], now: datetime) -> None:
    """Take away what was blocked automatically after `shield_botnet_auto_block_expire_days` without a single request of its
    signature (its blocked requests still show up in the access log as 403). When that fails, it is tried again a day later."""
    cur = (host.options or {}).get(AUTO_KEY) or {}
    if not cur.get("auto") or cur.get("state") not in ("applied", "pending", "expiring"):  # (the last two: NovaShield was restarted meanwhile)
        return
    if t.seen(cur.get("user_agents") or []):
        if cur.get("last_seen", "")[:15] != _stamp(now)[:15]:  # at most one write per 10 minutes
            _set_block(host, last_seen=_stamp(now))
        return
    days = _num(settings, "shield_botnet_auto_block_expire_days", 7)
    if days <= 0 or now - _time(cur.get("last_seen") or cur.get("at"), now) < timedelta(days=days) or now - _time(cur.get("tried"), EPOCH) < timedelta(days=1):
        return
    params = without_automatic(db, host)
    if params is None:
        _set_block(host, state="by hand")
        return
    from .audit import audit

    reason = f"the signature sent no request for {days:g} days (last seen {cur.get('last_seen')} UTC)"
    _set_block(host, state="expiring", tried=_stamp(now))
    audit(db, AUTO_ACTOR, "shield.scraper_autounblock", host.name, reason)
    _spawn(_run_block_job(host.id, host.name, params, "remove", reason))
