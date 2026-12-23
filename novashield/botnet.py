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
that raises an alarm on the server with the evidence, the top networks and a ready-made web server rule
(playbook ``web_scraper_block``: User-Agent + no Referer + no application cookie -> 403). Blocking the
addresses in the firewall is no answer: there are too many and each one is gone after a request.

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
BROWSER = [  # (name, pattern, reference major, reference date, days per major release)
    ("Chrome", re.compile(r"\b(?:Chrome|CriOS|Edg|EdgA|EdgiOS)/(\d+)\."), 120, date(2023, 12, 5), 31.5),
    ("Firefox", re.compile(r"\b(?:Firefox|FxiOS)/(\d+)\."), 121, date(2023, 12, 19), 29.0),
]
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
    for n, _, major, ref, days in BROWSER:
        if n == name:
            return major + int((today - ref).days / days)
    return None


def browser_age(ua: str, today: date) -> tuple[str, int, int] | None:
    """(browser, major version, majors behind the current release) - estimated from the release cadence."""
    for name, rx, major, ref, days in BROWSER:
        m = rx.search(ua)
        if m:
            v = int(m.group(1))
            return name, v, major + int((today - ref).days / days) - v
    return None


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
            self.watched = {ua: self.watched[ua] for ua in uas}
            return any(m and m >= self.latest - KEEP_MIN for m in self.watched.values())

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
    traffic(host_id).add(info)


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
    total = snap["total"]
    min_req = _num(settings, "shield_botnet_min_requests", 600)
    if total < max(1, min_req):
        return None
    share_min = _num(settings, "shield_botnet_ua_share", 0.4)
    min_ips = _num(settings, "shield_botnet_min_ips", 1000)
    behind_min = _num(settings, "shield_botnet_outdated_versions", 6)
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
        if g.trap >= 3:
            signals.append(f"{g.trap} of its requests went to the trap path that robots.txt forbids")
        if ips and g.req / ips <= 2:
            signals.append(f"about {g.req / ips:.1f} requests per address")
        members = g.members.most_common()
        old = [(ua, n, a) for ua, n in members for a in [browser_age(ua, today)] if a and a[2] >= behind_min]
        old_req = sum(n for _, n, _ in old)
        if old and old_req >= 0.5 * sum(n for _, n in members):
            name = old[0][2][0]
            versions = sorted({a[1] for _, _, a in old})
            signals.append(f"outdated {name} {'/'.join(map(str, versions))} - about {old[0][2][2]} versions behind "
                           f"the current {expected_major(name, today)}")
        if spike:
            signals.append(f"traffic is {per_hour / baseline:.1f}x the usual for this hour")
        candidate = share >= share_min and ips >= min_ips
        uas = [ua for ua, n in members if n >= 0.1 * g.req][:5] or [members[0][0]] if members else []
        result.update({
            "family": fam, "user_agents": uas, "requests": g.req, "share": round(share, 3), "ips": ips,
            "signals": signals, "noref": round(noref, 3), "top_networks": g.nets.most_common(5),
            "top_paths": g.paths.most_common(5), "candidate": candidate,
        })
        if candidate and len(signals) >= 2:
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
    if det.get("family"):
        lines.append("Blocking the addresses does not help (too many, each used once or twice). Block the signature at "
                     f"the web server instead: playbook 'Block a distributed scraper' on {host_name} (configtest, graceful "
                     "reload, automatic restore on error), or add this rule yourself:")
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
            notify("health", "low", f"Recovered: web traffic on {host.name} is back to normal",
                   f"The distributed scraper / traffic spike reported at {prev.get('since', '?')} UTC is over.",
                   host=host.name, dedup_key=f"botnet:{host.id}:ok", link_path=link)
        return
    cookie = cookie_hint(det.get("top_paths") or [])
    cookie_rule = "phpbb3_" if cookie == "phpbb" else cookie
    is_bot = bool(det.get("family")) and det["level"] in ("crit", "warn")
    title = (f"Distributed scraper on {host.name}: {det['ips']:,} addresses, one browser signature" if is_bot else
             f"Web traffic spike on {host.name}: {det['per_hour']:,}/h (usually {det['baseline'] or 0:,}/h)")
    text = describe(det, host.name, cookie_rule) if is_bot else describe({**det, "family": None}, host.name)
    down = monitors_down_for(db, host)
    if down:
        text = f"Uptime monitors down right now: {', '.join(down)} - most likely because of this.\n" + text
    kind_title = "Distributed scraper" if is_bot else "Web traffic spike"
    uas = det.get("user_agents") or []
    new = not (prev.get("level") == level and prev.get("title") == kind_title)
    auto_note, auto_start = ("" if new else prev.get("auto_note", "")), False
    if new and is_bot and level == "crit" and (settings or {}).get("shield_botnet_auto_block"):
        why = auto_block_refusal(host, uas, settings or {}, now)
        auto_start = not why
        auto_note = (f"Not blocked automatically: {why}." if why else
                     f"Blocked automatically at the web server ({_stamp(now)} UTC) - a second message reports the result.")
    if auto_note:
        text = auto_note + "\n" + text
    entry = {"level": level, "since": prev.get("since") or now.strftime("%Y-%m-%dT%H:%M:%SZ"), "title": kind_title,
             "value": det.get("ips") if is_bot else det.get("per_hour"), "unit": " addresses" if is_bot else " requests/h",
             "detail": text[:4000], "user_agents": uas, "cookie": cookie_rule, "auto_note": auto_note}
    state[ALARM_KEY] = entry
    host.alarm_state = state
    _active[host.id] = {"host": host.name, "title": title, "summary": text.split("\n")[0][:300], "since": entry["since"],
                        "e503": det.get("e503", 0), "total": det.get("total", 0), "domains": _domains(host)}
    if auto_start:
        _start_auto_block(db, host, uas, cookie_rule, now)
    if not new:
        return  # already reported, nothing changed
    actions = []
    if is_bot and host.kind == "linux" and uas and not auto_start:
        actions.append({"action": "block_scraper", "label": "Block at the web server (403)",
                        "params": {"host_id": host.id, "user_agents": uas[:5], "cookie": cookie_rule}})
    severity = "critical" if level == "crit" else ("high" if is_bot else "medium")
    notify("attack_detected" if is_bot else "health", severity, title, text, host=host.name,
           dedup_key=f"botnet:{host.id}:{level}", link_path=link, actions=actions or None)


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


# --------------------------------------------------------------------------- automatic blocking (opt-in)

AUTO_KEY = "scraper_block"  # host.options: the scraper rule NovaShield put on this server's web server
AUTO_ACTOR = "shield (automatic scraper block)"
START_DELAY_S = 2.0  # lets the alarm's own database write finish before the job writes its records
JOB_POLL_S = 3.0
JOB_WAIT_S = 420.0


def auto_block_refusal(host: Host, uas: list[str], settings: dict[str, Any], now: datetime) -> str:
    """Why a critical scraper alarm must NOT be blocked automatically on this server ("" = it may)."""
    from . import engine, gate
    from .remediation.playbooks import SCRAPER_UA_RE

    names = [str(n).strip().lower() for n in settings.get("shield_botnet_auto_block_hosts") or [] if str(n).strip()]
    if names and host.name.lower() not in names:
        return "automatic blocking is switched on only for " + ", ".join(names)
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
    behind_min = _num(settings, "shield_botnet_outdated_versions", 6)
    for ua in uas:
        if not SCRAPER_UA_RE.match(ua):
            return f"the User-Agent is not a plain browser string: {ua[:80]!r}"
        age = browser_age(ua, now.date())
        if age is None:
            return (f"{ua[:80]!r} is no Chrome/Edge/Firefox version NovaShield can date - only outdated browser "
                    "signatures are blocked automatically")
        if age[2] < behind_min:
            return (f"{age[0]} {age[1]} is a current browser version (about {max(0, age[2])} behind) - real visitors use it, "
                    "so it is never blocked automatically")
    hours = _num(settings, "shield_botnet_auto_block_hours", 24)
    prev = (host.options or {}).get(AUTO_KEY) or {}
    if prev.get("auto") and prev.get("at") and hours > 0:
        try:
            last = datetime.strptime(prev["at"], "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            last = None
        if last and now - last < timedelta(hours=hours):
            return f"it was already blocked automatically at {prev['at']} UTC (at most once in {hours:g} h per server)"
    return ""


def _stamp(now: datetime) -> str:
    return now.strftime("%Y-%m-%dT%H:%M:%SZ")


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


def _start_auto_block(db, host: Host, uas: list[str], cookie: str, now: datetime) -> None:
    from .audit import audit

    params = {"action": "install", "user_agents": "\n".join(uas), "cookie": cookie, "require_no_referer": True}
    _set_block(host, state="pending", auto=True, at=_stamp(now), last_seen=_stamp(now), user_agents=list(uas),
               cookie=cookie, job=None)
    audit(db, AUTO_ACTOR, "shield.scraper_autoblock", host.name,
          f"critical distributed-scraper alarm: blocking {uas} (no Referer, no cookie {cookie or '-'}) at the web server")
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
        else:
            cur = _set_block(host, state="removed" if ok else "applied", removed_job=jid, removed_at=_stamp(now) if ok else None,
                             result=status)
        audit(db, actor, f"shield.scraper_auto{'block' if what == 'install' else 'unblock'}.{'done' if ok else 'failed'}",
              name, f"job #{jid}: {status}{' - ' + reason if reason else ''}")
        uas = cur.get("user_agents") or []
        cookie = cur.get("cookie") or ""
    link = f"/#/jobs/{jid}" if jid else f"/#/hosts/{host_id}"
    if what == "install":
        rule = rule_text({"user_agents": uas}, cookie)["apache"]
        if ok:
            notify("job", "high", f"Distributed scraper blocked automatically on {name}",
                   "Requests with these exact User-Agents, no Referer" + (f" and no cookie matching '{cookie}'" if cookie else "")
                   + " now get 403 from the web server (checked: configtest, the site still answers a normal browser):\n"
                   + "\n".join(f"  {u}" for u in uas) + f"\n\nRule:\n{rule}", host=name,
                   dedup_key=f"autoblock:{host_id}", link_path=link,
                   actions=[{"action": "unblock_scraper", "label": "Undo (remove the rule)", "params": {"host_id": host_id}}])
        else:
            notify("job", "high", f"Automatic scraper block on {name} did not apply: {status}",
                   "The web server configuration was restored. Block it by hand from the alarm, or check the job output.",
                   host=name, dedup_key=f"autoblock-failed:{host_id}", link_path=link)
    else:
        notify("job", "medium" if ok else "high",
               f"Scraper rule on {name} {'removed' if ok else 'could NOT be removed: ' + status}",
               reason or "", host=name, dedup_key=f"autounblock:{host_id}", link_path=link)
    return status


def _expire(db, host: Host, t: "Traffic", settings: dict[str, Any], now: datetime) -> None:
    """Take an automatic rule away after `shield_botnet_auto_block_expire_days` without a single request of its
    signature (its blocked requests still show up in the access log as 403)."""
    cur = (host.options or {}).get(AUTO_KEY) or {}
    if not cur.get("auto") or cur.get("state") != "applied":
        return
    if t.seen(cur.get("user_agents") or []):
        if cur.get("last_seen", "")[:15] != _stamp(now)[:15]:  # at most one write per 10 minutes
            _set_block(host, last_seen=_stamp(now))
        return
    days = _num(settings, "shield_botnet_auto_block_expire_days", 7)
    try:
        last = datetime.strptime(cur.get("last_seen") or cur.get("at") or "", "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return
    if days <= 0 or now - last < timedelta(days=days):
        return
    from .audit import audit

    reason = f"the signature sent no request for {days:g} days (last seen {cur.get('last_seen')} UTC)"
    _set_block(host, state="expiring")
    audit(db, AUTO_ACTOR, "shield.scraper_autounblock", host.name, reason)
    _spawn(_run_block_job(host.id, host.name, {"action": "remove"}, "remove", reason))
