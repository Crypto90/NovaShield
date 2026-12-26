# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What a scan found that the scans before it did not, and which risks are accepted.

A check can stand for several things at once: the processes, files, ports or containers it names (checks.Result.items).
What was told, and what an administrator accepted, are these things at this severity - not whatever the check finds later.
A check about a single setting names nothing and counts as one thing (WHOLE)."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Iterable, NamedTuple, Optional

from sqlalchemy import func, or_
from sqlalchemy.orm import Session, load_only

from .models import Finding, Host, RiskAcceptance, Scan, Vulnerability, utcnow
from .notify import SEVERITY_LEVEL

WHOLE = "*"
MAX_ITEMS = 500
OPEN = ("fail", "warn")
HIGH = SEVERITY_LEVEL["high"]
LOOK_BACK = 40  # scans that could judge a check
SCANS = 200  # looked through for them: a website that often does not answer, a verification that is often not finished
# What has come this many times within the scans looked at keeps coming and going: more about it only when it has stayed for STAYS scans
TIMES, STAYS = 3, 5
# checks with a finding of its own per website or Wi-Fi network: that one of them is fine says nothing about the others
PER_SITE = ("EXP-", "FRB-006")
# their severity goes up and down with the number of attacks; nothing about the server itself is worse then
BY_ATTACKS = ("SSH-002", "IPS-001")
UP_AND_DOWN = (*BY_ATTACKS, "VUL-001")  # a severity that rises is no news; new critical vulnerabilities have a message of their own (new_vulns)


def _cut(names: Iterable[str]) -> set[str]:
    """As they are stored."""
    return {str(x)[:200] for x in names}


def items_of(found: list[str] | None) -> list[str]:
    return [WHOLE] if found is None else sorted(_cut(found))[:MAX_ITEMS]


def _scans(db: Session, host_id: int, before: int, *what: Any) -> list[Any]:
    return (db.query(Scan.id, *what).filter(Scan.host_id == host_id, Scan.status == "done", Scan.id < before)
            .order_by(Scan.id.desc()).limit(SCANS).all())


class Seen(NamedTuple):
    """What a scan found by one check and title."""

    level: int
    items: set[str] | None  # what it named; None: a scan of a version that did not store it - then nothing is new
    accepted: bool


# By check and title, the newest scan first. None: the scan looked and found nothing. A scan that could not judge the check (its
# result is "na", or missing: a website that did not answer) is not in the list - it says nothing about what was known before.
Known = dict[tuple[str, str], list[Optional[Seen]]]


def _fine(f: Any) -> bool:
    """The check looked and found nothing. ("info" of a higher severity: it does not know.)"""
    return f["status"] == "pass" or f["status"] == f["severity"] == "info"


def _level(f: Any) -> int:
    return SEVERITY_LEVEL.get(f["severity"], 0) if f["status"] == "fail" else 0


def known(db: Session, host_id: int, scan_id: int, found: list[dict[str, Any]]) -> Known:
    """What the scans before this one say about the open findings of this one."""
    out: Known = {(f["check_id"], f["title"]): [] for f in found if f["status"] in OPEN}
    by_scan: dict[int, dict[str, list[Any]]] = {i: {} for i, in _scans(db, host_id, scan_id)} if out else {}
    for r in db.query(Finding.scan_id, Finding.check_id, Finding.title, Finding.severity, Finding.status, Finding.items, Finding.accepted).filter(
            Finding.scan_id.in_(by_scan), Finding.check_id.in_({cid for cid, _ in out}), Finding.status.in_(("pass", "info", *OPEN))) if by_scan else ():
        by_scan[r.scan_id].setdefault(r.check_id, []).append(r._mapping)
    for here in by_scan.values():
        for (cid, title), seen in out.items():
            rows = here.get(cid, [])
            same = [r for r in rows if r["title"] == title]  # more than one: a Wi-Fi network has a finding for every band
            if there := [r for r in same if r["status"] in OPEN]:
                seen.append(Seen(max(map(_level, there)), None if any(r["items"] is None for r in there) else {i for r in there for i in r["items"]},
                                 all(r["accepted"] for r in there)))
            elif any(map(_fine, same or (() if cid.startswith(PER_SITE) else rows))):
                seen.append(None)
    return out


def _times(there: list[bool]) -> int:
    """Something is there now; whether it was in the scans before, the newest first -> 0: that is no news, otherwise for which
    time it has come. After the message that it keeps coming and going the next one follows when it has stayed: TIMES + 1."""
    stays = there.index(False) if False in there else len(there)
    before = there[stays:][:LOOK_BACK]
    times = 1 + sum(now and not older for now, older in zip(before, [*before[1:], False]))
    return times if stays == 0 and times <= TIMES else TIMES + 1 if stays == STAYS - 1 and times >= TIMES else 0


class News(NamedTuple):
    items: list[str]  # the new things a finding names, or [] when only its severity rose
    often: bool  # it keeps coming and going: this was the last message until it stays


def unseen(f: dict[str, Any], before: Known) -> News | None:
    """What the last scan did not have. None: nothing."""
    past = before.get((f["check_id"], f["title"]), [])
    fresh = {i: n for i in f["items"] if (n := _times([s is not None and (s.items is None or i in s.items) for s in past]))}
    if fresh:
        return News(list(fresh), TIMES in fresh.values())
    n = _times([s is not None and s.level >= _level(f) for s in past]) if f["check_id"] not in UP_AND_DOWN else 0
    return News([], n == TIMES) if n else None


def news(f: dict[str, Any], before: Known) -> News | None:
    """The same for a message: what was never told - it was not severe enough, or its risk was accepted - is news as well."""
    if found := unseen(f, before):
        return found
    past = before.get((f["check_id"], f["title"]), [])
    level = 0 if f["check_id"] in UP_AND_DOWN and any(s is not None and s.level >= HIGH for s in past) else HIGH
    n = _times([s is not None and s.level >= level and not s.accepted for s in past])
    return News(f["items"], n == TIMES) if n else None


def new_vulns(db: Session, host_id: int, scan_id: int, vulns: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The critical vulnerabilities with a fix that the last scan did not have. Scans that could not ask the database do not count."""
    crit = [v for v in vulns if v["severity"] == "critical" and v["fixed_version"]]
    had: dict[int, set[str]] = {i: set() for i, s in _scans(db, host_id, scan_id, Scan.summary) if (s or {}).get("osv_status") == "ok"} if crit else {}
    for sid, v in db.query(Vulnerability.scan_id, Vulnerability.vuln_id).filter(
            Vulnerability.scan_id.in_(had), Vulnerability.severity == "critical", Vulnerability.fixed_version != "",
            Vulnerability.source != "pkgmgr") if had else ():
        had[sid].add(v)
    return [v for v in crit if _times([v["vuln_id"] in ids for ids in had.values()])]


# --------------------------------------------------------------------------- changes nobody has confirmed

CHANGES = "CHG-"  # these checks compare a scan with the one before: what they find is new only once


def _called(item: str) -> str:
    return item.partition("|")[0]


def keep_changes(db: Session, host_id: int, scan_id: int, found: list[dict[str, Any]], there: dict[str, set[str]], now: datetime) -> dict[str, dict[str, str]]:
    """A change stays in the finding of the scans after it until somebody confirms it (or accepts it as a risk), or until it is gone:
    ``there`` is what the server has now, by check - a check that is not in it is about files that changed, which are never gone.
    Returns since when each change is there, by check, for the summary of this scan."""
    last = db.query(Scan.id, Scan.finished_at, Scan.summary).filter(Scan.host_id == host_id, Scan.status == "done", Scan.id < scan_id).order_by(Scan.id.desc()).first()
    rows = db.query(Finding).filter(Finding.scan_id == last.id, Finding.check_id.startswith(CHANGES), Finding.status == "warn",
                                    Finding.accepted.is_(False)).all() if last else []
    for r in rows:
        f = next((f for f in found if f["check_id"] == r.check_id), None)
        still = _cut(there.get(r.check_id, r.items or [])) - accepted_items(db, host_id, (r.check_id,), now)
        kept = [i for i in r.items or [] if i in still and not (f and i in f["items"])]
        if not kept:
            continue
        if f is None or f["status"] != "warn" or f["accepted"]:  # nothing new
            old = {k: getattr(r, k) for k in ("check_id", "category", "title", "severity", "status", "detail", "remediation", "playbook")}
            if f is None:
                found.append(f := {})
            f.update(old, evidence="", items=[], accepted=False)
        since = ((last.summary or {}).get("changes") or {}).get(r.check_id) or {}
        f["since"] = {i: since.get(i) or _stamp(last.finished_at) for i in kept}
        if SEVERITY_LEVEL.get(r.severity, 0) > SEVERITY_LEVEL.get(f["severity"], 0):
            f["severity"] = r.severity
        told = "Not confirmed yet: " + ", ".join(f"{_called(i)} (since {t[:16].replace('T', ' ')} UTC)" for i, t in f["since"].items()) \
            + (f" (no more than {MAX_ITEMS} are listed)" if len(r.items) >= MAX_ITEMS else "")
        f.update(evidence=f"{f['evidence']}. {told}" if f["evidence"] else told, items=[*f["items"], *kept][:MAX_ITEMS], accepted=False)
    return {f["check_id"]: {**{i: _stamp(now) for i in f["items"]}, **f.pop("since", {})} for f in found
            if f["check_id"].startswith(CHANGES) and f["status"] == "warn"}


def just_found(s: Scan, check_id: str) -> bool:
    """Did this scan find the change? Otherwise it is only one that nobody has confirmed yet."""
    since = ((s.summary or {}).get("changes") or {}).get(check_id)
    return not since or any(at >= _stamp(s.started_at) for at in since.values())


def confirm(db: Session, f: Finding) -> bool:
    """Somebody knows these changes: from the next scan on they are not listed any more. Only in the last scan (else False): it may
    have found something else that was changed in the meantime."""
    if f.scan_id != db.query(Scan.id).filter(Scan.host_id == f.host_id, Scan.status == "done").order_by(Scan.id.desc()).limit(1).scalar():
        return False
    f.accepted = True
    return True


def changes(db: Session, host_id: int, start: datetime) -> list[dict[str, Any]]:
    """What has changed on a server since ``start``, and what is older and not confirmed: the newest first."""
    out: dict[tuple[str, str], dict[str, Any]] = {}
    done = db.query(func.max(Scan.id)).filter(Scan.host_id == host_id, Scan.status == "done").scalar()
    for f, s in db.query(Finding, Scan).options(load_only(Scan.finished_at, Scan.summary)).join(Scan, Finding.scan_id == Scan.id).filter(
            Finding.host_id == host_id, Finding.check_id.startswith(CHANGES), Finding.status == "warn", Scan.status == "done",
            or_(Scan.id == done, Scan.started_at >= start)).order_by(Scan.id):
        since = ((s.summary or {}).get("changes") or {}).get(f.check_id) or {}
        for i in f.items or []:
            out[f.check_id, i] = {"title": f.title.replace(" since last scan", ""), "what": _called(i), "severity": f.severity,
                                  "at": since.get(i) or _stamp(s.finished_at), "open": s.id == done and not f.accepted}
    return sorted(out.values(), key=lambda c: (c["open"], c["at"]), reverse=True)


# --------------------------------------------------------------------------- accepted risks


def _stamp(t: datetime | None) -> str | None:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ") if t else None


def covered(a: RiskAcceptance, f: dict[str, Any], now: datetime) -> bool:
    c = (a.covers or {}).get(f["title"]) if a.check_id == f["check_id"] else None
    if c is None or (c.get("until") and c["until"] <= _stamp(now)):
        return False
    worse = SEVERITY_LEVEL.get(f["severity"], 0) > SEVERITY_LEVEL.get(c["severity"], 0) and f["check_id"] not in BY_ATTACKS
    return not worse and (f["items"] is None or set(f["items"]) <= set(c["items"]))


def _valid(db: Session, host_id: int, now: datetime) -> list[RiskAcceptance]:
    return db.query(RiskAcceptance).filter(or_(RiskAcceptance.host_id.is_(None), RiskAcceptance.host_id == host_id),
                                           or_(RiskAcceptance.expires_at.is_(None), RiskAcceptance.expires_at > now)).all()


def accepted_items(db: Session, host_id: int, checks: tuple[str, ...], now: datetime) -> set[str]:
    """The things named by these checks that somebody has accepted on this server (after mark_accepted for the same report)."""
    return {i for a in _valid(db, host_id, now) if a.check_id in checks for c in (a.covers or {}).values()
            if not (c.get("until") and c["until"] <= _stamp(now)) for i in c["items"]}


def accepted_checks(db: Session) -> dict[int, set[str]]:
    """Server -> the checks whose result in its last scan somebody has accepted."""
    last = db.query(func.max(Scan.id)).filter(Scan.status == "done").group_by(Scan.host_id)
    out: dict[int, set[str]] = {}
    for host_id, check_id in db.query(Finding.host_id, Finding.check_id).filter(Finding.scan_id.in_(last.scalar_subquery()), Finding.accepted.is_(True)):
        out.setdefault(host_id, set()).add(check_id)
    return out


def _looked(check_id: str, mine: list[dict[str, Any]], scan: bool) -> bool:
    """Do these results of the check say that it has looked? Many checks have none when all is well. One about a website has none
    either when that did not answer, and a report between two scans has some checks only."""
    return any(f["status"] in OPEN or _fine(f) for f in mine) or scan and not mine and not check_id.startswith(PER_SITE)


def mark_accepted(db: Session, host_id: int, findings: list[dict[str, Any]], now: datetime, scan: bool = True) -> None:
    """Set ``accepted`` of the findings of a scan. ``scan``: False for a report between two scans."""
    rows = _valid(db, host_id, now)
    added = _stamp(db.query(Host.created_at).filter(Host.id == host_id).scalar()) or ""
    for a in rows:
        mine = [f for f in findings if f["check_id"] == a.check_id]
        if a.covers is None:  # of a version that accepted the check as a whole
            a.covers, a.taken = {}, []
        if a.taken is not None and host_id not in a.taken and _looked(a.check_id, mine, scan):
            a.taken = [*a.taken, host_id]
            _take(db, a, host_id, [f for f in mine if f["status"] in OPEN])
        for title, c in a.covers.items():
            here = [f for f in mine if f["title"] == title]
            if host_id in c.get("next", ()) and _looked(a.check_id, here, scan):
                # (a server that was added since has the number of one that was deleted: nothing was accepted there)
                names = {i for f in here if f["status"] in OPEN for i in f["items"]} if added <= (c.get("at") or "") else set()
                a.covers = {**a.covers, title: {**c, "items": sorted({*c["items"], *names}), "next": [h for h in c["next"] if h != host_id]}}
    for f in findings:
        f["accepted"] = f["status"] in OPEN and any(covered(a, f, now) for a in rows)


def _take(db: Session, a: RiskAcceptance, host_id: int, found: list[dict[str, Any]]) -> None:
    """A risk accepted before NovaShield stored what exactly: that is what the first scan finds that looks at it - as severe as it
    was when it was accepted. What comes later is news, also when all was well in that scan: nobody can tell any more whether it is
    the same thing. On a server where the earlier version had never found anything of this check nothing was accepted."""
    if not found or db.query(Finding.id).filter(Finding.host_id == host_id, Finding.check_id == a.check_id, Finding.status.in_(OPEN), Finding.items.is_(None)).first() is None:
        return
    done = db.query(Scan.id).filter(Scan.host_id == host_id, Scan.status == "done")
    then = (done.filter(Scan.finished_at <= a.created_at).order_by(Scan.id.desc()).limit(1).scalar()
            or done.order_by(Scan.id).limit(1).scalar())
    level = max((SEVERITY_LEVEL.get(sev, 0) for sev, in db.query(Finding.severity).filter(
        Finding.scan_id == then, Finding.check_id == a.check_id, Finding.status.in_(OPEN))), default=HIGH)
    _add(a, found, level)


def waits(a: RiskAcceptance, hosts: Iterable[int]) -> bool:
    """Was this accepted before NovaShield stored what exactly, and a server it is about has had no scan since that looked at it?"""
    return a.taken is not None and not set(hosts if a.host_id is None else [a.host_id]) <= set(a.taken)


def _add(a: RiskAcceptance, found: Iterable[dict[str, Any]], level: int | None = None, **more: Any) -> None:
    covers = dict(a.covers or {})
    for f in found:
        was = covers.get(f["title"]) or {"severity": "info", "items": [], "until": _stamp(a.expires_at)}
        top = max(SEVERITY_LEVEL.get(f["severity"], 0) if level is None else level, SEVERITY_LEVEL.get(was["severity"], 0))
        covers[f["title"]] = {**was, "severity": next(s for s, n in SEVERITY_LEVEL.items() if n == top),
                              "items": sorted({*was["items"], *(f["items"] or ())}), **more}
    a.covers = covers


def as_dict(f: Finding) -> dict[str, Any]:
    return {k: getattr(f, k) for k in ("check_id", "title", "severity", "status", "items")}


def accept(db: Session, check_id: str, host_id: int | None, finding_id: int | None, reason: str, by: str, until: datetime | None) -> bool:
    """Accept what a check finds now - one finding, or all of this check - on one server or everywhere. False: it finds nothing."""
    q = db.query(Finding).filter(Finding.check_id == check_id, Finding.status.in_(OPEN), *([Finding.host_id == host_id] if host_id is not None else []))
    latest = [db.query(Scan.id).filter(Scan.host_id == h, Scan.status == "done").order_by(Scan.id.desc()).limit(1).scalar()
              for h in ([host_id] if host_id is not None else [i for i, in db.query(Host.id)])]
    now_open = q.filter(Finding.scan_id.in_([i for i in latest if i])).all()
    found = now_open if finding_id is None else q.filter(Finding.id == finding_id).all()
    if not found:
        return False
    a = db.query(RiskAcceptance).filter(RiskAcceptance.check_id == check_id, RiskAcceptance.host_id == host_id).first()
    if a is None:
        a = RiskAcceptance(check_id=check_id, host_id=host_id, created_at=utcnow(), covers={})
        db.add(a)
    elif a.covers is None:
        a.covers, a.taken = {}, []
    ends = [] if a.taken is None else [_stamp(a.expires_at)]  # what was accepted before ends when it was to end
    a.reason, a.created_by = reason, by
    _add(a, [as_dict(f) for f in found], reason=reason, by=by, at=_stamp(utcnow()), until=_stamp(until))
    for f in [*found, *(x for x in now_open if x.title in {y.title for y in found})]:
        if f.items is None:  # from a scan of an older version: the next one tells what it is, on every server this is about
            c = a.covers[f.title]
            a.covers = {**a.covers, f.title: {**c, "next": sorted({*c.get("next", ()), f.host_id})}}
    ends += [c.get("until") for c in a.covers.values()]
    a.expires_at = None if None in ends else datetime.strptime(max(ends), "%Y-%m-%dT%H:%M:%SZ")
    db.flush()
    for f in q.all():  # at once, and in the scans before: the weekly report compares them
        if covered(a, as_dict(f), utcnow()):
            f.accepted = True
    return True


def revoke(db: Session, a: RiskAcceptance, title: str | None) -> None:
    """Without a title: everything that was accepted of this check."""
    left = {t: c for t, c in (a.covers or {}).items() if title is not None and t != title}
    if left:
        a.covers = left
    else:
        db.delete(a)
