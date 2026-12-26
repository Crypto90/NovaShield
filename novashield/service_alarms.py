# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Alarms for services: failed units, services that restart again and again, containers that are unhealthy or crash.

A unit counts as failed when two reports in a row say so, a service as looping when it restarted five times within an hour
(systemd's counter runs since the unit was started: only what is added to it counts). Containers are listed by full scans only.
Everything new of one report is told in one message, and once more when it works again: when a report shows it running, or - the
job of a timer, a mount, a container that is gone - when nothing was wrong with it for a day and a half. Until then it stays the same problem.
What fails for the third time, each time within two days, is said to keep failing, and from then on it takes a day and a half as well.
A unit or container that somebody has accepted as a risk (HLT-006, HLT-007, HLT-014) is no alarm.

What is known lies in host.alarm_state["services"]: the entry of the dashboard (level, title, since), and besides it
  bad    name -> {"why", "since", "at" and "seen" (the last report with it, how many of them), "good" (since when it is not named
                  any more, 0: it is), "told" (when that was, 0: not yet), "n" (for which time in a row)}
  past   name -> [when it was told, for which time in a row, when it worked again]
  runs   unit -> [restarts when the hour began, that time, restarts now, time of the last one]
  ctr    container -> how often Docker had started it again at the last scan
"""
from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from . import alarms, findings
from .models import Host, utcnow
from .notify import notify
from .values import number

KEY, MEMORY = "services", ("bad", "past", "runs", "ctr")
APART_S = 120  # a scan and a probe at the same moment are not two reports in a row
LOOP = 5  # restarts within an hour
MAX_NAMES = 50  # of each kind
QUIET_S = 3 * 3600  # between two messages that the same service does not work. What is still broken then is told
JOB_S = 36 * 3600  # not running, so nobody knows whether it works: a daily job has to succeed twice
AGAIN_S, OFTEN = 48 * 3600, 3  # what fails so soon after it worked again fails once more in a row, and from so many times on it keeps failing
STOPPED = (0, None, 130, 137, 143)  # exit codes of a container somebody stopped


def _count(value: Any) -> int:
    return int(number(value, 0, 2**31))


def _loops(runs: dict[str, list], rows: list[dict[str, Any]], now: float) -> dict[str, str]:
    """Update the counters. Returns the services in a restart loop."""
    out = {}
    for r in [r for r in rows if _count(r.get("restarts"))][:MAX_NAMES]:
        unit, n = str(r["unit"])[:120], _count(r["restarts"])
        was = runs.get(unit)
        if was is None or n < was[0]:
            was = [n, now, n, 0]
        elif n > was[2]:
            was = [was[0], was[1], n, now]
        looping = was[2] - was[0] >= LOOP
        if now - (was[3] if looping else was[1]) > 3600:  # an hour without another one, or without enough of them
            was, looping = [n, now, n, 0], False
        runs[unit] = was
        if looping and r.get("state") != "failed":
            out[unit] = f"restarted {was[2] - was[0]} times since {datetime.fromtimestamp(was[1], timezone.utc):%H:%M} UTC"
    for unit in runs.keys() - {str(r.get("unit"))[:120] for r in rows}:
        del runs[unit]
    return out


def _sick(before: dict[str, int], rows: list[dict[str, Any]]) -> dict[str, str]:
    out = {}
    for c in rows[:200]:
        name, n = str(c["name"])[:120], _count(c.get("restarts"))
        # Docker starts a crashed container again: one with another exit code that stays down was stopped, or cannot be started
        down = c.get("state") == "exited" and c.get("exit_code") not in STOPPED and c.get("restart_policy") not in ("", "no", None)
        why = ("restarts again and again" if c.get("state") == "restarting" or n - before.get(name, n) >= LOOP else "unhealthy" if c.get("health") == "unhealthy"
               else f"stopped with exit code {c.get('exit_code')}" if down else "")
        if why:
            out[name] = why
    return out


def _found(facts: dict[str, Any], old: dict[str, Any], entry: dict[str, Any], now: float) -> tuple[dict[str, str], tuple[str, ...]]:
    """(what does not work according to this report: name -> why, the kinds of names it says something about)"""
    found: dict[str, str] = {}
    kinds = []
    h, rows, ctrs = facts.get("health") or {}, facts.get("restarts") or [], facts.get("containers")
    # (no failed unit, but "degraded" or no state at all: systemctl did not answer in time)
    if h.get("failed_units") or ("failed_units" in h and h.get("system_state", "running") not in ("", "degraded")):
        kinds.append("unit:")
        found.update({f"unit:{str(u)[:120]}": "failed" for u in h["failed_units"][:MAX_NAMES]})
    entry["runs"] = dict(old.get("runs") or {})
    if rows:
        found = {**{f"unit:{u}": why for u, why in _loops(entry["runs"], rows, now).items()}, **found}
    entry["ctr"] = old.get("ctr") or {}
    if ctrs and "unreachable" not in (ctrs.get("runtimes") or {}).values():
        if not ctrs.get("unread"):  # (what an incomplete list does not name can be there all the same)
            kinds.append("container:")
        found.update({f"container:{n}": why for n, why in _sick(entry["ctr"], ctrs.get("containers") or []).items()})
        entry["ctr"] = {str(c["name"])[:120]: _count(c.get("restarts")) for c in (ctrs.get("containers") or [])[:200]} or entry["ctr"]
    return found, tuple(kinds)


def evaluate(db: Session, host: Host, facts: dict[str, Any], settings: dict[str, Any], tell: bool = True) -> None:
    """Compare what a report says about services with the last one. ``tell``: False when the caller reports what is wrong."""
    if settings.get("health_alarms") is False:
        return
    now = time.time()
    before = dict(host.alarm_state or {})
    old = before.get(KEY) or {}
    entry: dict[str, Any] = {}
    found, kinds = _found(facts, old, entry, now)
    accepted = {f"{kind}{i[:120]}" for kind, checks in (("unit:", ("HLT-006", "HLT-007")), ("container:", ("HLT-014",)))
                for i in findings.accepted_items(db, host.id, checks, utcnow())}
    found, was = ({k: v for k, v in x.items() if k not in accepted} for x in (found, old.get("bad") or {}))
    running = {f"unit:{str(r.get('unit'))[:120]}" for r in facts.get("restarts") or [] if r.get("state") == "active"}
    running |= {f"container:{str(c['name'])[:120]}" for c in (facts.get("containers") or {}).get("containers") or []
                if c.get("state") == "running" and c.get("health") != "starting"}
    past = {k: p for k, p in (old.get("past") or {}).items() if now - p[2] < AGAIN_S}
    bad: dict[str, dict[str, Any]] = {}
    new, over = [], []
    for key, why in found.items():
        e = {"since": now, "at": 0, "seen": 0, "told": 0, "n": 0, **(was.get(key) or {}), "why": why, "good": 0}
        told, n, _ = past.get(key, (0, 0, 0))
        if now - e["at"] >= APART_S:
            e["seen"], e["at"] = min(e["seen"] + 1, 2), now
        if not e["told"] and now - told >= QUIET_S and (e["seen"] > 1 or why != "failed" or not tell):
            e["told"], e["n"] = now, n + 1
            new.append(key)
        bad[key] = e
    for key, e in was.items():
        if key in bad:
            continue
        if not key.startswith(kinds) and key not in running:  # this report says nothing about it
            bad[key] = e
        elif e["told"] and (key not in running or e["n"] >= OFTEN) and now - (e["good"] or now) < JOB_S:
            bad[key] = {**e, "good": e["good"] or now}
        elif e["told"]:
            over.append(key)
            past[key] = [e["told"], e["n"], now]
    for key in sorted((k for k, e in bad.items() if e["good"]), key=lambda k: bad[k]["good"])[:-2 * MAX_NAMES]:
        del bad[key]
    entry.update(bad=bad, past=dict(sorted(past.items(), key=lambda kv: kv[1][2])[-6 * MAX_NAMES:]))
    entry = {k: v for k, v in entry.items() if v}
    if active := [k for k, e in bad.items() if not e["good"] and (e["told"] or e["seen"] > 1 or e["why"] != "failed")]:
        since = min(bad[k]["since"] for k in active)
        entry.update(level="warn", title=f"Not working: {_names(active)}", value=None, unit="",
                     since=f"{datetime.fromtimestamp(since, timezone.utc):%Y-%m-%dT%H:%M:%SZ}")
    alarms.store(db, host, before, {**{k: v for k, v in before.items() if k != KEY}, **({KEY: entry} if entry else {})})
    # (what is news was decided above: the cooldown for repetitions has no say in it)
    if new and tell:
        often = {k for k in new if bad[k]["n"] >= OFTEN}
        notify("health", "medium", f"{'Not working' if len(often) < len(new) else 'Keeps failing'} on {host.name}: {_names(new)}",
               "\n".join(f"- {k.replace(':', ' ', 1)}: {bad[k]['why']}{' - again and again: the next message follows when it has worked for 36 hours' if k in often else ''}"
                         for k in new[:20]), host=host.name, dedup_key=f"services:{host.id}:{now}:new", link_path=f"/#/hosts/{host.id}")
    if over and tell:
        notify("health", "low", f"Recovered: {_names(over)} on {host.name}", host=host.name,
               dedup_key=f"services:{host.id}:{now}:over", link_path=f"/#/hosts/{host.id}")


def _names(keys: list[str]) -> str:
    names = [k.split(":", 1)[1] for k in sorted(keys)]
    return ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "")
