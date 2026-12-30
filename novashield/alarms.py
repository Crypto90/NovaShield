# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Per-metric resource alarms: disk space and inodes per mount, memory, swap, CPU and load.

Each metric has a warning and a critical level. CPU, load, memory and swap must stay above the
threshold for a while so short spikes do not page you: the warning level for 10 minutes, the critical
level for 2 (both configurable); disks alarm at once. Servers that stream metrics (every 10 seconds
over the realtime connection) are evaluated as the samples arrive, the 5-minute probe covers the rest
(there the critical level takes as long as the warning, and CPU counts as busy only when the load of
the last minute says so too), Windows servers with every scan.
Every change of level is notified once (escalation, de-escalation is silent) and the return to
normal is notified too - when the value is below and was so for most of the time a warning takes: a
short dip does not end an alarm, a short peak does not keep it. Without enough measurements to tell,
an alarm stays what it is. A trend forecast warns days before a disk runs full; that is over when the disk would last twice as
long, or grows half as fast, for a whole day: logs that are rotated at night make every trend go up and down.

The connection tracking table of the firewall (CONNTRACK_WARN, CONNTRACK_CRIT) alarms at once as well: a wave of connections fills it
within a minute or two, and once it is full the server turns new ones away. It is over when the table was emptier for ten minutes:
waves come and go, and one message about all of them is enough.

Health problems without a level (PROBLEMS: they are there or not) are told the same way: when one begins and when it is over.

Each disk can have its own rule (host.options["disk_alarms"][mount]): the global thresholds, its own, or no alarm at
all - for drives that are full by design, such as cold storage. A drive without alarm is also left out of the
"fullest disk" and the forecast, so it cannot hide a system disk that fills up.
"""
from __future__ import annotations

import time
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from .models import HealthSample, Host, utcnow
from .notify import forget, notify
from .scanner.scoring import score

LEVELS = {"ok": 0, "warn": 1, "crit": 2}
SEVERITY = {"warn": "medium", "crit": "high"}
ALL_PARTS = ("disk", "inode", "forecast", "conntrack", "cpu", "load", "mem", "swap")
PEAKS = 0.2  # so much of the time may be above a level that is over
LIVE_PARTS = ("disk", "conntrack", "cpu", "load", "mem", "swap")  # what the 10-second stream measures
PROBE_PARTS_WITH_STREAM = ("disk", "inode", "forecast", "conntrack")  # (the stream of an older gate has no conntrack)
# Percent of the connection tracking table in use. An ordinary day fills a few percent of it, so three quarters mean that something is
# going on while there is still room to act. From 95 % on the kernel itself starts to throw half-open and closing connections out.
CONNTRACK_WARN, CONNTRACK_CRIT = 75.0, 90.0
CONNTRACK_QUIET = timedelta(minutes=10)
CONNTRACK_HELP = ("When this table is full the server turns new connections away, those of real visitors too. The playbook 'Kernel & network "
                  "hardening (sysctl)' makes it as large as the memory allows and lets go of dead connections sooner. If it has done so "
                  "already, there are simply too many connections: Active Shield shows where the attacks come from.")
# the checks that look at what the parts above measure, and at the services and containers of service_alarms.py: each is told on its own
METRICS = ("HLT-001", "HLT-002", "HLT-003", "HLT-004", "HLT-005", "HLT-006", "HLT-007", "HLT-014")
PROBLEMS = ("HLT-010", "HLT-012")  # out of memory, read-only root: probes and scans judge them in the same way


def _level(value: float | None, warn: float, crit: float) -> str:
    if value is None:
        return "ok"
    return "crit" if value >= crit else "warn" if value >= warn else "ok"


def _cpu(s: Any) -> float | None:
    """How busy the CPU is according to a probe: it measures one second, so the load of the last minute has to fit."""
    minute = None if s.load1 is None else 100 * s.load1 / max(1, s.cpu_count or 1)
    return s.cpu_pct if s.cpu_pct is None or minute is None or minute >= 0.9 * s.cpu_pct else minute


def _held(samples: list, get, minutes: float, now: datetime, gap: timedelta) -> tuple[list[float], list[float]]:
    """(the values that show how it was all the time for so many minutes, the values measured within these minutes). Empty when there
    are not enough measurements to say so. ``gap``: of a longer time between two of them nothing is known."""
    start, after = now - timedelta(minutes=minutes), now
    inside: list[float] = []
    older = None
    for s in reversed(samples):
        if after - s.ts > gap:
            return [], inside  # measured again after a while: these say how it is now
        v = get(s)
        if v is None:
            continue
        if s.ts < start:
            older = v
            break
        inside.append(v)
        after = s.ts
    if len(inside) > 1 and (now - after).total_seconds() >= minutes * 60 * 0.6:
        return inside, inside
    # probes are further apart than some windows are long: the newest value before the window counts as well
    return ([*inside, older], inside) if inside and older is not None else ([], [])


def _sustained_level(samples: list, get, warn: float, crit: float, minutes: float, now: datetime, crit_minutes: float,
                     gap: timedelta, prev: str = "ok") -> tuple[str, float | None]:
    """A higher level than before when the value was there for the whole window, a lower one when it is there now and was so for most of
    the window. The critical level may use a shorter window (crit_minutes)."""
    current = get(samples[-1])
    if minutes <= 0:
        return _level(current, warn, crit), current

    def levels(values: list[float]) -> list[str]:
        return sorted((_level(v, warn, crit) for v in values), key=LEVELS.__getitem__)
    held, seen = _held(samples, get, minutes, now, gap)
    level = levels(held)[0] if held else "ok"
    if crit_minutes < minutes and (short := _held(samples, get, crit_minutes, now, gap)[0]) and levels(short)[0] == "crit":
        level = "crit"
    if LEVELS[level] < LEVELS[prev]:
        # (peaks that do not count are shorter than what raises an alarm)
        now_at, most = _level(current, warn, crit), levels(seen)[-1 - int(len(seen) * min(PEAKS, crit_minutes / minutes))] if seen else prev
        level = min(prev, max(now_at, most, key=LEVELS.__getitem__), key=LEVELS.__getitem__)
    return level, current


def disk_forecast(samples: list[HealthSample], now: datetime, least: float = 0.3) -> float | None:
    """Days until the fullest disk reaches 100 %, from the linear trend of the last week (None: it grows by less than ``least``
    percentage points a day)."""
    pts = [((s.ts - now).total_seconds() / 86400.0, float(s.disk_pct)) for s in samples
           if s.disk_pct is not None and s.ts >= now - timedelta(days=7)]
    if len(pts) < 6 or pts[-1][0] - pts[0][0] < 1.0:  # need at least a day of data
        return None
    n = len(pts)
    mx, my = sum(p[0] for p in pts) / n, sum(p[1] for p in pts) / n
    var = sum((p[0] - mx) ** 2 for p in pts)
    if var <= 0:
        return None
    slope = sum((p[0] - mx) * (p[1] - my) for p in pts) / var  # percentage points per day
    if slope < least:
        return None
    return max(0.0, (100.0 - pts[-1][1]) / slope)


MAX_MOUNTS = 50
DISK_MODES = ("default", "custom", "off")
MAX_DISK_RULES = 200


def disk_rule(host: Host, mount: Any) -> dict[str, Any]:
    """{mode: default|custom|off, warn, crit} for one mount of a server."""
    r = ((host.options or {}).get("disk_alarms") or {}).get(str(mount or "")) or {}
    if r.get("mode") == "off":
        return {"mode": "off"}
    if r.get("mode") == "custom":
        try:
            return {"mode": "custom", "warn": float(r["warn"]), "crit": float(r["crit"])}
        except (KeyError, TypeError, ValueError):
            pass
    return {"mode": "default"}


def watched(host: Host, disks: Any) -> list[dict]:
    """The disks that follow the global thresholds - the ones "fullest disk" and the forecast look at."""
    return [d for d in (disks or []) if isinstance(d, dict) and disk_rule(host, d.get("mount"))["mode"] == "default"]


def all_disks(host: Host, live: Any) -> list[dict]:
    """The disks of the live stream, and those it leaves out as the last probe saw them (ZFS and network drives with an older gate,
    network drives that do not answer)."""
    rows = [d for d in (live or []) if isinstance(d, dict)]
    have = {d.get("mount") for d in rows}
    return rows + [d for d in (host.facts or {}).get("disks_now") or [] if isinstance(d, dict) and d.get("mount") not in have]


def fullest(host: Host, disks: Any) -> float:
    return max([float(d.get("pct") or 0) for d in watched(host, disks)] or [0])


def _top(items: Any) -> list[dict]:
    """The fullest file systems only - a server cannot create unlimited alarms with made-up mounts."""
    rows = [d for d in (items or []) if isinstance(d, dict)][:1000]

    def pct(d: dict) -> float:
        try:
            return float(d.get("pct") or 0)
        except (TypeError, ValueError):
            return 0.0
    return sorted(rows, key=pct, reverse=True)[:MAX_MOUNTS]


def store(db: Session, host: Host, before: dict[str, Any], after: dict[str, Any]) -> None:
    """Store what changed between the two in host.alarm_state. The live stream, the probes and the traffic statistics work at the
    same time: what one of them has written meanwhile stays."""
    from . import shield

    changed, gone = {k: v for k, v in after.items() if before.get(k) != v}, before.keys() - after.keys()
    if changed or gone:
        shield._writing(db, host)
        db.refresh(host, ["alarm_state"])
        host.alarm_state = {**{k: v for k, v in (host.alarm_state or {}).items() if k not in gone}, **changed}


def known_health(host: Host) -> str | None:
    """The health status to show: none while no reports arrive (engine.tell_silent)."""
    return None if (host.alarm_state or {}).get("reports") else host.health_status


def awaiting_first_scan(db: Session, host: Host) -> bool:
    """A server that reports for the first time: what is wrong with it is told in one message with the result of its first scan. For two
    hours from its first values on, whenever it was added: a push agent may be installed days later."""
    from . import shield

    if host.last_scan_at is not None or host.scan_told:
        return False
    now = time.time()
    first = float((host.log_cursors or {}).get("first_values") or 0)
    if not 0 < first <= now:
        shield.set_marks(db, host, {"first_values": now})
        return True
    return now - first < 7200


def evaluate(db: Session, host: Host, facts: dict[str, Any], settings: dict[str, Any], now: datetime | None = None,
             samples: list | None = None, parts: tuple[str, ...] = ALL_PARTS, tell: bool = True) -> list[dict[str, Any]]:
    """Update host.alarm_state from the latest measurements and notify level changes. Returns the active alarms.

    ``samples``: the measurements of the live stream to judge sustained levels by (default: the stored ones of probes and scans);
    ``parts``: which alarms this source evaluates (the realtime stream and the probe split the work);
    ``tell``: False when the caller reports what is wrong.
    """
    say = notify if tell else lambda *a, **k: None
    if settings.get("health_alarms") is False:
        return []
    now = now or utcnow()
    s = settings
    minutes = float(s.get("health_sustain_minutes", 10) or 0)
    live = samples is not None
    # how far apart measurements are: every 10 seconds (stream), at every probe, or only with every scan
    every = 1 if live else float(s.get("probe_interval_minutes") or 5) if host.kind != "windows" else float(s.get("scan_interval_minutes") or 360)
    gap = timedelta(minutes=2.5 * every)
    crit_minutes = float(s.get("health_crit_sustain_minutes", 2) or 0)
    if not every <= crit_minutes < minutes:  # two measurements further apart do not tell what was between them
        crit_minutes = minutes
    if not live:
        samples = (db.query(HealthSample).filter(HealthSample.host_id == host.id, HealthSample.online.is_(True),
                                                 HealthSample.ts >= now - timedelta(days=7)).order_by(HealthSample.ts).all())
    found: dict[str, tuple[str, str, float | None, str]] = {}  # key -> (level, title, value, unit text)
    dw, dc = float(s.get("health_disk_warn", 85)), float(s.get("health_disk_crit", 95))
    def armed(items: Any) -> list[dict]:  # drives without alarm never take one of the MAX_MOUNTS places
        return _top([d for d in (items or []) if isinstance(d, dict) and disk_rule(host, d.get("mount"))["mode"] != "off"])

    if "disk" in parts:
        for d in armed(facts.get("disks")):
            if d.get("mount"):
                rule = disk_rule(host, d["mount"])
                w, c = (rule["warn"], rule["crit"]) if rule["mode"] == "custom" else (dw, dc)
                found[f"disk:{d['mount']}"] = (_level(float(d.get("pct") or 0), w, c), f"Disk {d['mount']}", d.get("pct"), "% used")
    if "inode" in parts:
        for d in armed(facts.get("inodes")):
            if d.get("mount") and d.get("size"):
                found[f"inode:{d['mount']}"] = (_level(float(d.get("pct") or 0), dw, dc), f"Inodes {d['mount']}", d.get("pct"), "% used")
    before: dict[str, Any] = dict(host.alarm_state or {})
    state = dict(before)
    health = facts.get("health") or {}
    if "conntrack" in parts and (table := facts.get("conntrack") or health.get("conntrack")):
        lv, told = _level(table["pct"], CONNTRACK_WARN, CONNTRACK_CRIT), state.get("conntrack") or {}
        if told:
            lower = LEVELS[lv] < LEVELS[told["level"]]
            good = (told.get("good") or now.isoformat()) if lower else ""  # since when it is lower
            state["conntrack"] = {**told, "good": good}
            if lower and now - datetime.fromisoformat(good) < CONNTRACK_QUIET:
                lv = told["level"]
        found["conntrack"] = (lv, "Connection tracking table", table["pct"], "% full")
    elif "conntrack" in parts and health and state.pop("conntrack", None):  # the kernel tracks no connections any more
        forget(f"alarm:{host.id}:conntrack")
    for key, title, get, w, c in (
        ("cpu", "CPU", (lambda x: x.cpu_pct) if live else _cpu, float(s.get("health_cpu_warn", 90)), float(s.get("health_cpu_crit", 98))),
        ("load", "Load per core", lambda x: (x.load1 / max(1, x.cpu_count or 1)) if x.load1 is not None else None,
         float(s.get("health_load_warn", 2.0)), float(s.get("health_load_crit", 4.0))),
        ("mem", "Memory", lambda x: x.mem_pct, float(s.get("health_mem_warn", 90)), float(s.get("health_mem_crit", 97))),
        ("swap", "Swap", lambda x: x.swap_pct, float(s.get("health_swap_warn", 50)), float(s.get("health_swap_crit", 90))),
    ):
        if key in parts and samples and now - samples[-1].ts <= gap and get(samples[-1]) is not None:
            lv, val = _sustained_level(samples, get, w, c, minutes, now, crit_minutes, gap, (before.get(key) or {}).get("level", "ok"))
            found[key] = (lv, title, round(val, 2) if isinstance(val, float) else val, "" if key == "load" else "%")
    horizon = float(s.get("health_disk_forecast_days", 7) or 0)
    if horizon > 0 and "forecast" in parts:
        told = state.get("disk_forecast")
        margin = 2 if told else 1
        days = disk_forecast(samples, now, 0.3 / margin)
        filling = days is not None and days < horizon * margin
        if told:
            good = "" if filling else told.get("good") or now.isoformat()  # since when it no longer looks like it
            state["disk_forecast"] = {**told, "good": good}
            filling = not good or now - datetime.fromisoformat(good) < timedelta(days=1)
        found["disk_forecast"] = ("warn" if filling else "ok", "Disk filling up", round(days, 1) if days is not None else None, " days left")

    link = f"/#/hosts/{host.id}"
    for key, (lv, title, val, unit) in found.items():
        prev = (state.get(key) or {}).get("level", "ok")
        shown = f"{val:g}{unit}" if isinstance(val, (int, float)) else ""
        if lv != prev:
            if LEVELS[lv] > LEVELS[prev]:
                held = crit_minutes if lv == "crit" else minutes
                extra = "" if key not in ("cpu", "load", "mem", "swap") or minutes <= 0 else \
                    f" - sustained for {held:g} min" if every <= held else " - in two measurements in a row"
                text = (f"{title} on {host.name}: {shown}{extra}" if key != "disk_forecast" else
                        f"The fullest disk on {host.name} will be full in about {val:g} days at the current rate.")
                if key == "conntrack":
                    text += f" ({table['count']:,} of {table['max']:,} connections). {CONNTRACK_HELP}"
                say("health", SEVERITY[lv], f"{'CRITICAL' if lv == 'crit' else 'Warning'}: {title} {shown} on {host.name}"
                    if key != "disk_forecast" else f"Disk on {host.name} fills up in ~{val:g} days", text, host=host.name,
                    dedup_key=f"alarm:{host.id}:{key}:{lv}", link_path=link)
            elif lv == "ok":
                say("health", "low", f"Recovered: {title} on {host.name}" + (f" ({shown})" if shown and key != "disk_forecast" else ""),
                    f"Back below the warning threshold after {_since(state.get(key), now)}.", host=host.name,
                    dedup_key=f"alarm:{host.id}:{key}:ok", link_path=link)
            if lv == "ok":
                state.pop(key, None)
            else:  # (since: when the alarm began, at whatever level)
                state[key] = {"level": lv, "since": (state.get(key) or {}).get("since") or now.strftime("%Y-%m-%dT%H:%M:%SZ"), "value": val, "title": title, "unit": unit}
        elif lv != "ok":
            state[key] = {**(state.get(key) or {}), "value": val, "title": title, "unit": unit}
        else:
            state.pop(key, None)
    # A mount that disappeared. Only a report that lists all of them tells: the stream of an older gate leaves out ZFS and network
    # drives, and both leave out network drives that do not answer (the collector's note about it).
    if "inode" in parts and not any(str(n).startswith("disk usage:") for n in facts.get("notes") or []):
        listed = tuple(kind for kind, rows in (("disk:", "disks"), ("inode:", "inodes")) if facts.get(rows))
        for key in [k for k in state if k not in found and listed and k.startswith(listed)]:
            state.pop(key)
            forget(f"alarm:{host.id}:{key}")
    store(db, host, before, state)
    return [{"key": k, **v} for k, v in state.items() if v.get("level") in ("warn", "crit")]


def problems(db: Session, host: Host, findings: list[dict[str, Any]], add_up: bool = False, now: datetime | None = None, tell: bool = True) -> None:
    """Update host.alarm_state from the health findings of a probe or scan. A check without a result changes nothing, and an
    accepted risk is no problem. ``add_up``: smaller problems, none of them worth a message, are one when together they make the
    server degraded (only for probes: a scan looks at more than they do, and the two would take turns). ``tell``: see evaluate."""
    say = notify if tell else lambda *a, **k: None
    now, before = now or utcnow(), dict(host.alarm_state or {})
    state = dict(before)
    found = [f for f in findings if f["check_id"] in PROBLEMS]
    if add_up:
        small = [f for f in findings if f["severity"] not in ("critical", "high") and not f["accepted"]]
        bad = [f for f in small if f["status"] == "fail"]
        found.append({"check_id": "several", "title": "Several health problems", "severity": "medium", "accepted": False, "evidence": "",
                      "status": "fail" if score(small) < 90 and any(f["check_id"] not in METRICS for f in bad) else "pass",
                      "detail": "\n".join(f"- {f['title']}: {f['detail'][:120]} {f['evidence'][:100]}" for f in bad[:8])})
    for f in found:
        key, level = f"health:{f['check_id']}", "warn" if f["severity"] == "medium" else "crit"
        if f["status"] == "fail" and not f["accepted"]:
            if key not in state:
                state[key] = {"level": level, "since": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "value": None, "title": f["title"], "unit": ""}
                say("health", f["severity"], f"{f['title']} on {host.name}", f"{f['detail']} {f['evidence'][:200]}".strip(), host=host.name,
                    dedup_key=f"health:{host.id}:{f['check_id']}:{level}", link_path=f"/#/hosts/{host.id}")
        elif was := state.pop(key, None):
            if f["status"] == "pass":
                say("health", "low", f"Recovered: {f['title']} on {host.name}", f"Over after {_since(was, now)}.", host=host.name,
                    dedup_key=f"health:{host.id}:{f['check_id']}:ok", link_path=f"/#/hosts/{host.id}")
    store(db, host, before, state)


def resources(host: Host, settings: dict[str, Any], sample: Any = None, live: dict[str, Any] | None = None,
              summary: dict[str, Any] | None = None, now: datetime | None = None) -> dict[str, Any] | None:
    """What a server uses right now, for the overview of many servers: CPU, memory, swap, the fullest disk, load per
    core and uptime, each with its level (ok / warn / crit) by the health thresholds.

    ``live``: realtime.live() of the server (10-second samples while it streams); ``sample``: its latest stored
    HealthSample (probe / scan) otherwise. None when nothing was ever measured."""
    now = now or utcnow()
    s, summary = settings, summary or {}
    points = (live or {}).get("points") or []
    out: dict[str, Any]
    if points and (live or {}).get("connected", True):
        p = points[-1]
        disks = sorted(watched(host, all_disks(host, (live or {}).get("disks"))), key=lambda d: -float(d.get("pct") or 0))
        out = {"source": "live", "ts": p.get("t"), "cpu": p.get("cpu"), "mem": p.get("mem"), "swap": p.get("swap"),
               "disk": disks[0]["pct"] if disks else p.get("disk"), "disk_mount": disks[0]["mount"] if disks else "",
               "load": p.get("load"), "cpus": (live or {}).get("cpus")}
    elif sample is not None:
        out = {"source": "probe", "ts": sample.ts.strftime("%Y-%m-%dT%H:%M:%SZ") if sample.ts else None,
               "cpu": sample.cpu_pct, "mem": sample.mem_pct, "swap": sample.swap_pct, "disk": sample.disk_pct,
               "disk_mount": "", "load": sample.load1, "cpus": sample.cpu_count}
        out["stale"] = bool(sample.ts and now - sample.ts > timedelta(minutes=max(30, 3 * float(s.get("probe_interval_minutes", 5) or 5))))
    else:
        return None
    if not out.get("disk_mount"):  # the fullest mount the disk alarms know of
        mounts = [(v.get("value") or 0, k[5:]) for k, v in (host.alarm_state or {}).items() if k.startswith("disk:") and isinstance(v, dict)]
        if mounts:
            out["disk_mount"] = max(mounts)[1]
    cpus = out.get("cpus") or summary.get("nproc")
    out["cpus"] = cpus
    out["load_per_core"] = round(out["load"] / max(1, cpus or 1), 2) if out.get("load") is not None else None
    out["mem_total_mb"] = summary.get("mem_total_mb")
    out["uptime_s"] = summary.get("uptime_s")
    out["levels"] = {
        "cpu": _level(out.get("cpu"), float(s.get("health_cpu_warn", 90)), float(s.get("health_cpu_crit", 98))),
        "mem": _level(out.get("mem"), float(s.get("health_mem_warn", 90)), float(s.get("health_mem_crit", 97))),
        "swap": _level(out.get("swap"), float(s.get("health_swap_warn", 50)), float(s.get("health_swap_crit", 90))),
        "disk": _level(out.get("disk"), float(s.get("health_disk_warn", 85)), float(s.get("health_disk_crit", 95))),
        "load": _level(out.get("load_per_core"), float(s.get("health_load_warn", 2.0)), float(s.get("health_load_crit", 4.0))),
    }
    # a sustained alarm that is on right now outranks a single sample below the threshold
    for key in ("cpu", "mem", "swap", "load"):
        lv = ((host.alarm_state or {}).get(key) or {}).get("level")
        if lv in LEVELS and LEVELS[lv] > LEVELS[out["levels"][key]]:
            out["levels"][key] = lv
    for key, v in (host.alarm_state or {}).items():  # a drive with its own thresholds that is over them
        if key.startswith("disk:") and isinstance(v, dict) and LEVELS.get(v.get("level"), 0) > LEVELS[out["levels"]["disk"]]:
            out["levels"]["disk"] = v["level"]
    out["worst"] = max(out["levels"].values(), key=lambda lv: LEVELS[lv])
    return out


def _since(entry: dict | None, now: datetime) -> str:
    try:
        start = datetime.strptime((entry or {}).get("since", ""), "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return "a while"
    mins = int((now - start).total_seconds() // 60)
    return f"{mins} min" if mins < 120 else f"{mins // 60} h"
