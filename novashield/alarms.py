# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Per-metric resource alarms: disk space and inodes per mount, memory, swap, CPU and load.

Each metric has a warning and a critical level. CPU, load, memory and swap must stay above the
threshold for a while so short spikes do not page you: the warning level for 10 minutes, the critical
level for 2 (both configurable); disks alarm at once. Servers that stream metrics (every 10 seconds
over the realtime connection) are evaluated as the samples arrive, the 5-minute probe covers the rest.
Every change of level is notified once (escalation, de-escalation is silent) and the return to
normal is notified too. A trend forecast warns days before a disk runs full.

Each disk can have its own rule (host.options["disk_alarms"][mount]): the global thresholds, its own, or no alarm at
all - for drives that are full by design, such as cold storage. A drive without alarm is also left out of the
"fullest disk" and the forecast, so it cannot hide a system disk that fills up.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from .models import HealthSample, Host, utcnow
from .notify import notify

LEVELS = {"ok": 0, "warn": 1, "crit": 2}
SEVERITY = {"warn": "medium", "crit": "high"}
ALL_PARTS = ("disk", "inode", "forecast", "cpu", "load", "mem", "swap")
LIVE_PARTS = ("disk", "cpu", "load", "mem", "swap")  # what the 10-second stream measures
PROBE_PARTS_WITH_STREAM = ("disk", "inode", "forecast")


def _level(value: float | None, warn: float, crit: float) -> str:
    if value is None:
        return "ok"
    return "crit" if value >= crit else "warn" if value >= warn else "ok"


def _held(samples: list, get, warn: float, crit: float, minutes: float, now: datetime) -> str | None:
    """Lowest level over the window, or None when there is not enough history to call it sustained."""
    window = [s for s in samples if s.ts >= now - timedelta(minutes=minutes) and get(s) is not None]
    if len(window) < 2 or (now - window[0].ts).total_seconds() < minutes * 60 * 0.6:
        return None
    return min((_level(get(s), warn, crit) for s in window), key=lambda lv: LEVELS[lv])


def _sustained_level(samples: list, get, warn: float, crit: float, minutes: float, now: datetime,
                     crit_minutes: float | None = None) -> tuple[str, float | None]:
    """Level that held for the whole window. The critical level may use a shorter window (crit_minutes)."""
    if not samples:
        return "ok", None
    current = get(samples[-1])
    if minutes <= 0:
        return _level(current, warn, crit), current
    level = _held(samples, get, warn, crit, minutes, now) or "ok"
    if crit_minutes is not None and 0 < crit_minutes < minutes and level != "crit":
        if _held(samples, get, warn, crit, crit_minutes, now) == "crit":
            level = "crit"
    return level, current


def disk_forecast(samples: list[HealthSample], now: datetime) -> float | None:
    """Days until the fullest disk reaches 100 %, from the linear trend of the last week (None = not filling up)."""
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
    if slope < 0.3:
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


def evaluate(db: Session, host: Host, facts: dict[str, Any], settings: dict[str, Any], now: datetime | None = None,
             samples: list | None = None, parts: tuple[str, ...] = ALL_PARTS) -> list[dict[str, Any]]:
    """Update host.alarm_state from the latest measurements and notify level changes. Returns the active alarms.

    ``samples``: measurements to judge sustained levels by (default: the stored 5-minute samples);
    ``parts``: which alarms this source evaluates (the realtime stream and the probe split the work).
    """
    if settings.get("health_alarms") is False:
        return []
    now = now or utcnow()
    s = settings
    minutes = float(s.get("health_sustain_minutes", 10) or 0)
    crit_minutes = float(s.get("health_crit_sustain_minutes", 2) or 0)
    if samples is None:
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
    recent = [x for x in samples if x.ts >= now - timedelta(minutes=max(minutes, 1) * 2)]
    for key, title, get, w, c in (
        ("cpu", "CPU", lambda x: x.cpu_pct, float(s.get("health_cpu_warn", 90)), float(s.get("health_cpu_crit", 98))),
        ("load", "Load per core", lambda x: (x.load1 / max(1, x.cpu_count or 1)) if x.load1 is not None else None,
         float(s.get("health_load_warn", 2.0)), float(s.get("health_load_crit", 4.0))),
        ("mem", "Memory", lambda x: x.mem_pct, float(s.get("health_mem_warn", 90)), float(s.get("health_mem_crit", 97))),
        ("swap", "Swap", lambda x: x.swap_pct, float(s.get("health_swap_warn", 50)), float(s.get("health_swap_crit", 90))),
    ):
        if key in parts and recent and get(recent[-1]) is not None:
            lv, val = _sustained_level(recent, get, w, c, minutes, now, crit_minutes)
            found[key] = (lv, title, round(val, 2) if isinstance(val, float) else val, "" if key == "load" else "%")
    days = disk_forecast(samples, now) if "forecast" in parts else None
    horizon = float(s.get("health_disk_forecast_days", 7) or 0)
    if horizon > 0 and "forecast" in parts:
        lv = "warn" if days is not None and days < horizon else "ok"
        found["disk_forecast"] = (lv, "Disk filling up", round(days, 1) if days is not None else None, " days left")

    state: dict[str, Any] = dict(host.alarm_state or {})
    link = f"/#/hosts/{host.id}"
    for key, (lv, title, val, unit) in found.items():
        prev = (state.get(key) or {}).get("level", "ok")
        shown = f"{val:g}{unit}" if isinstance(val, (int, float)) else ""
        if lv != prev:
            if LEVELS[lv] > LEVELS[prev]:
                held = crit_minutes if lv == "crit" and 0 < crit_minutes < minutes else minutes
                extra = f" - sustained for {held:g} min" if key in ("cpu", "load", "mem", "swap") and minutes > 0 else ""
                text = (f"{title} on {host.name}: {shown}{extra}" if key != "disk_forecast" else
                        f"The fullest disk on {host.name} will be full in about {val:g} days at the current rate.")
                notify("health", SEVERITY[lv], f"{'CRITICAL' if lv == 'crit' else 'Warning'}: {title} {shown} on {host.name}"
                       if key != "disk_forecast" else f"Disk on {host.name} fills up in ~{val:g} days", text, host=host.name,
                       dedup_key=f"alarm:{host.id}:{key}:{lv}", link_path=link)
            elif lv == "ok":
                notify("health", "low", f"Recovered: {title} on {host.name}" + (f" ({shown})" if shown and key != "disk_forecast" else ""),
                       f"Back below the warning threshold after {_since(state.get(key), now)}.", host=host.name,
                       dedup_key=f"alarm:{host.id}:{key}:ok", link_path=link)
            if lv == "ok":
                state.pop(key, None)
            else:
                state[key] = {"level": lv, "since": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "value": val, "title": title, "unit": unit}
        elif lv != "ok":
            state[key] = {**(state.get(key) or {}), "value": val, "title": title, "unit": unit}
        else:
            state.pop(key, None)
    gone = tuple(p + ":" for p in ("disk", "inode") if p in parts)
    for key in [k for k in state if k not in found and gone and k.startswith(gone)]:
        state.pop(key)  # a mount that disappeared
    host.alarm_state = state
    return [{"key": k, **v} for k, v in state.items() if v.get("level") in ("warn", "crit")]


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
        disks = sorted(watched(host, (live or {}).get("disks")), key=lambda d: -float(d.get("pct") or 0))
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
