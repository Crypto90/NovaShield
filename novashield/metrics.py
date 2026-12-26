# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Prometheus metrics (text exposition format) for Grafana & co.

GET /api/metrics with an API token (a read-only one is enough):

    scrape_configs:
      - job_name: novashield
        scheme: https
        metrics_path: /api/metrics
        authorization: {credentials: ns_...}
        tls_config: {insecure_skip_verify: true}   # NovaShield's own certificate; or ca_file
        static_configs: [{targets: ["novashield.lan:8443"]}]

The scraper must be inside NovaShield's admin networks like every other API client.
"""
from __future__ import annotations

import time
from datetime import timedelta
from typing import Any, Iterable

from sqlalchemy import func
from sqlalchemy.orm import Session

from . import shield
from .models import HealthSample, Host, Job, Monitor, Scan, ThreatEvent, ThreatIP, utcnow


def _esc(value: Any) -> str:
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _num(value: Any) -> str | None:
    try:
        return f"{float(value):g}"
    except (ArithmeticError, TypeError, ValueError):  # what one server reported must not take the metrics of all away
        return None


class _Out:
    def __init__(self) -> None:
        self.lines: list[str] = []
        self.declared: set[str] = set()

    def metric(self, name: str, kind: str, help_: str, samples: Iterable[tuple[dict[str, Any], float | int | None]]) -> None:
        name = f"novashield_{name}"
        rows = [(labels, n) for labels, v in samples if (n := _num(v)) is not None]
        if name not in self.declared:
            self.lines += [f"# HELP {name} {help_}", f"# TYPE {name} {kind}"]
            self.declared.add(name)
        for labels, v in rows:
            lab = ",".join(f'{k}="{_esc(val)}"' for k, val in labels.items())
            self.lines.append(f"{name}{{{lab}}} {v}" if lab else f"{name} {v}")

    def text(self) -> str:
        return "\n".join(self.lines) + "\n"


def render(db: Session) -> str:
    from . import __version__, findings, gate, realtime, release
    from .api.host_routes import fleet_row
    from .settings_store import get_setting

    o = _Out()
    now = utcnow()
    rel = release.load()
    o.metric("info", "gauge", "NovaShield build", [({"version": __version__, "gate": gate.version(),
                                                     "release_key": rel["key_id"] if rel else ""}, 1)])
    hosts = db.query(Host).order_by(Host.name).all()
    rt = realtime.status()
    realtime_on = get_setting(db, "realtime_enabled") is not False

    def lab(h: Host, **extra: Any) -> dict[str, Any]:
        return {"host": h.name, "kind": h.kind, **extra}

    o.metric("host_up", "gauge", "1 if the system is online", [(lab(h), 1 if h.status == "online" else 0) for h in hosts])
    o.metric("host_enabled", "gauge", "1 if monitoring is enabled", [(lab(h), 1 if h.enabled else 0) for h in hosts])
    o.metric("host_security_score", "gauge", "security score 0-100", [(lab(h), h.score) for h in hosts])
    o.metric("host_health_score", "gauge", "health score 0-100", [(lab(h), h.health_score) for h in hosts])
    o.metric("host_last_scan_timestamp_seconds", "gauge", "time of the last scan",
             [(lab(h), h.last_scan_at.timestamp() if h.last_scan_at else None) for h in hosts])

    # latest health sample per host (the 10-second live data when a stream is up)
    latest: dict[int, HealthSample] = {}
    sub = (db.query(HealthSample.host_id, func.max(HealthSample.id)).filter(HealthSample.ts >= now - timedelta(hours=2))
           .group_by(HealthSample.host_id).all())
    ids = [i for _, i in sub]
    if ids:
        for s in db.query(HealthSample).filter(HealthSample.id.in_(ids)).all():
            latest[s.host_id] = s
    by_id = {h.id: h for h in hosts}
    for metric, attr, help_ in (("cpu_percent", "cpu_pct", "CPU usage"), ("memory_percent", "mem_pct", "memory usage"),
                                ("swap_percent", "swap_pct", "swap usage"), ("disk_percent", "disk_pct", "fullest file system"),
                                ("load1", "load1", "1-minute load average"), ("failed_units", "failed_units", "failed systemd units")):
        o.metric(f"host_{metric}", "gauge", help_,
                 [(lab(by_id[hid]), getattr(s, attr)) for hid, s in latest.items() if hid in by_id])

    # open findings and fixable vulnerabilities of the latest scan
    scans: dict[int, Scan] = {}
    sub = db.query(Scan.host_id, func.max(Scan.id)).filter(Scan.status == "done").group_by(Scan.host_id).all()
    ids = [i for _, i in sub]
    if ids:
        for s in db.query(Scan).filter(Scan.id.in_(ids)).all():
            scans[s.host_id] = s
    fnd, vul, upd = [], [], []
    for hid, s in scans.items():
        h = by_id.get(hid)
        if h is None:
            continue
        summ = s.summary or {}
        for sev, n in (summ.get("counts") or {}).items():
            fnd.append((lab(h, severity=sev), n))
        for sev, n in (summ.get("vuln_counts") or {}).items():
            vul.append((lab(h, severity=sev), n))
        upd.append((lab(h), summ.get("security_updates")))
    o.metric("host_findings", "gauge", "failed checks of the latest scan", fnd)
    o.metric("host_fixable_vulnerabilities", "gauge", "CVEs with a fixed version available", vul)
    o.metric("host_security_updates", "gauge", "pending security updates", upd)

    # NovaShield's access to the servers
    servers = [h for h in hosts if h.kind in ("linux", "windows")]
    accepted = findings.accepted_checks(db)
    rows = [fleet_row(h, rel, rt, now, realtime_on, accepted.get(h.id, ())) for h in servers]
    o.metric("host_access", "gauge", "how NovaShield reaches the server (1 for the current mode)",
             [({"host": r["name"], "mode": r["mode"], "tier": r["tier"]}, 1) for r in rows])
    o.metric("host_gate_current", "gauge", "1 if the server runs the current gate",
             [({"host": r["name"]}, 1 if r["gate_current"] else 0) for r in rows if r["mode"] in ("gate", "agent")])
    o.metric("host_release_key_pinned", "gauge", "1 if the server checks gate updates against NovaShield's release key",
             [({"host": r["name"]}, 1 if r["release_ok"] else 0) for r in rows if r["mode"] in ("gate", "agent")])
    o.metric("host_shield_active", "gauge", "1 if the Active Shield is loaded and confirmed",
             [({"host": r["name"]}, 1 if r["shield_status"] == "active" else 0) for r in rows if r["shield_enabled"]])
    o.metric("host_live", "gauge", "1 if the live stream (or push agent) delivers data",
             [({"host": r["name"]}, 1 if (r["agent_alive"] if r["mode"] == "agent" else r["live"]) else 0)
              for r in rows if r["kind"] == "linux"])
    o.metric("host_attention", "gauge", "points that need attention (Fleet state)",
             [({"host": r["name"]}, len(r["issues"])) for r in rows])

    # Active Shield
    o.metric("shield_blocked_addresses", "gauge", "addresses blocked fleet-wide right now",
             [({}, db.query(ThreatIP).filter(ThreatIP.status == "blocked").count())])
    o.metric("shield_known_attackers", "gauge", "addresses in the threat database",
             [({}, db.query(ThreatIP).count())])
    since = now - timedelta(hours=24)
    rows24 = db.query(ThreatEvent.kind, func.sum(ThreatEvent.count)).filter(ThreatEvent.ts >= since, shield.ATTACKS).group_by(ThreatEvent.kind).all()
    o.metric("attack_events_24h", "gauge", "attack events in the last 24 hours", [({"kind": k}, n or 0) for k, n in rows24])

    # jobs, monitors, AI
    o.metric("jobs", "gauge", "remediation jobs by status",
             [({"status": st}, n) for st, n in db.query(Job.status, func.count(Job.id)).group_by(Job.status).all()])
    mons = db.query(Monitor).filter(Monitor.enabled.is_(True)).all()
    o.metric("monitor_up", "gauge", "1 if the uptime monitor is up", [({"monitor": m.name, "kind": m.kind}, 1 if m.status == "up" else 0)
                                                                       for m in mons if m.status in ("up", "down")])
    o.metric("monitor_latency_ms", "gauge", "latency of the last check", [({"monitor": m.name, "kind": m.kind}, m.last_latency_ms)
                                                                         for m in mons])
    from . import ai

    t = time.time()
    o.metric("ai_actions_last_hour", "gauge", "actions the AI Autopilot executed in the last hour",
             [({}, sum(1 for x in ai._action_times if t - x < 3600))])
    o.metric("ai_incidents_last_hour", "gauge", "incidents the AI Autopilot triaged in the last hour",
             [({}, sum(1 for x in ai._incident_times if t - x < 3600))])
    return o.text()
