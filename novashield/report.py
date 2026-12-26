# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Weekly security report: what changed, what was blocked, what needs attention.

Used by the printable report page, the e-mail (HTML) and a one-line push summary.
"""
from __future__ import annotations

import html
import logging
from collections import Counter
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session

from . import findings, shield
from .models import (AIIncident, Finding, HoneypotSession, Host, Job, Monitor, Scan, Setting, ThreatEvent, ThreatIP,
                     utcnow)

log = logging.getLogger("novashield.report")


def _iso(d: datetime | None) -> str | None:
    return d.strftime("%Y-%m-%dT%H:%M:%SZ") if d else None


def _failing(db: Session, scan_id: int) -> dict[str, tuple[str, str]]:
    return {f.check_id: (f.title, f.severity) for f in db.query(Finding).filter(
        Finding.scan_id == scan_id, Finding.status == "fail", Finding.accepted.is_(False), Finding.category != "health").all()}


def build(db: Session, days: int = 7) -> dict[str, Any]:
    from . import monitors

    end = utcnow()
    start = end - timedelta(days=days)
    hosts_out = []
    new_total, fixed_total = 0, 0
    crit_open = high_open = open_changes = 0
    sec_updates = crit_cves = 0
    certs = []
    for h in db.query(Host).order_by(Host.name).all():
        latest = db.query(Scan).filter(Scan.host_id == h.id, Scan.status == "done").order_by(Scan.id.desc()).first()
        if latest is None:
            continue
        base = db.query(Scan).filter(Scan.host_id == h.id, Scan.status == "done", Scan.started_at <= start).order_by(Scan.id.desc()).first()
        cur = _failing(db, latest.id)
        baseline = base is not None and db.query(Finding.id).filter(Finding.scan_id == base.id).first() is not None
        prev = _failing(db, base.id) if baseline else {}
        new = [{"check_id": k, "title": t, "severity": s} for k, (t, s) in cur.items()
               if baseline and k not in prev and s in ("critical", "high")]
        fixed = [{"check_id": k, "title": t, "severity": s} for k, (t, s) in prev.items() if k not in cur]
        new_total += len(new)
        fixed_total += len(fixed)
        changed = findings.changes(db, h.id, start)
        open_changes += sum(c["open"] for c in changed)
        summ = latest.summary or {}
        counts = summ.get("counts", {})
        crit_open += counts.get("critical", 0)
        high_open += counts.get("high", 0)
        sec_updates += summ.get("security_updates", 0) or 0
        crit_cves += (summ.get("vuln_counts") or {}).get("critical", 0)
        for t in ((latest.facts or {}).get("external") or {}).get("tls", []) or []:
            if t.get("days_left") is not None and t["days_left"] < 30:
                certs.append({"host": h.name, "name": t.get("host"), "days_left": t["days_left"]})
        hosts_out.append({"id": h.id, "name": h.name, "kind": h.kind, "grade": latest.grade, "score": latest.score,
                          "score_before": base.score if base else None,
                          "delta": (latest.score - base.score) if base and latest.score is not None and base.score is not None else None,
                          "critical": counts.get("critical", 0), "high": counts.get("high", 0),
                          "new": new[:8], "fixed": fixed[:8], "fixed_count": len(fixed), "status": h.status,
                          "changes": changed[:12], "changes_count": len(changed)})
    scored = [x for x in hosts_out if x["score"] is not None]
    before = [x for x in hosts_out if x["score_before"] is not None]
    fleet = round(sum(x["score"] for x in scored) / len(scored)) if scored else None
    fleet_before = round(sum(x["score_before"] for x in before) / len(before)) if before else None

    recent = and_(ThreatEvent.ts >= start, shield.ATTACKS)  # added up by the database: there may be very many
    kinds = Counter(dict(db.query(ThreatEvent.kind, func.sum(ThreatEvent.count)).filter(recent).group_by(ThreatEvent.kind).all()))
    # (not as "count distinct": SQLite would go through the index of all events ever stored)
    ips = len({ip for ip, in db.query(ThreatEvent.ip).filter(recent).yield_per(10000)})
    countries = Counter(dict(db.query(ThreatIP.country, func.count(ThreatIP.id)).filter(
        ThreatIP.last_seen >= start, ThreatIP.country != "", ThreatIP.ip.in_(select(ThreatEvent.ip).where(recent))).group_by(ThreatIP.country).all()))
    blocked = db.query(ThreatIP).filter(ThreatIP.last_seen >= start, ThreatIP.block_count > 0).count()

    mons = []
    for m in db.query(Monitor).order_by(Monitor.name).all():
        mons.append({"id": m.id, "name": m.name, "status": m.status, "uptime": monitors.uptime(db, m.id, start),
                     "incidents": len(monitors.incidents(db, m.id, days=min(days, 7)))})
    jobs = Counter(j.status for j in db.query(Job).filter(Job.started_at >= start).all())
    return {
        "period": {"start": _iso(start), "end": _iso(end), "days": days},
        "fleet": {"score": fleet, "score_before": fleet_before, "delta": (fleet - fleet_before) if fleet is not None and fleet_before is not None else None,
                  "systems": len(hosts_out), "critical_open": crit_open, "high_open": high_open,
                  "new_findings": new_total, "fixed_findings": fixed_total,
                  "security_updates": sec_updates, "critical_cves": crit_cves, "open_changes": open_changes},
        "hosts": sorted(hosts_out, key=lambda x: (x["score"] if x["score"] is not None else 999)),
        "attacks": {"events": sum(kinds.values()), "ips": ips, "blocked": blocked, "by_kind": kinds.most_common(8),
                    "countries": countries.most_common(8),
                    "honeypot_sessions": db.query(HoneypotSession).filter(HoneypotSession.started_at >= start).count()},
        "monitors": mons,
        "jobs": dict(jobs),
        "ai_incidents": db.query(AIIncident).filter(AIIncident.created_at >= start).count(),
        "certs": sorted(certs, key=lambda c: c["days_left"]),
    }


def summary_line(r: dict[str, Any]) -> str:
    f, a = r["fleet"], r["attacks"]
    parts = []
    if f["score"] is not None:
        parts.append(f"fleet score {f['score']}" + (f" ({f['delta']:+d})" if f.get("delta") else ""))
    parts.append(f"{a['events']:,} attack events from {a['ips']:,} IPs, {a['blocked']:,} blocked")
    parts.append(f"{f['new_findings']} new / {f['fixed_findings']} fixed findings")
    if f["critical_open"] or f["high_open"]:
        parts.append(f"open: {f['critical_open']} critical, {f['high_open']} high")
    if f["open_changes"]:
        parts.append(f"{f['open_changes']} change(s) nobody has confirmed")
    ups = [m["uptime"] for m in r["monitors"] if m["uptime"] is not None]
    if ups:
        parts.append(f"uptime {min(ups):.2f}% (worst site)")
    return "; ".join(parts)


def render_html(r: dict[str, Any], link: str = "") -> str:
    """E-mail friendly HTML (inline styles, tables)."""
    e = html.escape
    f, a = r["fleet"], r["attacks"]
    delta = f.get("delta")
    dtxt = "" if delta in (None, 0) else (f' <span style="color:{"#16a34a" if delta > 0 else "#dc2626"}">({delta:+d})</span>')

    def kpi(label: str, value: str) -> str:
        return (f'<td style="padding:10px 14px;background:#f4f3ff;border-radius:8px"><div style="font-size:11px;color:#6b6b8a;'
                f'text-transform:uppercase;letter-spacing:.08em">{e(label)}</div><div style="font-size:22px;font-weight:700;color:#1e1b4b">{value}</div></td>')

    def host_row(h: dict[str, Any]) -> str:
        score = f"{e(h['grade'] or '-')} {h['score'] if h['score'] is not None else ''}"
        if h["delta"]:
            score += f" ({h['delta']:+d})"
        changes = "<br>".join([e(f"NEW {x['severity']}: {x['title']}") for x in h["new"][:3]]
                              + [e(f"{'NOT CONFIRMED' if c['open'] else 'changed'}, {c['at'][:10]}: {c['title']}: {c['what'][:90]}") for c in h["changes"][:4]]
                              + ([f"... and {h['changes_count'] - 4} more changes"] if h["changes_count"] > 4 else []))
        if h["fixed_count"]:
            changes += f'<br><span style="color:#16a34a">{h["fixed_count"]} fixed</span>'
        td = '<td style="padding:6px 8px;border-bottom:1px solid #eee'
        return (f'<tr>{td}"><b>{e(h["name"])}</b></td>{td}">{score}</td>{td};color:#dc2626">{h["critical"] or ""}</td>'
                f'{td};color:#ea580c">{h["high"] or ""}</td>{td};font-size:12px">{changes}</td></tr>')

    def mon_row(m: dict[str, Any]) -> str:
        up = "-" if m["uptime"] is None else f"{m['uptime']:.2f}%"
        return f'<tr><td style="padding:4px 8px">{e(m["name"])}</td><td style="padding:4px 8px">{up}</td><td style="padding:4px 8px">{m["incidents"]} outage(s)</td></tr>'

    rows = "".join(host_row(h) for h in r["hosts"])
    mons = "".join(mon_row(m) for m in r["monitors"])
    kinds = ", ".join(f"{e(k)} {v:,}" for k, v in a["by_kind"][:6]) or "none"
    ctry = ", ".join(f"{e(k)} {v}" for k, v in a["countries"][:6]) or "-"
    certs = "".join(f"<li>{e(c['name'] or c['host'])}: {c['days_left']} days</li>" for c in r["certs"][:10])
    return f"""<!DOCTYPE html><html><body style="margin:0;background:#f6f6fb;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#1f2937">
<table width="100%" cellpadding="0" cellspacing="0"><tr><td align="center" style="padding:24px">
<table width="680" cellpadding="0" cellspacing="0" style="background:#fff;border-radius:14px;overflow:hidden">
<tr><td style="background:linear-gradient(135deg,#1e1b4b,#4c1d95 60%,#0e7490);background-color:#2e1065;padding:22px 26px;color:#fff">
<div style="font-size:12px;letter-spacing:.18em;opacity:.8">NOVASHIELD</div><div style="font-size:22px;font-weight:700">Weekly security report</div>
<div style="font-size:13px;opacity:.85">{e(r["period"]["start"][:10])} - {e(r["period"]["end"][:10])}</div></td></tr>
<tr><td style="padding:20px 26px"><table cellspacing="8" cellpadding="0"><tr>
{kpi("Fleet score", (str(f["score"]) if f["score"] is not None else "-") + dtxt)}{kpi("Attacks", f'{a["events"]:,}')}{kpi("Blocked IPs", f'{a["blocked"]:,}')}{kpi("Fixed", str(f["fixed_findings"]))}
</tr></table>
<p style="font-size:14px">Open: <b style="color:#dc2626">{f["critical_open"]} critical</b>, <b style="color:#ea580c">{f["high_open"]} high</b> findings ·
{f["new_findings"]} new high/critical this week · {f["security_updates"]} security updates pending · {f["critical_cves"]} critical CVEs.</p>
<h3 style="margin:18px 0 6px">Systems</h3><table width="100%" cellspacing="0" style="font-size:13px;border-collapse:collapse">
<tr style="text-align:left;color:#6b6b8a;font-size:11px"><th style="padding:6px 8px">SYSTEM</th><th style="padding:6px 8px">SCORE</th><th style="padding:6px 8px">CRIT</th><th style="padding:6px 8px">HIGH</th><th style="padding:6px 8px">CHANGES</th></tr>{rows}</table>
<h3 style="margin:18px 0 6px">Attacks</h3><p style="font-size:13px">{a["events"]:,} events from {a["ips"]:,} addresses · {a["honeypot_sessions"]} honeypot sessions<br>By type: {kinds}<br>Top origins: {ctry}</p>
{f'<h3 style="margin:18px 0 6px">Uptime</h3><table style="font-size:13px">{mons}</table>' if mons else ""}
{f'<h3 style="margin:18px 0 6px">Certificates expiring soon</h3><ul style="font-size:13px">{certs}</ul>' if certs else ""}
<p style="font-size:13px;color:#6b6b8a">Automation: {sum(r["jobs"].values())} jobs ({r["jobs"].get("success", 0)} succeeded, {r["jobs"].get("failed", 0)} failed) · AI incidents: {r["ai_incidents"]}</p>
{f'<p><a href="{e(link)}" style="display:inline-block;background:#7c5cff;color:#fff;padding:10px 16px;border-radius:8px;text-decoration:none">Open the full report</a></p>' if link else ""}
</td></tr></table></td></tr></table></body></html>"""


def send(db: Session, days: int = 7) -> dict[str, Any]:
    from .notify import notify
    from .settings_store import get_setting

    r = build(db, days)
    public = (get_setting(db, "public_url") or "").rstrip("/")
    notify("report", "info", "Weekly security report", summary_line(r), dedup_key=f"report:{r['period']['end'][:10]}",
           link_path="/#/report", html_body=render_html(r, f"{public}/#/report" if public else ""))
    return r


def due(db: Session, settings: dict[str, Any], now_local: datetime) -> bool:
    """Weekly on the configured weekday/hour (server local time), once per ISO week."""
    if not settings.get("report_weekly", True):
        return False
    if now_local.isoweekday() != int(settings.get("report_day", 1) or 1) or now_local.hour < int(settings.get("report_hour", 8) or 0):
        return False
    week = now_local.strftime("%G-W%V")
    row = db.get(Setting, "_report_last_week")
    if row is not None and row.value == week:
        return False
    if row is None:
        db.add(Setting(key="_report_last_week", value=week))
    else:
        row.value = week
    return True
