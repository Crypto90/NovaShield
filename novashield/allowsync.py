# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The allowlist has the highest priority everywhere: when it changes, the rules NovaShield wrote are written again.

The firewall reads the allowlist at every sync. Web protection, the WAF, the scraper rule and fail2ban carry it in
their own configuration, so the playbook that installed them runs again with the parameters it last succeeded with.
"""
from __future__ import annotations

import logging
from typing import Any

from .db import session_scope
from .models import Host, Job
from .notify import notify

log = logging.getLogger("novashield.allowsync")

PLAYBOOKS = ("nginx_protection", "apache_protection", "web_scraper_block", "waf_modsecurity", "fail2ban")


def installed(db, host_id: int) -> list[tuple[str, dict[str, Any]]]:
    """(playbook, the parameters of its last successful run) for every rule that is in place on the server."""
    out = []
    for pb in PLAYBOOKS:
        last = db.query(Job).filter(Job.host_id == host_id, Job.playbook == pb, Job.status == "success").order_by(Job.id.desc()).first()
        if last is None or str((last.params or {}).get("action") or "install") == "remove":
            continue
        out.append((pb, dict(last.params or {})))
    return out


def reapply(actor: str) -> dict[str, list]:
    """Run the installed rules' playbooks again (they read the allowlist when the job starts). Needs a running loop."""
    from . import engine, gate
    from .remediation import playbooks as pbs
    from .remediation import runner

    plans, manual = [], []
    with session_scope() as db:
        for h in db.query(Host).filter(Host.enabled.is_(True), Host.kind == "linux").order_by(Host.name).all():
            todo = installed(db, h.id)
            if not todo:
                continue
            if not gate.allows(engine.access_of(h), "run"):
                manual.append({"host": h.name, "playbooks": [pb for pb, _ in todo], "reason": "NovaShield may not run playbooks there"})
                continue
            plans += [(h.id, h.name, pb, params) for pb, params in todo]
    started = []
    for hid, name, pb, params in plans:
        try:
            started.append({"host": name, "playbook": pb, "job": runner.start_job(hid, pb, params, actor)})
        except pbs.PlaybookError as exc:
            manual.append({"host": name, "playbooks": [pb], "reason": str(exc)})
    if started or manual:
        lines = [f"- {s['host']}: {s['playbook']} (job #{s['job']})" for s in started]
        lines += [f"- {m['host']}: {', '.join(m['playbooks'])} - by hand: {m['reason']}" for m in manual]
        notify("job", "high" if manual else "low", "Allowlist changed: web rules and fail2ban are written again",
               "The firewall uses the new allowlist at its next sync. These rules carry it in their own configuration:\n" + "\n".join(lines),
               dedup_key="allowsync", link_path="/#/jobs")
    return {"started": started, "manual": manual}
