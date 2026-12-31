# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The allowlist has the highest priority everywhere: when it changes, the rules NovaShield wrote are written again.

The firewall reads the allowlist at every sync. Web protection, the WAF, the scraper rule and fail2ban carry it in
their own configuration, so the playbook that installed them runs again with the parameters it last succeeded with. The WAF
has it in a file of its own: only that is written, a policy that waits for its roll-out stays where it is.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any

from .db import session_scope
from .models import Host, Job
from .notify import notify

log = logging.getLogger("novashield.allowsync")

PLAYBOOKS = ("nginx_protection", "apache_protection", "web_scraper_block", "waf_modsecurity", "fail2ban", "visitor_check")
GROUP = 5  # servers at the same time, once it worked on one
DONE = ("success", "not_applicable")
_tasks: set[asyncio.Task] = set()


def installed(db, host_id: int) -> list[tuple[str, dict[str, Any]]]:
    """(playbook, the parameters of its last successful run) for every rule that is in place on the server."""
    out = []
    for pb in PLAYBOOKS:
        last = db.query(Job).filter(Job.host_id == host_id, Job.playbook == pb, Job.status == "success").order_by(Job.id.desc()).first()
        if last is None or str((last.params or {}).get("action") or "install") == "remove":
            continue
        out.append((pb, {**(last.params or {}), **({"action": "allowlist"} if pb == "waf_modsecurity" else {})}))
    return out


async def outcome(jobs: list[int]) -> dict[int, tuple[str, int | None]]:
    """How these jobs ended (after 20 minutes: how they stand): the status, and the script's exit code - None if it never ran."""
    for _ in range(240):
        with session_scope() as db:
            rows = {j: db.get(Job, j) for j in jobs}
            states = {j: (r.status, r.exit_code) if r else ("failed", None) for j, r in rows.items()}
        if all(st not in ("queued", "running") for st, _ in states.values()):
            break
        await asyncio.sleep(5)
    return states


def _start(waiting: dict[str, list], worked: set[str], actor: str, started: list, manual: list) -> dict[int, str]:
    """Each playbook on its next server, or on the next few once it worked on one. Returns the playbook of each job."""
    from .remediation import playbooks as pbs
    from .remediation import runner

    jobs: dict[int, str] = {}
    for pb, servers in waiting.items():
        n = GROUP if pb in worked else 1
        while servers and n:
            hid, name, params = servers.pop(0)
            try:
                job = runner.start_job(hid, pb, params, actor)
            except pbs.PlaybookError as exc:
                manual.append({"host": name, "playbooks": [pb], "reason": str(exc)})
                continue
            jobs[job], n = pb, n - 1
            started.append({"host": name, "playbook": pb, "job": job})
    return jobs


async def _others(jobs: dict[int, str], waiting: dict[str, list], actor: str) -> None:
    """The servers after the first, for each playbook by itself: one by one until it worked on one, then in groups. When it failed
    on two and worked on none, the others keep the allowlist they have until somebody looked at it. (A server that cannot be
    reached says nothing about the playbook.)"""
    worked: set[str] = set()
    failed: dict[str, list[int]] = {}
    stopped = []
    while jobs:
        for j, (st, code) in (await outcome(list(jobs))).items():
            if st == "success":
                worked.add(jobs[j])
            elif st not in DONE and code is not None:
                failed.setdefault(jobs[j], []).append(j)
        for pb, bad in failed.items():
            if len(bad) > 1 and pb not in worked and waiting.get(pb):
                stopped.append((bad, f"- {pb} (jobs {', '.join(f'#{j}' for j in bad)}): {', '.join(name for _, name, _ in waiting.pop(pb))}"))
        jobs = _start(waiting, worked, actor, [], [])
    if stopped:
        notify("job", "high", "The new allowlist is not on every server",
               "These rules could not be written on two servers, so the others keep the ones they have:\n" + "\n".join(line for _, line in stopped) +
               "\nCheck the jobs, then change the allowlist again or run the playbooks there. The firewall is up to date.",
               dedup_key="allowsync-stopped", link_path=f"/#/jobs/{stopped[0][0][-1]}")


def reapply(actor: str) -> dict[str, list]:
    """Run the installed rules' playbooks again (they read the allowlist when the job starts), each on one server first. Needs a
    running loop."""
    from . import engine, gate

    waiting: dict[str, list[tuple[int, str, dict[str, Any]]]] = {}
    started: list[dict] = []
    manual: list[dict] = []
    with session_scope() as db:
        for h in db.query(Host).filter(Host.enabled.is_(True), Host.kind == "linux").order_by(Host.name).all():
            todo = installed(db, h.id)
            if todo and not gate.allows(engine.access_of(h), "run"):
                manual.append({"host": h.name, "playbooks": [pb for pb, _ in todo], "reason": "NovaShield may not run playbooks there"})
                continue
            for pb, params in todo:
                waiting.setdefault(pb, []).append((h.id, h.name, params))
    jobs = _start(waiting, set(), actor, started, manual)
    for t in _tasks:  # an older change that is still on its way: this one goes to the same servers
        t.cancel()
    later: dict[str, list[str]] = {}
    for pb, servers in waiting.items():
        for _, name, _ in servers:
            later.setdefault(name, []).append(pb)
    if later:
        t = asyncio.get_running_loop().create_task(_others(jobs, waiting, actor))
        _tasks.add(t)
        t.add_done_callback(_tasks.discard)
    if started or manual:
        lines = [f"- {s['host']}: {s['playbook']} (job #{s['job']})" for s in started]
        lines += [f"- then {name}: {', '.join(pbs)}" for name, pbs in sorted(later.items())]
        lines += [f"- {m['host']}: {', '.join(m['playbooks'])} - by hand: {m['reason']}" for m in manual]
        notify("job", "high" if manual else "low", "Allowlist changed: web rules and fail2ban are written again",
               "The firewall uses the new allowlist at its next sync. These rules carry it in their own configuration:\n" + "\n".join(lines),
               dedup_key="allowsync", link_path="/#/jobs")
    return {"started": started, "queued": sorted(later), "manual": manual}
