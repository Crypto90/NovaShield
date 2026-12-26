# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Web rules and traps an earlier version of NovaShield wrote are written again by the version that runs now.

What a playbook left on a server stays there when NovaShield is updated. Where it may run playbooks, it runs them again with the
parameters of their last success - like after a change of the allowlist (allowsync.py). The scripts replace only what they find: what
somebody took out by hand stays out. The WAF gets the base rules of this version where it follows the central policy and only detects. One
that blocks could refuse requests it let through before: there only the log gets its size limit, Apache hands on large requests whole,
and one message says that a roll-out brings the rest. These jobs send no messages of their own: another one names what still does not
work after the last attempt. Each run starts one job per server only: a firewall that limits new connections to SSH (a handful in 30
seconds) would refuse the next ones, also those of the probes. A job that could not even connect says nothing about the rules: it is no
attempt, and one of the next runs starts it again.
"""
from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from . import engine, gate, traps
from .config import get_settings
from .db import session_scope
from .models import Host, Job, Scan, utcnow
from .notify import notify
from .remediation import playbooks as pbs
from .remediation import runner
from .settings_store import get_setting

log = logging.getLogger("novashield.webrules")

RULES, WAF = ("nginx_protection", "apache_protection", "web_scraper_block"), "waf_modsecurity"
ACTOR = f"NovaShield (web rules {pbs.WEB_RULES}, WAF {pbs.WAF_TEMPLATE}, traps {traps.LAYOUT})"  # names the version: its earlier attempts are found by it
ATTEMPTS = 2  # in a row, a day apart
OTHER = {"nginx": "apache", "apache": "nginx"}  # a machine can have both: each has rules, jobs and attempts of its own


REFUSED = Job.output.startswith(f"\n[novashield] {runner.NOT_REACHED}: ")  # a job that never got to the server


def _jobs(db: Any, host: Host, playbook: str) -> Any:
    return db.query(Job).filter(Job.host_id == host.id, Job.playbook == playbook, ~REFUSED).order_by(Job.id.desc())


def _server(job: Job) -> str | None:
    return (job.params or {}).get("server")


def _renewed(db: Any, host: Host) -> dict[str, Job]:
    """Web server -> the job of this version that looked after its WAF, since the last roll-out. pbs.WAF_KEPT in its output: the
    rules there wait for the next one."""
    out: dict[str, Job] = {}
    for job in _jobs(db, host, WAF).filter(Job.status == "success"):
        if job.triggered_by == ACTOR:
            out.setdefault(str(_server(job)), job)
        elif (job.params or {}).get("action") != "allowlist":
            break
    return out


def outdated(db: Any, host: Host) -> list[tuple[str, dict[str, Any]]]:
    """(playbook, parameters) of what an earlier version wrote on this server. The last scan knows better than NovaShield's memory what
    is there now - somebody may have taken it out by hand or gone back to an older state of the server - if no job came after it."""
    scan = db.query(Scan).filter(Scan.host_id == host.id, Scan.status == "done").order_by(Scan.id.desc()).first()
    seen = ((scan.facts if scan else None) or {}).get("websites") or {}

    def newer(playbook: str, *how: Any) -> bool:
        """Did a job (that ended like this) run after the scan?"""
        job = _jobs(db, host, playbook).filter(*how).first()
        return job is not None and scan.started_at <= (job.finished_at or job.started_at)

    def on_server(playbook: str) -> dict[str, int] | None:
        """{web server: layout} of its files (None: only NovaShield's memory can say it, also with the collector of an earlier version)"""
        return None if seen.get("rules") is None or newer(playbook) else seen["rules"].get(playbook, {})

    out: list[tuple[str, dict[str, Any]]] = []
    for pb in RULES:
        job = _jobs(db, host, pb).filter(Job.status == "success").first()
        params, files = dict((job.params if job else None) or {}), on_server(pb)
        if job is None or params.get("action") == "remove":
            continue
        if files is not None:
            out += [(pb, {**params, "server": s} if pb == "web_scraper_block" else params) for s, layout in files.items() if layout < pbs.WEB_RULES]
        elif pbs.WEB_RULES_DONE not in (job.output or "") and (pb != "nginx_protection" or seen.get("ns_protect", True)):
            out.append((pb, params))
    policy, servers, done = get_setting(db, "waf_policy") or {}, [s for s in OTHER if f"modsecurity-{s}" in (seen.get("waf") or [])], _renewed(db, host)
    # (the scan names the policy of nginx alone where both have a WAF: once nginx has its new rules, it is Apache's turn)
    second = len(servers) == 2 and list(done) == ["nginx"] and seen.get("waf_policy") == pbs.waf_policy_hash(policy)
    if (second or pbs.waf_rules_of(policy, seen.get("waf_policy") or "")) and not seen.get("waf_edited") \
            and not newer(WAF, Job.status == "success"):  # (one that failed has put everything back)
        # (with both of them the scan names the policy of nginx alone: it cannot say that Apache went back to an earlier state)
        out += [(WAF, {"action": "renew", "server": s}) for s in servers if s not in done or len(servers) == 1 and pbs.WAF_KEPT not in (done[s].output or "")]
    for pb, place in traps.PLAYBOOKS.items():
        job = _jobs(db, host, pb).filter(Job.status == "success").first()
        params, files = {**((job.params if job else None) or {}), "action": "install"}, on_server(pb) if place == "web" else None
        if files is not None:
            out += [(pb, {**params, "server": s}) for s, layout in files.items() if layout < traps.LAYOUT]
        elif traps.state(host).get(place, {"layout": traps.LAYOUT}).get("layout", 1) < traps.LAYOUT:
            out.append((pb, params))
    return out


def renew() -> None:
    """Called by the scheduler. Needs a running loop."""
    if get_settings().demo_mode:
        return
    now, open_ = utcnow(), False
    todo, by_hand, failed, kept = [], [], {}, []
    with session_scope() as db:
        for h in db.query(Host).filter(Host.enabled.is_(True), Host.kind == "linux", Host.status == "online").order_by(Host.id).all():
            plan = outdated(db, h)
            if plan and not gate.allows(engine.access_of(h), "run"):
                if _concerns_traps_on_apache(h, plan) and (h.options or {}).get("traps_notice") != traps.LAYOUT:
                    h.options = {**(h.options or {}), "traps_notice": traps.LAYOUT}
                    by_hand.append(h.name)
                continue
            busy = db.query(Job).filter(Job.host_id == h.id, Job.status.in_(["queued", "running"])).count() > 0
            told = (h.options or {}).get("webrules_told", 0)
            kept += [(h.id, h.name, j.id, server + j.output.partition(pbs.WAF_KEPT)[2].partition("\n")[0]) for server, j in _renewed(db, h).items()
                     if pbs.WAF_KEPT in (j.output or "") and j.id > told]
            if db.query(Job).filter(Job.host_id == h.id, Job.triggered_by == ACTOR, Job.started_at > now - timedelta(hours=1), REFUSED).count() >= 3:
                continue  # nobody gets in there: a few tries an hour, and what is to be said about the others does not wait for it
            for pb in (*RULES, WAF, *traps.PLAYBOOKS):
                mine, jobs = {params.get("server"): params for name, params in plan if name == pb}, _jobs(db, h, pb).limit(50).all()
                for server in dict.fromkeys([*mine, *(_server(j) for j in jobs if j.triggered_by == ACTOR)]):
                    here = [j for j in jobs if j.triggered_by != ACTOR or _server(j) != OTHER.get(server, "")]
                    own, good = [j for j in here if j.triggered_by == ACTOR], next((j.id for j in here if j.status == "success"), 0)
                    ends, last = [j.status for j in own if j.id > good], own[0] if own else None
                    if ends and ends[0] == "not_applicable":  # there is nothing to replace (any more)
                        continue
                    tries = len(ends)
                    if (server in mine or tries) and busy or server in mine and 0 < tries < ATTEMPTS:
                        open_ = True
                    if server in mine and tries < ATTEMPTS:
                        if not busy and not (last and now - last.started_at < timedelta(days=1)):
                            todo.append((h.id, pb, mine[server]))
                    elif tries and last.id > told:
                        said = [x.split("] ", 1)[1] for x in (last.output or "").splitlines() if x.startswith("[novashield] ") and "note: " not in x]
                        failed[last.id] = (h.id, h.name, last.id, f"{pbs.PLAYBOOKS[pb].title} - {said[-1][:200] if said else last.status}")
    started: set[int] = set()
    for hid, pb, params in todo:
        if hid in started:  # (one per server)
            continue
        try:
            runner.start_job(hid, pb, params, ACTOR)
            open_ = True
            started.add(hid)
        except pbs.PlaybookError as exc:
            log.info("%s on host %s not run again: %s", pb, hid, exc)
    if by_hand:
        names = ", ".join(by_hand)
        notify("trap", "high", f"The website traps on {names} need to be written again",
               f"This version of NovaShield writes them differently, and it may not run playbooks on {names}. Please do it there: on the server's page "
               "open Jobs - Run playbook - Traps on websites, let NovaShield show the script and run it as root (the action \"remove\" takes the traps away).",
               host=by_hand[0] if len(by_hand) == 1 else "", dedup_key=f"trap-renew:{names}", link_path="/#/hosts")
    if failed and not open_:
        _tell(list(failed.values()))
    if kept and not open_:
        _tell_kept(kept)


def _concerns_traps_on_apache(host: Host, plan: list[tuple[str, dict[str, Any]]]) -> bool:
    """Everything else goes on working as it is."""
    servers = {str(s).split("|")[0] for s in (host.facts or {}).get("web_servers") or []}
    return any(pb == "traps_web" and params.get("server") != "nginx" and servers != {"nginx"} for pb, params in plan)


def _told(jobs: list[tuple[int, str, int, str]]) -> list[str]:
    """Remembers that these jobs were told, and returns the names of the servers."""
    with session_scope() as db:
        for hid, _, jid, _ in jobs:
            h = db.get(Host, hid)
            h.options = {**(h.options or {}), "webrules_told": max(jid, (h.options or {}).get("webrules_told", 0))}
    return list(dict.fromkeys(name for _, name, _, _ in jobs))


def _tell(failed: list[tuple[int, str, int, str]]) -> None:
    """One message for all servers, and only once: there are no more attempts."""
    names = _told(failed)
    notify("job", "high", f"Web rules on {', '.join(names[:3])}{f' and {len(names) - 3} more' if len(names) > 3 else ''} could not be written again",
           "After its update NovaShield tried to replace what an earlier version wrote there. It leaves it at that now:\n"
           + "\n".join(f"- {name}: {what} (job #{jid})" for _, name, jid, what in failed)
           + "\nThe rules that were there go on working; website traps that did not pass their check are taken out. When the cause is gone, run the "
           "playbook on the server's page (Jobs - Run playbook).",
           host=names[0] if len(names) == 1 else "", dedup_key=f"webrules:{max(jid for _, _, jid, _ in failed)}", link_path="/#/jobs")


def _tell_kept(kept: list[tuple[int, str, int, str]]) -> None:
    names, servers = _told(kept), {server for *_, server in kept}
    first = {s.removesuffix(pbs.WAF_FIRST) for s in servers if s.endswith(pbs.WAF_FIRST)}
    with session_scope() as db:
        policy = get_setting(db, "waf_policy") or {}
    why = pbs.waf_waits(policy, "On" if any("blocks" in s for s in servers) else "", 1 if first else 2) or "the policy has changed since"
    notify("job", "medium", f"The WAF on {', '.join(names)}: new rules wait for your roll-out",
           f"NovaShield left the ones of the earlier version in place, because {why}.\n"
           + ("If other pages need these exclusions, press \"All pages\" next to them first.\n" if first and pbs.waf_waits(policy, "") else "")
           + ("On Apache the old ones passed on only the first 128 KB of a request. That is over: what is larger arrives whole, but until the roll-out the WAF does "
              "not read it (forms with files it does).\n" if "apache blocks" in first else
              "On Apache the WAF does not read requests over 128 KB until then, nor those that do not say their length. They arrive whole.\n" if "apache" in first else "")
           + "Roll out the policy when it suits you (Active Shield - WAF policy). With the mode \"detect\" the hits there show first what would be refused.",
           host=names[0] if len(names) == 1 else "", dedup_key=f"waf-rules:{max(jid for _, _, jid, _ in kept)}", link_path="/#/shield/waf")
