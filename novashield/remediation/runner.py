# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Executes playbooks as jobs with live output, reconnect verification and audit trail."""
from __future__ import annotations

import asyncio
import logging
import re
import secrets
import time
from datetime import datetime, timedelta
from typing import Any

from ..audit import audit
from ..connectors.ssh import SSHError
from ..db import session_scope
from ..models import Credential, Host, Job, Scan, utcnow
from ..notify import notify
from . import playbooks as pbs

log = logging.getLogger("novashield.runner")

_tasks: set[asyncio.Task] = set()
_host_locks: dict[int, asyncio.Lock] = {}
MAX_OUTPUT, KEEP_OUTPUT = 200_000, 1_000_000  # characters stored with a job, and kept while it runs
NO_RESCAN = {"reboot", "isolate_host", "kill_process", "custom_command", "traps_web", "traps_files", "honeypot_sensor"}  # reboot: watch_reboot rescans once it is back


def host_info(db, host: Host, playbook: str = "") -> dict[str, Any]:
    scan = (db.query(Scan).filter(Scan.host_id == host.id, Scan.status == "done").order_by(Scan.id.desc()).first())
    facts = scan.facts if scan else {}
    ports = [int(p) for p in (facts.get("sshd", {}).get("config", {}).get("port", []) or []) if str(p).isdigit()]
    if host.port and host.port not in ports:
        ports.append(host.port)
    from .. import botnet, engine, selfaddr, traps
    from ..settings_store import get_setting

    ns = selfaddr.rule_address(db, host.observed_source_ip or "")  # where the server sees NovaShield (IPv6: the /64)
    sensor = None
    if playbook == "honeypot_sensor":
        from .. import sensors

        sensor = {"key": sensors.key(db)[1], "user": host.username or "", "from": ns["net"] if ns["stays"] else ""}
    search_engines = []
    if playbook == "visitor_check":
        from .. import crawlers
        from ..settings_store import all_settings

        search_engines = [str(n) for n, _ in crawlers.entries(db, all_settings(db))]
    return {"sensor": sensor, "crawlers": search_engines, "allowlist": list(get_setting(db, "shield_allowlist") or []),
            "traps": traps.playbook_info(db, host, playbook) if playbook in traps.PLAYBOOKS else None, "ssh_ports": sorted(set(ports or [22])), "user": host.username, "access": engine.access_of(host), "waf_policy": get_setting(db, "waf_policy"),
            "cred_kind": host.credential.kind if host.credential else None,
            "ns_keys": {f for f, in db.query(Credential.fingerprint).filter(Credential.fingerprint.isnot(None))},  # also of a server that has another one by now
            "ns_ip": ns["net"], "ns_stays": ns["stays"], "ns_why": ns["why"], "ns_before": host.observed_before or "", "facts": facts, "os": facts.get("os", {}),
            "scraper": (host.alarm_state or {}).get("web_botnet") or {}, "scraper_rule": botnet.installed_rule(db, host.id)}


def own_changes(db, host_id: int, since: datetime, before: dict[str, str], now: dict[str, str]) -> set[str]:
    """The files whose checksum is another one than at the scan before (path -> checksum) because of playbooks alone: their jobs say what
    a file was and what they made of it, and nobody has touched it since."""
    was = dict(before)
    for out, in db.query(Job.output).filter(Job.host_id == host_id, Job.status == "success", Job.finished_at >= since).order_by(Job.id):
        for path, old, new in re.findall(r"^NS_CHANGED (/\S+) ([0-9a-f]{64}|-) ([0-9a-f]{64}|-)$", out or "", re.M):
            if was.get(path, "-") == old:
                was[path] = new
    return {p for p in {*before, *now} if before.get(p) != now.get(p) and was.get(p, "-") == now.get(p, "-")}


def preview(host_id: int, playbook: str, params: dict[str, Any]) -> dict[str, Any]:
    """The script to look at - or to run by hand: then nobody confirms the change, so it says how to do that. Its own token keeps
    the backups and the timer of two such scripts apart."""
    pb = pbs.get(playbook)
    with session_scope() as db:
        host = db.get(Host, host_id)
        info = host_info(db, host, playbook)
    return {"script": pbs.render(pb, info, params, "m" + secrets.token_hex(5), manual=True), "notes": pb.notes_for(info, params)}


def start_job(host_id: int, playbook: str, params: dict[str, Any], actor: str) -> int:
    from ..config import get_settings

    if get_settings().demo_mode:
        raise pbs.PlaybookError("demo mode - playbooks are not executed (preview still works)")
    from .. import engine, gate

    pb = pbs.get(playbook)
    with session_scope() as db:
        host = db.get(Host, host_id)
        if host is None or host.kind != "linux":
            raise pbs.PlaybookError("playbooks need an SSH-managed Linux host")
        access = engine.access_of(host)
        try:
            gate.require(access, "run", f"Running playbooks on {host.name}")
        except gate.Restricted as exc:
            raise pbs.PlaybookError(f"{exc} You can also use 'Show script' and run it yourself as root.") from exc
        info = host_info(db, host, playbook)
        pbs.render(pb, info, params, "VALIDATE")  # raises PlaybookError on unsafe parameters
        loop = asyncio.get_running_loop()  # before anything is stored: a job that cannot run must not stay "queued"
        job = Job(host_id=host_id, playbook=playbook, params=params or {}, status="queued", triggered_by=actor)
        db.add(job)
        db.flush()
        job_id = job.id
        audit(db, actor, "job.start", host.name, f"{playbook} #{job_id} params={params}")
    task = loop.create_task(run_job(job_id))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)
    return job_id


def abort_stale_jobs(older_than_hours: float | None = None) -> int:
    """Jobs left "queued" or "running" by an earlier NovaShield process (or stuck for hours) are marked aborted -
    otherwise the scheduler would skip their server for good."""
    n = 0
    with session_scope() as db:
        q = db.query(Job).filter(Job.status.in_(["queued", "running"]))
        if older_than_hours is not None:
            q = q.filter(Job.started_at < utcnow() - timedelta(hours=older_than_hours))
        for j in q.all():
            j.status, j.finished_at = "aborted", utcnow()
            j.output = (j.output or "") + "\n[novashield] aborted: NovaShield restarted or the job hung\n"
            n += 1
    if n:
        log.warning("%d job(s) that can never finish marked aborted", n)
    return n


def _ask_dns(job_id: int) -> None:
    """Whether NovaShield's address stays the same is a matter of its reverse DNS name (host_info): asked in a worker thread."""
    from .. import selfaddr

    with session_scope() as db:
        selfaddr.rule_address(db, db.get(Host, db.get(Job, job_id).host_id).observed_source_ip or "")


ARMED, UNDONE = "dead-man's switch armed", "putting the earlier state back"  # what the scripts print (playbooks.PRELUDE)
TRIES, RETRY_S = 3, 15
NOT_REACHED = "could not connect"  # the output of a job that did not even begin says only this, and why


async def confirm_change(host_id: int, access: dict[str, Any], waits: tuple[int, ...], token: str) -> bool:
    """Keeps a change that has a dead-man's switch: after each of the waits NovaShield has to get in over a new connection, the last
    one takes the switch away. False when the server was faster and has put the earlier state back. Raises when NovaShield cannot
    get in, also not with a second and a third try."""
    from .. import engine

    path = f"/run/novashield-{{}}-{token}"
    for i, wait in enumerate(waits, 1):
        await asyncio.sleep(wait)
        for left in reversed(range(TRIES)):
            try:
                async with await engine.open_host(host_id, "verify") as conn:
                    if i < len(waits):
                        break
                    old, new = path.format("rollback") + ".sh", path.format("confirmed")
                    r = await engine.run_root(conn, access, f"mv {old} {new} 2>/dev/null; [ -f {new} ] && echo confirmed || echo undone", timeout=30)
                    if "confirmed" not in r.stdout and "undone" not in r.stdout:
                        raise SSHError(r.stderr or "confirmation failed")
                    return "confirmed" in r.stdout
            except SSHError:
                if not left:
                    raise
                await asyncio.sleep(RETRY_S)
    return False


async def run_job(job_id: int) -> None:
    from .. import engine, gate, traps, webrules

    await asyncio.to_thread(_ask_dns, job_id)
    with session_scope() as db:
        job = db.get(Job, job_id)
        host = db.get(Host, job.host_id)
        pb = pbs.get(job.playbook)
        info = host_info(db, host, job.playbook)
        params, host_id, name, actor = dict(job.params or {}), host.id, host.name, job.triggered_by
        access = engine.access_of(host)
    lock = _host_locks.setdefault(host_id, asyncio.Lock())
    async with lock:
        token = secrets.token_hex(8)
        output: list[str] = []
        size = 0
        last_flush = [time.monotonic()]

        def flush(status: str | None = None, exit_code: int | None = None) -> None:
            with session_scope() as db:
                j = db.get(Job, job_id)
                text = "".join(output)
                j.output = text if len(text) <= MAX_OUTPUT else "[novashield] long output - only its end is shown\n" + text[-MAX_OUTPUT:]
                if status:
                    j.status = status
                if exit_code is not None:
                    j.exit_code = exit_code
                if status in ("success", "failed", "rolled_back", "not_applicable", "refused"):
                    j.finished_at = utcnow()

        async def on_output(chunk: str) -> None:
            nonlocal size
            output.append(chunk)
            size += len(chunk)
            if size > 2 * KEEP_OUTPUT:
                output[:] = ["".join(output)[-KEEP_OUTPUT:]]
                size = KEEP_OUTPUT
            if time.monotonic() - last_flush[0] > 1.5:
                last_flush[0] = time.monotonic()
                flush()

        try:
            script = pbs.render(pb, info, params, token, renew=actor == webrules.ACTOR)
        except pbs.PlaybookError as exc:
            output.append(f"REFUSED: {exc}\n")
            flush("refused")
            return
        flush("running")
        status, code, conn = "failed", None, None
        try:
            conn = await engine.open_host(host_id, "job")
            async with conn:
                res = await engine.stream_root(conn, access, script, on_output, timeout=pb.timeout, what=pb.title)
                code = res.exit_status
            status = "success" if code == 0 else ("not_applicable" if code == 10 else "failed")
        except gate.Restricted as exc:
            output.append(f"\n[novashield] {exc}\n")
        except SSHError as exc:
            output.append(f"\n[novashield] {'connection error' if conn else NOT_REACHED}: {exc}\n")
            if pb.id == "reboot":
                status = "success"  # the connection dropping is expected
        text = "".join(output) if pb.confirm_reconnect else ""
        if ARMED in text and status == "success":
            took = sum(pb.verify_waits)
            output.append("\n[novashield] verifying that NovaShield can still connect" + (f" (this takes {took} seconds)" if took > 10 else "") + " ...\n")
            flush()
            try:
                if await confirm_change(host_id, access, pb.verify_waits, token):
                    output.append("[novashield] reconnect OK - change confirmed, automatic rollback cancelled.\n")
                else:
                    status = "rolled_back"
                    output.append("[novashield] this took too long: the server had already put the earlier state back.\n")
            except (SSHError, gate.Restricted) as exc:
                status = "rolled_back"
                output.append(f"[novashield] could NOT reconnect ({exc}). The server puts the earlier state back by itself within a few minutes.\n")
        elif ARMED in text and UNDONE not in text:
            output.append("[novashield] the change is not confirmed: the server puts the earlier state back by itself within a few minutes.\n")
        rebooting = (pb.id == "reboot" and status == "success" and "nothing to do" not in "".join(output)) or \
            (pb.id == "release_upgrade" and status == "success" and "rebooting" in "".join(output))
        if rebooting:
            t = asyncio.get_running_loop().create_task(engine.watch_reboot(host_id, time.time()))
            _tasks.add(t)
            t.add_done_callback(_tasks.discard)
        flush(status, code)
        with session_scope() as db:
            if pb.id in traps.PLAYBOOKS and db.get(Host, host_id) is not None:
                traps.job_done(db, db.get(Host, host_id), pb.id, params, status, "".join(output))
            if pb.id == "honeypot_sensor" and db.get(Host, host_id) is not None:
                from .. import sensors

                sensors.job_done(db, db.get(Host, host_id), params, status, "".join(output))
            audit(db, actor, "job.finish", name, f"{pb.id} #{job_id} -> {status} (exit {code})")
            # the automation tries again every night: a failure is reported once, and that it is over. It is a new one when the run before
            # went well, also one a person started, or when there was nothing to do for longer than a night
            before = (db.query(Job.status).filter(Job.host_id == host_id, Job.playbook == pb.id, Job.id < job_id, Job.finished_at > utcnow() - timedelta(days=2),
                                                  Job.status.in_(("success", "not_applicable", "failed", "rolled_back"))).order_by(Job.id.desc()).first())
            again = actor == "automation" and before is not None and before[0] in ("failed", "rolled_back")
        if pb.id == "honeypot_sensor" and status == "success":
            from .. import sensors

            sensors.restart(host_id)
        ok = status in ("success", "not_applicable")
        if actor != webrules.ACTOR and (ok or not again):  # (those of the renewal are summed up in one message)
            notify("job", "low" if ok else "high", f"{pb.title} on {name}: {status}", "".join(output)[-600:], host=name,
                   dedup_key=f"job:{job_id}", link_path=f"/#/jobs/{job_id}", heard="high" if again else "")
    if status == "success" and pb.id not in NO_RESCAN and not rebooting:
        await asyncio.sleep(40 if actor == webrules.ACTOR else 2)  # (a renewal: not close to the connections of its job, see webrules.py)
        await engine.scan_host(host_id, trigger=f"after:{pb.id}")
