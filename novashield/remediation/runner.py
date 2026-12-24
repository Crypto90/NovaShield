# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Executes playbooks as jobs with live output, reconnect verification and audit trail."""
from __future__ import annotations

import asyncio
import logging
import secrets
import time
from typing import Any

from ..audit import audit
from ..connectors.ssh import SSHError
from ..db import session_scope
from ..models import Host, Job, Scan, utcnow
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
    from .. import traps
    from ..settings_store import get_setting

    sensor = None
    if playbook == "honeypot_sensor":
        from .. import sensors

        sensor = {"key": sensors.key(db)[1], "user": host.username or "", "from": host.observed_source_ip or ""}
    return {"sensor": sensor, "allowlist": list(get_setting(db, "shield_allowlist") or []),
            "traps": traps.playbook_info(db, host, playbook) if playbook in traps.PLAYBOOKS else None, "ssh_ports": sorted(set(ports or [22])), "user": host.username, "waf_policy": get_setting(db, "waf_policy"),
            "cred_kind": host.credential.kind if host.credential else None,
            "ns_ip": host.observed_source_ip or "", "facts": facts, "os": facts.get("os", {}),
            "scraper": (host.alarm_state or {}).get("web_botnet") or {}}


def preview(host_id: int, playbook: str, params: dict[str, Any]) -> str:
    pb = pbs.get(playbook)
    with session_scope() as db:
        host = db.get(Host, host_id)
        info = host_info(db, host, playbook)
    return pbs.render(pb, info, params, "PREVIEW")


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
    from datetime import timedelta

    n = 0
    with session_scope() as db:
        q = db.query(Job).filter(Job.status.in_(["queued", "running"]))
        if older_than_hours is not None:
            q = q.filter(Job.started_at < utcnow() - timedelta(hours=older_than_hours))
        for j in q.all():
            j.status, j.finished_at = "aborted", utcnow()
            j.output = (j.output or "") + "\n[novashield] aborted: NovaShield restarted or the job hung\n"
            n += 1
    return n


async def run_job(job_id: int) -> None:
    from .. import engine, gate, traps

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
            script = pbs.render(pb, info, params, token)
        except pbs.PlaybookError as exc:
            output.append(f"REFUSED: {exc}\n")
            flush("refused")
            return
        flush("running")
        status, code = "failed", None
        try:
            conn = await engine.open_host(host_id, "job")
            async with conn:
                res = await engine.stream_root(conn, access, script, on_output, timeout=pb.timeout, what=pb.title)
                code = res.exit_status
            status = "success" if code == 0 else ("not_applicable" if code == 10 else "failed")
        except gate.Restricted as exc:
            output.append(f"\n[novashield] {exc}\n")
        except SSHError as exc:
            output.append(f"\n[novashield] connection error: {exc}\n")
            if pb.id == "reboot":
                status = "success"  # the connection dropping is expected
        if status == "success" and pb.confirm_reconnect:
            output.append("\n[novashield] verifying that NovaShield can still connect ...\n")
            flush()
            await asyncio.sleep(3)
            try:
                conn2 = await engine.open_host(host_id, "verify")
                async with conn2:
                    r = await engine.run_root(conn2, access, f"touch /run/novashield-confirm-{token} && echo confirmed", timeout=30)
                if "confirmed" in r.stdout:
                    output.append("[novashield] reconnect OK - change confirmed, automatic rollback cancelled.\n")
                else:
                    raise SSHError(r.stderr or "confirmation failed")
            except SSHError as exc:
                status = "rolled_back"
                output.append(f"[novashield] could NOT reconnect ({exc}). The change is rolled back automatically within 2 minutes.\n")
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
        if pb.id == "honeypot_sensor" and status == "success":
            from .. import sensors

            sensors.restart(host_id)
        sev = "low" if status in ("success", "not_applicable") else "high"
        notify("job", sev, f"{pb.title} on {name}: {status}", "".join(output)[-600:], host=name,
               dedup_key=f"job:{job_id}", link_path=f"/#/jobs/{job_id}")
    if status == "success" and pb.id not in NO_RESCAN and not rebooting:
        await asyncio.sleep(2)
        await engine.scan_host(host_id, trigger=f"after:{pb.id}")
