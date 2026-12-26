# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""A server without a network: answers the commands of a scan or probe with a small collector report."""
import time

from novashield import engine, intel, scheduler
from novashield.connectors.ssh import RunResult
from novashield.db import session_scope
from novashield.models import Host, Scan

NO_NETWORK = {"osv_enabled": False, "external_scan_enabled": False, "exposure_check_enabled": False}


def report(uptime: str = "4711.5", version: str = "24.04", loadavg: str = "0.10 0.20 0.30", nproc: str = "2", extra: str = "") -> str:
    return f"""@@NS:meta
hostname=unit
uptime={uptime}
kernel=6.8.0
@@NS:os_release
ID=ubuntu
VERSION_ID="{version}"
PRETTY_NAME="Ubuntu {version}"
@@NS:health
loadavg={loadavg}
nproc={nproc}
mem_MemTotal=4000000
mem_MemAvailable=2000000
@@NS:disks
Filesystem 1024-blocks Used Available Capacity Mounted on
/dev/sda1 100 40 60 40% /
{extra}"""


class Server:
    """An open SSH connection. `collector` is its report (text) or the error a collector run ends with."""

    target = type("T", (), {"sudo_mode": "nopasswd"})()
    is_root = True

    def __init__(self, collector="", shield=""):
        self.collector, self.shield, self.runs = collector or report(), shield, 0

    async def run(self, command, input=None, timeout=120, limit=None, out=None):
        if command.startswith("powershell"):
            return self._collect(out)
        return RunResult(127, "", "novashield-gate: not found", 0.0)

    async def run_script(self, script, privileged=True, timeout=300, env=None, limit=None, out=None):
        if env and "NS_MODE" in env:
            return self._collect(out)
        if isinstance(self.shield, Exception):
            raise self.shield
        return RunResult(0, self.shield, "", 0.0)

    def _collect(self, out):
        self.runs += 1
        if isinstance(self.collector, Exception):
            raise self.collector
        if out is not None:
            out.extend(self.collector.encode())
        return RunResult(0, self.collector if out is None else out.decode(), "", 0.0)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return None


def connect(monkeypatch, answer) -> list:
    """Every connection of the engine gets `answer` (a Server, or an exception to raise). Returns the list of attempts."""
    opened = []

    async def opener(host_id, purpose="scan"):
        opened.append((host_id, purpose))
        if isinstance(answer, Exception):
            raise answer
        return answer

    real = engine.all_settings
    monkeypatch.setattr(engine, "open_host", opener)
    monkeypatch.setattr(engine, "all_settings", lambda db: {**real(db), **NO_NETWORK})
    return opened


def notes(monkeypatch, module=engine) -> list:
    sent = []
    monkeypatch.setattr(module, "notify", lambda event, severity, title, *a, **k: sent.append((event, severity, title)))
    return sent


def quiet_scheduler(monkeypatch, *due: str) -> None:
    """Scheduler ticks look at the systems and do nothing else, except for the timers in `due`."""
    async def nothing(*args, **kwargs):
        return None

    monkeypatch.setattr(scheduler, "_state", {k: 0.0 if k in (*due, "deciding") else time.time() + 1e6 for k in scheduler._state})
    monkeypatch.setattr(scheduler, "_briefing_day", scheduler.datetime.now().strftime("%Y-%m-%d"))
    monkeypatch.setattr(scheduler, "in_window", lambda *a: False)
    monkeypatch.setattr(scheduler, "_offsite_tick", lambda: None)
    monkeypatch.setattr(intel, "flush_reports", nothing)


def add_host(name: str, **fields) -> int:
    with session_scope() as db:
        h = Host(**{"name": f"{name}-{time.time_ns()}", "address": "192.0.2.10", "kind": "linux", "username": "root", **fields})
        db.add(h)
        db.flush()
        return h.id


def host(hid: int) -> Host:
    with session_scope() as db:
        return db.get(Host, hid)


def change(hid: int, **fields) -> None:
    with session_scope() as db:
        h = db.get(Host, hid)
        for k, v in fields.items():
            setattr(h, k, v)


def scans(hid: int) -> list[tuple[str, str]]:
    with session_scope() as db:
        return [(s.status, s.error or "") for s in db.query(Scan).filter(Scan.host_id == hid).order_by(Scan.id).all()]
