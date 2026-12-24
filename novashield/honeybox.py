# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The fake shell runs in a process of its own.

honeysys.py limits what one command line may use. This is the second line: whatever a visitor types is read by a separate
process with little memory, a limit for its CPU time, low priority and none of NovaShield's secrets. If it does not answer in
time, NovaShield ends it and starts a new one - the event loop, the web interface and the agents never wait for it.

NovaShield keeps the state of a session (directory, variables, files the visitor wrote): it goes along with every line and
comes back changed. When the process is replaced, only the line that was running is lost: "Killed".

The process starts with the first login to the fake shell and ends when nobody used it for a while.
"""
from __future__ import annotations

import asyncio
import io
import logging
import os
import pickle
import socket
import struct
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

log = logging.getLogger("novashield.honeybox")

ANSWER_S, CPU_S = 15.0, 5.0  # honeysys.LINE_S is the usual end of a long line; these hold if that fails
START_S, RETRY_S, IDLE_S = 60.0, 30.0, 600.0
MEMORY = 256 * 1024 * 1024  # on top of what the program itself takes
MESSAGE_MAX = 8 * 1024 * 1024
BUSY = "-bash: fork: retry: Resource temporarily unavailable"  # bash's own words when it cannot start a process
KILLED = "Killed"

_pool = ThreadPoolExecutor(1, thread_name_prefix="honeybox")  # one line after the other: this thread waits, not the event loop
_box: dict[str, Any] = {"proc": None, "sock": None, "used": 0.0, "failed": 0.0, "problem": "", "timer": None, "logged": 0.0}


# --------------------------------------------------------------------------- messages

_FIXED = ("ident", "bait", "settings", "files", "dirs", "ai", "opts")  # a line never changes these: they do not come back
_KNOWN = {("novashield.honeysys", "System"), ("novashield.honeysys", "Identity"), ("novashield.honeysys", "Overlay"), ("novashield.honeyshell", "Shell"),
          ("novashield.honeyshell", "Visitor"), ("novashield.honeyworld", "Options"), ("novashield.traps", "Bait"), ("random", "Random"),
          ("time", "time"), ("time", "monotonic")}


class _Loader(pickle.Unpickler):
    """Only what a session consists of."""

    def find_class(self, module: str, name: str) -> Any:
        if (module, name) not in _KNOWN:
            raise pickle.UnpicklingError(f"{module}.{name}")
        return super().find_class(module, name)


def _send(sock: socket.socket, value: Any) -> None:
    data = pickle.dumps(value, protocol=5)
    sock.sendall(struct.pack("!I", len(data)) + data)


def _receive(sock: socket.socket, until: float = 0) -> Any:
    """The next message; until: when to give up (time.monotonic)."""
    def read(n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            if until:
                sock.settimeout(max(0.001, until - time.monotonic()))
            part = sock.recv(min(65536, n - len(buf)))
            if not part:
                raise EOFError("the process ended")
            buf += part
        return bytes(buf)
    size = struct.unpack("!I", read(4))[0]
    if size > MESSAGE_MAX:
        raise ValueError("message too large")
    return _Loader(io.BytesIO(read(size))).load()


# --------------------------------------------------------------------------- NovaShield's side (in the one thread of _pool)


def _start() -> socket.socket:
    proc = _box["proc"]
    if proc is not None and proc.poll() is None:
        return _box["sock"]
    _end()
    if time.monotonic() - _box["failed"] < RETRY_S and _box["failed"]:
        raise OSError(_box["problem"])
    ours, theirs = socket.socketpair()
    root = str(Path(__file__).resolve().parent.parent)
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "LC_ALL", "TZ", "HOME", "LD_LIBRARY_PATH", "PYTHONDONTWRITEBYTECODE", "VIRTUAL_ENV")}
    try:
        with theirs:
            _box["proc"] = subprocess.Popen([sys.executable, "-m", "novashield.honeybox", str(theirs.fileno())], pass_fds=(theirs.fileno(),), cwd=root,
                                            env={**env, "PYTHONUTF8": "1"}, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, start_new_session=True)
        _box["sock"] = ours
        if _receive(ours, time.monotonic() + START_S) != "ready":
            raise ValueError("unexpected answer")
    except (OSError, EOFError, ValueError, pickle.UnpicklingError) as exc:
        ours.close()
        _end()
        _box.update(failed=time.monotonic(), problem=f"the fake shell does not start: {str(exc)[:200] or type(exc).__name__}")
        log.warning("%s", _box["problem"])
        raise OSError(_box["problem"]) from exc
    _box.update(failed=0.0, problem="")
    return ours


def _end() -> None:
    proc, sock = _box["proc"], _box["sock"]
    _box["proc"] = _box["sock"] = None
    if sock is not None:
        sock.close()
    if proc is not None:
        proc.kill()
        proc.wait()


def _turn(sh: Any, line: str) -> tuple[str, float, bool]:
    for attempt in (1, 2):
        try:
            sock = _start()
        except OSError:
            return BUSY, 1.0, False
        _box["used"] = time.monotonic()
        until = time.monotonic() + ANSWER_S
        try:
            sock.settimeout(ANSWER_S)
            _send(sock, (sh, line))
            text, wait, end, new = _receive(sock, until)
            break
        except (OSError, EOFError, ValueError, pickle.UnpicklingError) as exc:
            _end()
            if attempt == 1 and isinstance(exc, (BrokenPipeError, ConnectionResetError)):
                continue  # it had ended before (out of memory, for example): this line was not the reason
            if time.monotonic() - _box["logged"] > 600 or not _box["logged"]:
                _box["logged"] = time.monotonic()
                log.warning("fake shell: no answer (%s) to %r - its process is replaced", str(exc)[:100] or type(exc).__name__, line[:200])
            sh.status = 137
            return KILLED, 3.0, False
    for name in ("ov", "v"):  # shared by all connections of this visitor: changed in place
        if name in new.__dict__:
            getattr(sh, name).__dict__.update(new.__dict__.pop(name).__dict__)
    sh.__dict__.update(new.__dict__)
    return text, wait, end


async def run(sh: Any, line: str) -> tuple[str, float, bool]:
    """One command line in a session (honeysys.System or honeyshell.Shell): (output, seconds to wait before it, end of session)."""
    out = await asyncio.get_running_loop().run_in_executor(_pool, _turn, sh, line)
    _end_later()
    return out


def _end_later() -> None:
    if _box["timer"] is not None:
        _box["timer"].cancel()
    loop = asyncio.get_running_loop()
    _box["timer"] = loop.call_later(IDLE_S, lambda: _pool.submit(_end_idle, loop))


def _end_idle(loop: asyncio.AbstractEventLoop) -> None:
    if _box["proc"] is None:
        return
    if time.monotonic() - _box["used"] >= IDLE_S:
        _end()
    elif not loop.is_closed():  # used since the timer was set
        loop.call_soon_threadsafe(_end_later)


def warm() -> None:
    """Somebody logged in: start the process now, so the first command does not wait for it."""
    def go() -> None:
        try:
            _start()
            _box["used"] = time.monotonic()
        except OSError:
            pass  # reported in problem()
    _pool.submit(go)
    _end_later()


def stop() -> None:
    _pool.submit(_end)


def problem() -> str:
    return _box["problem"]


# --------------------------------------------------------------------------- the process itself


def answer(sh: Any, line: str) -> tuple[str, float, bool]:
    """Both kinds of shell in the same form."""
    from . import honeyshell

    if isinstance(sh, honeyshell.Shell):
        return sh.run(line)
    text, end = sh.execute(line)
    return text, min(sh.delay, 10), end


def _limits() -> None:
    import resource

    try:
        with open("/proc/self/statm", encoding="ascii") as f:
            size = int(f.read().split()[0]) * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError):
        size = MEMORY
    for what, limit in ((resource.RLIMIT_AS, size + MEMORY), (resource.RLIMIT_FSIZE, 0), (resource.RLIMIT_CORE, 0)):
        resource.setrlimit(what, (limit, limit))
    os.nice(10)


def _cpu_limit() -> None:
    """The kernel ends the process if this line takes too much CPU time - also when NovaShield is gone and cannot do it."""
    import resource

    used = resource.getrusage(resource.RUSAGE_SELF)
    resource.setrlimit(resource.RLIMIT_CPU, (int(used.ru_utime + used.ru_stime + CPU_S) + 1, resource.getrlimit(resource.RLIMIT_CPU)[1]))


def main(fd: int) -> None:
    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    from . import honeyshell  # noqa: F401 - loaded before the memory limit is set

    _limits()
    with socket.socket(fileno=fd) as sock:
        _send(sock, "ready")
        while True:
            try:
                sh, line = _receive(sock)
            except (EOFError, OSError):
                return  # NovaShield ended or does not need it any more
            _cpu_limit()
            text, wait, end = answer(sh, line)
            for name in _FIXED:
                sh.__dict__.pop(name, None)
            _send(sock, (text, wait, end, sh))


if __name__ == "__main__":
    main(int(sys.argv[1]))
