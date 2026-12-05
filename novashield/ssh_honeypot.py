# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""SSH honeypot on the NovaShield machine.

It looks like a stock Ubuntu OpenSSH server. Every username/password (and public key) an attacker
tries is recorded and the source is scored like any other attack, so it gets blocked on all your
shielded servers. In optional shell mode, common weak passwords "work" and the attacker lands in a
fake shell: nothing is ever executed - commands are recorded, download URLs are extracted (the
files are never fetched) and canned answers are returned.
"""
from __future__ import annotations

import asyncio
import logging
import re
import shlex
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

import asyncssh

from .config import get_settings
from .db import session_scope
from .models import HoneypotSession, utcnow

log = logging.getLogger("novashield.ssh_honeypot")

SERVER_VERSION = "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"
HOSTNAME = "srv-web01"
WEAK_PASSWORDS = {"root", "admin", "123456", "12345678", "123456789", "password", "1234", "12345", "toor", "qwerty",
                  "admin123", "root123", "1qaz2wsx", "P@ssw0rd", "passw0rd", "ubuntu", "test", "guest", "default",
                  "changeme", "abc123", "111111", "000000", "raspberry", "user", "pass", "Password1", "welcome"}
MAX_CONNECTIONS = 64
MAX_COMMANDS = 100
SESSION_SECONDS = 600
URL_RE = re.compile(r"(?:https?|ftp|tftp)://[^\s'\";|&<>()`]+", re.I)

FAKE = {
    "uname": "Linux", "uname -a": f"Linux {HOSTNAME} 5.15.0-91-generic #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux",
    "uname -m": "x86_64", "uname -r": "5.15.0-91-generic", "uname -s -v -n -r -m": f"Linux {HOSTNAME} 5.15.0-91-generic #101-Ubuntu SMP x86_64",
    "whoami": "root", "id": "uid=0(root) gid=0(root) groups=0(root)", "pwd": "/root", "hostname": HOSTNAME,
    "nproc": "4", "arch": "x86_64", "uptime": " 14:02:11 up 41 days,  3:12,  1 user,  load average: 0.08, 0.11, 0.09",
    "w": " 14:02:11 up 41 days,  3:12,  1 user,  load average: 0.08, 0.11, 0.09\nUSER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT",
    "ls": "", "ls -la": "total 28\ndrwx------  4 root root 4096 Nov 20 09:14 .\ndrwxr-xr-x 19 root root 4096 Oct  2 11:03 ..\n"
                         "-rw-------  1 root root  412 Nov 20 09:14 .bash_history\n-rw-r--r--  1 root root 3106 Oct 15  2021 .bashrc\n"
                         "drwx------  2 root root 4096 Oct  2 11:05 .ssh",
    "cat /etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                       "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash",
    "cat /etc/issue": "Ubuntu 22.04.3 LTS \\n \\l", "cat /etc/os-release": 'PRETTY_NAME="Ubuntu 22.04.3 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\nID=ubuntu',
    "cat /proc/cpuinfo | grep name | wc -l": "4", "cat /proc/cpuinfo | grep name | head -n 1 | awk '{print $4,$5,$6,$7,$8,$9;}'": "Intel(R) Xeon(R) CPU E5-2680 v4 @",
    "free -m": "               total        used        free      shared  buff/cache   available\nMem:            7951        1204        4870          12        1876        6461\nSwap:           2047           0        2047",
    "df -h": "Filesystem      Size  Used Avail Use% Mounted on\n/dev/sda1        79G   12G   64G  16% /",
    "lscpu | grep Model": "Model name:                      Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz",
}
SILENT = {"cd", "export", "chmod", "rm", "mkdir", "unset", "history", "kill", "pkill", "killall", "touch", "sleep", "ulimit",
          "crontab", "chattr", "sh", "bash", "nohup", "setsid", "true", "cp", "mv", "ln", "service", "systemctl", "iptables", "ufw"}

_server: asyncssh.SSHAcceptor | None = None
_state: dict[str, Any] = {"port": 0, "shell": False, "error": ""}
_active = 0
_recent: dict[str, list[float]] = defaultdict(list)


def _host_keys() -> list[asyncssh.SSHKey]:
    d = get_settings().data_dir / "honeypot"
    d.mkdir(parents=True, exist_ok=True)
    keys = []
    for alg, name, extra in (("ssh-ed25519", "ssh_host_ed25519_key", {}), ("ssh-rsa", "ssh_host_rsa_key", {"key_size": 2048})):
        p: Path = d / name
        if p.exists():
            keys.append(asyncssh.read_private_key(str(p)))
        else:
            k = asyncssh.generate_private_key(alg, **extra)
            k.write_private_key(str(p))
            p.chmod(0o600)
            keys.append(k)
    return keys


class _Session:
    def __init__(self, ip: str, port: int, client: str) -> None:
        self.ip, self.port, self.client = ip, port, client
        self.started = utcnow()
        self.attempts: list[list[str]] = []
        self.logged_in = False
        self.commands: list[str] = []
        self.urls: list[str] = []
        self.recorded = False


class HoneyServer(asyncssh.SSHServer):
    def __init__(self, shell: bool) -> None:
        self.shell = shell
        self.s: _Session | None = None
        self.conn: asyncssh.SSHServerConnection | None = None

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        global _active
        self.conn = conn
        peer = conn.get_extra_info("peername") or ("?", 0)
        from . import shield

        ip = shield.valid_ip(str(peer[0])) or str(peer[0])
        _active += 1
        self.s = _Session(ip, _state["port"], str(conn.get_extra_info("client_version") or "")[:255])
        _SESSIONS[id(conn)] = self.s
        if _active > MAX_CONNECTIONS:
            conn.abort()

    def connection_lost(self, exc: Exception | None) -> None:
        global _active
        _active = max(0, _active - 1)
        if self.conn is not None:
            _SESSIONS.pop(id(self.conn), None)
        if self.s is not None:
            _persist(self.s)

    def begin_auth(self, username: str) -> bool:
        if self.s is not None and not self.s.client and self.conn is not None:
            self.s.client = str(self.conn.get_extra_info("client_version") or "")[:255]
        return True

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        s = self.s
        if s is None:
            return False
        if len(s.attempts) < 50:
            s.attempts.append([username[:64], password[:128]])
        _first_touch(s)
        ok = self.shell and password in WEAK_PASSWORDS
        if ok:
            s.logged_in = True
        return ok

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        s = self.s
        if s is not None and len(s.attempts) < 50:
            s.attempts.append([username[:64], f"key {key.get_fingerprint()}"])
            _first_touch(s)
        return False

    def kbdint_auth_supported(self) -> bool:
        return False


_SESSIONS: dict[int, _Session] = {}


def _first_touch(s: _Session) -> None:
    """Score the source the moment it tries to log in (once per connection)."""
    if s.recorded:
        return
    s.recorded = True
    now = time.time()
    if len(_recent) > 20000:  # bounded: forget addresses that went quiet
        for ip in [ip for ip, ts in _recent.items() if not ts or now - ts[-1] > 600]:
            del _recent[ip]
        if len(_recent) > 20000:
            _recent.clear()
    hits = [t for t in _recent[s.ip] if now - t < 600]
    hits.append(now)
    _recent[s.ip] = hits[-50:]
    if len(hits) > 20:  # a single bot hammering: keep scoring cheap
        return
    from . import honeypot

    user, secret = s.attempts[0] if s.attempts else ("", "")
    try:
        honeypot.record(s.ip, s.port, f"ssh login {user!r} / {secret[:40]!r}", kind="ssh_honeypot")
    except Exception:  # noqa: BLE001
        log.exception("honeypot record failed")


def _persist(s: _Session) -> None:
    if not s.attempts and not s.commands:
        return
    if len([t for t in _recent[s.ip] if time.time() - t < 600]) > 20 and not s.logged_in:
        return
    try:
        with session_scope() as db:
            db.add(HoneypotSession(ip=s.ip, port=s.port, started_at=s.started, ended_at=utcnow(), client=s.client,
                                   attempts=s.attempts, logged_in=s.logged_in, commands=s.commands[:MAX_COMMANDS], urls=s.urls[:50]))
    except Exception:  # noqa: BLE001
        log.exception("could not store honeypot session")
    if s.logged_in and s.commands:
        from .notify import notify

        notify("honeypot", "medium", f"Attacker {s.ip} logged into the SSH honeypot",
               f"{len(s.commands)} command(s), first: {s.commands[0][:120]}" + (f" - malware URL(s): {', '.join(s.urls[:3])}" if s.urls else ""),
               dedup_key=f"hpssh:{s.ip}", link_path="/#/shield/honeypot")


def answer(line: str) -> str | None:
    """Canned response for one command line. None means 'close the session'."""
    line = line.strip()
    if not line:
        return ""
    out = []
    for part in re.split(r"\s*(?:;|&&|\|\|)\s*", line):
        part = part.strip()
        if not part:
            continue
        if part in ("exit", "logout", "quit"):
            return None
        if part in FAKE:
            out.append(FAKE[part])
            continue
        try:
            argv = shlex.split(part)
        except ValueError:
            argv = part.split()
        cmd = argv[0].rsplit("/", 1)[-1] if argv else ""
        if cmd == "echo":
            out.append(" ".join(a for a in argv[1:] if not a.startswith("-")))
        elif cmd in ("wget", "curl", "tftp", "ftpget"):
            url = next((u for u in URL_RE.findall(part)), "")
            host = re.sub(r"^\w+://", "", url).split("/")[0] if url else "?"
            out.append(f"Connecting to {host}... failed: Connection timed out." if cmd == "wget" else
                       f"curl: (28) Failed to connect to {host} port 80 after 130412 ms: Connection timed out")
        elif cmd in SILENT or cmd.startswith("./") or argv and argv[0].startswith("./"):
            continue
        elif cmd in ("cat", "head", "tail", "grep"):
            out.append(f"{cmd}: {argv[-1] if len(argv) > 1 else ''}: No such file or directory")
        elif cmd:
            out.append(f"-bash: {cmd}: command not found")
    return "\n".join(o for o in out if o)


async def _process(process: asyncssh.SSHServerProcess) -> None:
    s = _SESSIONS.get(id(process.get_extra_info("connection")))
    prompt = "root@" + HOSTNAME + ":~# "

    def record(line: str) -> None:
        if s is not None and len(s.commands) < MAX_COMMANDS:
            s.commands.append(line[:1000])
            for u in URL_RE.findall(line):
                if u not in s.urls and len(s.urls) < 50:
                    s.urls.append(u[:500])

    try:
        if process.command is not None:  # ssh host 'command'
            record(process.command)
            res = answer(process.command[:4096])
            if res:
                process.stdout.write(res + "\n")
            process.exit(0)
            return
        process.stdout.write("Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\n\n"
                             " * Documentation:  https://help.ubuntu.com\n\nLast login: Tue Nov 28 08:41:17 2023 from 10.0.0.12\n")
        deadline = time.monotonic() + SESSION_SECONDS
        while time.monotonic() < deadline and (s is None or len(s.commands) < MAX_COMMANDS):
            process.stdout.write(prompt)
            try:
                line = await asyncio.wait_for(process.stdin.readline(), max(1, deadline - time.monotonic()))
            except (asyncio.TimeoutError, asyncssh.BreakReceived, asyncssh.TerminalSizeChanged):
                break
            if not line:
                break
            line = line.rstrip("\r\n")[:4096]
            record(line)
            res = answer(line)
            if res is None:
                break
            if res:
                process.stdout.write(res + "\n")
            await asyncio.sleep(0.05)
    except Exception:  # noqa: BLE001
        pass
    process.exit(0)


async def reconfigure(port: int, shell: bool = False) -> dict[str, Any]:
    global _server
    port = int(port or 0)
    if _server is not None and (port != _state["port"] or shell != _state["shell"]):
        _server.close()
        _server = None
    _state.update(port=port, shell=bool(shell), error="")
    if port <= 0 or _server is not None:
        return status()
    try:
        _server = await asyncssh.create_server(
            lambda: HoneyServer(bool(shell)), host="", port=port, server_host_keys=_host_keys(),
            server_version=SERVER_VERSION, process_factory=_process, login_timeout=60, allow_scp=False,
            agent_forwarding=False, encoding="utf-8", keepalive_interval=0)
        log.info("SSH honeypot listening on port %s (%s)", port, "fake shell" if shell else "credential capture")
    except (OSError, asyncssh.Error) as exc:
        _state["error"] = str(getattr(exc, "strerror", None) or exc)
        log.warning("SSH honeypot on port %s failed: %s", port, exc)
    return status()


def status() -> dict[str, Any]:
    return {"port": _state["port"], "shell": _state["shell"], "listening": _server is not None,
            "error": _state["error"], "active": _active}
