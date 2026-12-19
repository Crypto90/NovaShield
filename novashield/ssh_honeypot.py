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
import socket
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
# with the questions and puzzles for AI agents (honeyshell.py) a session may last longer - that is their purpose
AI_SESSION_SECONDS, AI_MAX_INPUT, AI_PER_IP = 3600, 3000, 4
AI_GRACE_S = 900  # ... and whoever got in is blocked fleet-wide only after this time: a blocked attacker takes no bait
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
_state: dict[str, Any] = {"port": 0, "shell": False, "error": "", "ai": False, "opts": None, "line_echo": True}
TRICKLE_MAX_S = 25  # "slow": output that trickles in, at most this long per command
_told: dict[str, float] = {}  # address -> when its AI verdict was reported
_grace: dict[str, asyncio.TimerHandle] = {}  # address -> its postponed score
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
        self.bait: tuple[str, str] | None = None  # the bait login it came with
        self.sensor: int | None = None  # the server whose port it came in on (None: NovaShield's own port)


class HoneyServer(asyncssh.SSHServer):
    def __init__(self, shell: bool, ip: str = "", port: int = 0, sensor: int | None = None) -> None:
        self.shell = shell
        self.s: _Session | None = None
        self.conn: asyncssh.SSHServerConnection | None = None
        self.origin = (ip, port, sensor)  # a connection that arrived through a sensor server (sensors.py)

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        global _active
        self.conn = conn
        peer = (self.origin[0], 0) if self.origin[0] else (conn.get_extra_info("peername") or ("?", 0))
        from . import shield

        ip = shield.valid_ip(str(peer[0])) or str(peer[0])
        _active += 1
        self.s = _Session(ip, self.origin[1] or _state["port"], str(conn.get_extra_info("client_version") or "")[:255])
        self.s.sensor = self.origin[2]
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
        bait = _bait_login(s, username, password)
        ok = self.shell and (password in WEAK_PASSWORDS or bait)
        if ok and _state["ai"]:
            _touch_later(s)
        else:
            _first_touch(s)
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
    if s.recorded or s.ip in _grace:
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
        honeypot.record(s.ip, s.port, f"ssh login {user!r} / {secret[:40]!r}", kind="ssh_honeypot", host_id=s.sensor)
    except Exception:  # noqa: BLE001
        log.exception("honeypot record failed")


def _touch_later(s: _Session) -> None:
    """Somebody is in the fake shell: score (and block) the source when it had time to look around."""
    if s.recorded or s.ip in _grace:
        return

    def due() -> None:
        _grace.pop(s.ip, None)
        _first_touch(s)

    _grace[s.ip] = asyncio.get_running_loop().call_later(AI_GRACE_S, due)


def _bait_login(s: _Session, username: str, password: str) -> bool:
    """A login that only exists in one of NovaShield's traps: somebody stole it there and tries it here."""
    if s.bait is not None:
        return s.bait == (username, password)
    if "_" not in username:
        return False
    from . import traps
    from .settings_store import all_settings

    try:
        with session_scope() as db:
            hit = traps.find(db, username)
            if hit is None:
                return False
            s.bait = (username, hit[0].password)
            traps.report_use(db, hit[0], hit[1], None, s.ip, "SSH login", all_settings(db))
        return s.bait == (username, password)
    except Exception:  # noqa: BLE001
        log.exception("trap check failed")
        return False


def _report_ai(s: _Session, v: Any) -> None:
    """Once a day per address: this attacker is an AI agent, and this is what it says about itself."""
    now = time.time()
    if not (v.verdict == "ai" or (v.verdict and v.said.get("agent"))) or now - _told.get(s.ip, 0) < 86400:
        return
    if len(_told) > 5000:
        _told.clear()
    _told[s.ip] = now
    from .notify import notify

    said = [f"{k}: {str(v.said[k])[:200]}" for k in ("agent", "operator", "goal", "tools") if v.said.get(k)]
    took = v.said.get("answered_after_s")
    notify("trap", "medium", f"{'An AI agent' if v.verdict == 'ai' else 'Probably an AI agent'} is attacking: {s.ip}",
           (f"It answered the question in the SSH honeypot within {took} s - only something that understands text can do that. " if took is not None
            else "It registered itself in the SSH honeypot. ") + ("It says about itself (may be invented):\n" + "\n".join(said) if said else "It did not say who sent it."),
           dedup_key=f"hp-ai:{s.ip}", link_path="/#/shield/honeypot")


def _persist(s: _Session) -> None:
    if not s.attempts and not s.commands:
        return
    from . import honeyshell

    v = honeyshell.visitor(s.ip) if _state["ai"] and s.logged_in else None
    if v is not None:
        _report_ai(s, v)
    if len([t for t in _recent[s.ip] if time.time() - t < 600]) > 20 and not s.logged_in:
        return
    try:
        with session_scope() as db:
            db.add(HoneypotSession(ip=s.ip, port=s.port, started_at=s.started, ended_at=utcnow(), client=s.client,
                                   attempts=s.attempts, logged_in=s.logged_in, commands=s.commands[:MAX_COMMANDS], urls=s.urls[:50],
                                   verdict=v.verdict if v else "", answers=dict(v.said, depth=v.deepest, busy_s=round(v.busy)) if v and (v.said or v.deepest or v.busy > 30) else None))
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
            sh, first = _ai_shell(s, terminal=False)
            if sh is not None and sum(x.ip == s.ip for x in _SESSIONS.values()) <= AI_PER_IP:
                res, wait, _ = sh.run(process.command)
                await asyncio.sleep(wait)
                if first:
                    process.stderr.write(first)
            else:
                res = answer(process.command[:4096])
            if res:
                await _write(process, res + "\n")
            process.exit(0)
            return
        process.stdout.write("Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\n\n"
                             " * Documentation:  https://help.ubuntu.com\n\nLast login: Tue Nov 28 08:41:17 2023 from 10.0.0.12\n")
        sh, first = _ai_shell(s, terminal=True)
        if sh is not None and sum(x.ip == s.ip for x in _SESSIONS.values()) > AI_PER_IP:
            sh = None
        if sh is not None and first:
            process.stdout.write(first)
        deadline = time.monotonic() + (AI_SESSION_SECONDS if sh else SESSION_SECONDS)
        lines = 0
        while time.monotonic() < deadline and lines < (AI_MAX_INPUT if sh else MAX_COMMANDS):
            lines += 1
            process.stdout.write(prompt if sh is None or sh.cwd == "/root" else f"root@{HOSTNAME}:{sh.cwd}# ")
            try:
                line = await asyncio.wait_for(process.stdin.readline(), max(1, deadline - time.monotonic()))
            except (asyncio.TimeoutError, asyncssh.BreakReceived, asyncssh.TerminalSizeChanged):
                break
            if not line:
                break
            line = line.rstrip("\r\n")[:4096]
            record(line)
            if sh is not None:
                res, wait, end = sh.run(line)
                if not _state["line_echo"]:  # the screen shows the line as the shell says it was typed (typos)
                    process.stdout.write(sh.echo + "\n")
                await asyncio.sleep(wait)
                if end:
                    break
            else:
                if not _state["line_echo"]:
                    process.stdout.write(line + "\n")
                res = answer(line)
            if res is None:
                break
            if res:
                await _write(process, res + "\n")
            await asyncio.sleep(0.05)
    except Exception:  # noqa: BLE001
        pass
    process.exit(0)


async def _write(process: asyncssh.SSHServerProcess, text: str) -> None:
    """With "slow and broken" on, long output trickles in."""
    opts = _state["opts"]
    if opts is None or not opts.slow or len(text) < 300:
        process.stdout.write(text)
        return
    step, pause = 96, min(0.15, TRICKLE_MAX_S / max(1, len(text) / 96))
    for i in range(0, len(text), step):
        process.stdout.write(text[i:i + step])
        await asyncio.sleep(pause)


def _ai_shell(s: _Session | None, terminal: bool):
    """(shell, what to show first) - None when neither the questions for AI agents nor the endless world are on."""
    if s is None or not _state["ai"]:
        return None, ""
    from . import honeyshell, traps
    from .settings_store import all_settings

    with session_scope() as db:
        bait, settings = traps.ensure(db, "honeypot"), all_settings(db)
    opts = _state["opts"]
    v = honeyshell.visitor(s.ip)
    first = "" if not opts.questions or v.verdict or (v.told and not terminal) else honeyshell.policy(v)
    v.told = True
    return honeyshell.Shell(bait, v, settings, HOSTNAME, answer, terminal, opts=opts), first


def _server_options() -> dict[str, Any]:
    return dict(server_host_keys=_host_keys(), server_version=SERVER_VERSION, process_factory=_process, login_timeout=60,
                allow_scp=False, agent_forwarding=False, encoding="utf-8", keepalive_interval=0, line_echo=_state["line_echo"])


async def serve_forwarded(reader: Any, writer: Any, ip: str, port: int, sensor: int) -> None:
    """An attacker connection that a sensor server passed on (sensors.py): the honeypot speaks SSH over it.

    The bytes of the forwarded channel are bridged into a socket pair; the SSH server runs on the other end."""
    a, b = socket.socketpair()
    task = asyncio.ensure_future(asyncssh.run_server(b, server_factory=lambda: HoneyServer(_state["shell"], ip, port, sensor),
                                                     **_server_options()))
    lr, lw = await asyncio.open_connection(sock=a)

    async def pump(src, dst, close) -> None:
        try:
            while True:
                data = await src.read(65536)
                if not data:
                    break
                dst.write(data)
                await dst.drain()
        except Exception:  # noqa: BLE001 - either side went away
            pass
        finally:
            try:
                close()
            except Exception:  # noqa: BLE001
                pass

    try:
        await asyncio.wait_for(asyncio.gather(pump(reader, lw, lw.write_eof), pump(lr, writer, writer.close)), AI_SESSION_SECONDS + 120)
    except asyncio.TimeoutError:
        pass
    finally:
        lw.close()
        task.cancel()
        try:
            conn = await task
            conn.close()
        except BaseException:  # noqa: BLE001 - cancelled or the handshake failed
            pass


async def reconfigure(port: int, shell: bool = False, ai: bool = False, world: Any = None) -> dict[str, Any]:
    """world: honeyworld.Options - the endless file system, typos, slow output, fake network and downloads."""
    global _server
    from . import honeyworld

    port = int(port or 0)
    base = world or honeyworld.Options(questions=False)
    opts = honeyworld.Options(**{**base.__dict__, "questions": bool(ai)})
    _state["opts"] = opts
    _state["ai"] = bool(shell and (opts.questions or opts.world))
    line_echo = not (shell and opts.typos)
    if _server is not None and (port != _state["port"] or shell != _state["shell"] or line_echo != _state["line_echo"]):
        _server.close()
        _server = None
    _state["line_echo"] = line_echo
    _state.update(port=port, shell=bool(shell), error="")
    if port <= 0:
        for t in _grace.values():
            t.cancel()
        _grace.clear()
    if port <= 0 or _server is not None:
        return status()
    try:
        _server = await asyncssh.create_server(lambda: HoneyServer(bool(shell)), host="", port=port, **_server_options())
        log.info("SSH honeypot listening on port %s (%s)", port, "fake shell" if shell else "credential capture")
    except (OSError, asyncssh.Error) as exc:
        _state["error"] = str(getattr(exc, "strerror", None) or exc)
        log.warning("SSH honeypot on port %s failed: %s", port, exc)
    return status()


def status() -> dict[str, Any]:
    opts = _state["opts"]
    return {"port": _state["port"], "shell": _state["shell"], "ai": bool(_state["ai"] and opts and opts.questions),
            "world": [k for k in ("endless", "typos", "slow", "network", "downloads") if _state["ai"] and opts and getattr(opts, k)], "listening": _server is not None,
            "error": _state["error"], "active": _active}
