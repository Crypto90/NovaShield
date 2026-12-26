# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""SSH transport with host-key pinning (trust on first use) and safe privilege escalation."""
from __future__ import annotations

import asyncio
import logging
import re
import secrets
import shlex
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any

import asyncssh

from . import ssh_mldsa

log = logging.getLogger("novashield.ssh")

ssh_mldsa.register()  # post-quantum ssh-mldsa44-ed25519 keys (OpenSSH 10.6+), if the crypto library supports ML-DSA

SUDO_MARKER = "__NOVASHIELD_BEGIN__"
MAX_OUTPUT = 2 * 1024 * 1024  # bytes one command may print
MAX_REPORT = 2 * 1024 * 1024 * 1024  # the same for a collector report: scanner.parse.Report keeps a small part of long logs
MAX_TAIL = 1_000_000  # characters of a streamed command's output that are kept


class SSHError(Exception):
    """Connection or authentication problem."""


class ConnectionLost(SSHError):
    """The connection broke while a command was running: how it ended is unknown and its output is incomplete."""

    def __init__(self) -> None:
        super().__init__("the connection was lost before the command had finished")


class OutputTooLarge(SSHError):
    def __init__(self, what: str | int) -> None:
        """what: the limit - a number of bytes, or a description."""
        super().__init__(f"the server sent more than {what if isinstance(what, str) else f'{what / 1024 / 1024:.0f} MB'} - not evaluated")


class HostKeyMismatch(SSHError):
    def __init__(self, expected_fp: str, presented_fp: str, verified: bool = False):
        super().__init__(
            (f"SSH host key does not match the fingerprint you verified on the server ({expected_fp}); the server presented "
             f"{presented_fp}. Possible man-in-the-middle attack or a typo in the fingerprint. Connection refused.") if verified else
            (f"SSH host key changed! pinned {expected_fp}, server presented {presented_fp}. "
             "Possible man-in-the-middle attack or reinstalled server. Connection refused.")
        )
        self.expected_fp = expected_fp
        self.presented_fp = presented_fp


@dataclass
class Target:
    address: str
    port: int
    username: str
    private_key: str | None = None
    passphrase: str | None = None
    password: str | None = None
    pinned_host_key: str | None = None
    sudo_mode: str = "nopasswd"  # none | nopasswd | password
    sudo_password: str | None = None
    expected_fps: list[str] = field(default_factory=list)  # fingerprints the admin verified on the server (SHA256:...)


@dataclass
class RunResult:
    exit_status: int
    stdout: str
    stderr: str
    duration: float


def fingerprint(public_key_openssh: str) -> str:
    return asyncssh.import_public_key(public_key_openssh).get_fingerprint("sha256")


# key types NovaShield can generate -> SSH algorithm. Ed25519 stays the default: it works on every server, while
# ssh-mldsa44-ed25519 (ML-DSA-44 + Ed25519, post-quantum) needs OpenSSH 10.6 or newer on the server.
KEY_TYPES = {"ed25519": "ssh-ed25519", "mldsa44-ed25519": ssh_mldsa.ALGORITHM}
DEFAULT_KEY_TYPE = "ed25519"


def key_types() -> list[str]:
    """The key types this installation can generate."""
    return [t for t, alg in KEY_TYPES.items() if alg != ssh_mldsa.ALGORITHM or ssh_mldsa.available]


def generate_keypair(comment: str = "novashield", key_type: str = DEFAULT_KEY_TYPE) -> tuple[str, str]:
    if key_type not in KEY_TYPES:
        raise SSHError(f"unknown key type {key_type!r}")
    if key_type not in key_types():
        raise SSHError(f"{key_type} keys are not available: the installed cryptography library has no ML-DSA support")
    key = asyncssh.generate_private_key(KEY_TYPES[key_type], comment=comment)
    return key.export_private_key("openssh").decode(), key.export_public_key("openssh").decode().strip()


def key_type_of(public_key_openssh: str) -> str:
    """The SSH algorithm of a public key ("ssh-ed25519", "ssh-mldsa44-ed25519", ...), "" if it cannot be read."""
    try:
        return asyncssh.import_public_key(public_key_openssh).algorithm.decode()
    except (asyncssh.KeyImportError, ValueError):
        return ""


def public_from_private(private_key: str, passphrase: str | None = None) -> str:
    key = asyncssh.import_private_key(private_key, passphrase or None)
    return key.export_public_key("openssh").decode().strip()


# one entry per host key type, most preferred first: a server that has a post-quantum host key is pinned with that one
HOST_KEY_ALG_GROUPS = ([[ssh_mldsa.ALGORITHM]] if ssh_mldsa.available else []) + [
    ["ssh-ed25519"], ["ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"],
    ["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"]]
PREFERRED_HOST_KEY_ALGS = [alg for group in HOST_KEY_ALG_GROUPS for alg in group]
FP_RE = re.compile(r"SHA256:[A-Za-z0-9+/]{43}=?")


def parse_fingerprints(text: str) -> list[str]:
    """Pull SHA256 fingerprints out of pasted `ssh-keygen -lf` output (any number of lines)."""
    return list(dict.fromkeys(m.rstrip("=") for m in FP_RE.findall(text or "")))


def _algs_for(public_key_openssh: str) -> list[str]:
    alg = asyncssh.import_public_key(public_key_openssh).algorithm.decode()
    return ["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"] if alg == "ssh-rsa" else [alg]


async def fetch_host_key(address: str, port: int, timeout: float = 15, algs: list[str] | None = None) -> str:
    """Return the server's host key without authenticating (ML-DSA, then Ed25519 preferred, or the pinned key's type)."""
    try:
        key = await asyncio.wait_for(asyncssh.get_server_host_key(
            address, port, server_host_key_algs=algs or PREFERRED_HOST_KEY_ALGS, config=[]), timeout)
    except (OSError, asyncssh.Error, asyncio.TimeoutError) as exc:
        raise SSHError(f"cannot reach {address}:{port}: {exc or type(exc).__name__}") from exc
    if key is None:
        raise SSHError("server did not present a host key")
    return key.export_public_key("openssh").decode().strip()


def _feed(proc: asyncssh.SSHClientProcess, data: str | bytes) -> None:
    """Send a command its whole input. One that ended without reading it has said why: output and exit status follow."""
    try:
        proc.stdin.write(data)
        proc.stdin.write_eof()
    except BrokenPipeError:
        pass


class Connection:
    """An authenticated SSH connection to a target."""

    def __init__(self, target: Target, conn: asyncssh.SSHClientConnection, host_key: str):
        self.target = target
        self.conn = conn
        self.host_key = host_key

    @property
    def is_root(self) -> bool:
        return self.target.username == "root"

    def _error(self, exc: Exception) -> SSHError:
        return ConnectionLost() if self.conn.is_closed() else SSHError(str(exc) or type(exc).__name__)

    async def run(self, command: str, input: str | None = None, timeout: float = 120, limit: int | None = None,
                  out: Any = None) -> RunResult:
        """Run a command to its end. Raises SSHError when it takes longer than ``timeout``, prints more than ``limit``
        bytes (MAX_OUTPUT) or the connection breaks - a result always has the exit status the server reported.
        ``out``: takes the output in place of a bytearray (extend, decode), e.g. a scanner.parse.Report."""
        limit = limit or MAX_OUTPUT
        start = time.monotonic()
        out, err = bytearray() if out is None else out, bytearray()
        size = 0
        proc = None

        async def read(stream, into: Any) -> None:
            nonlocal size
            while data := await stream.read(65536):
                size += len(data)
                into.extend(data)
                if size > limit or len(err) > MAX_OUTPUT:
                    raise OutputTooLarge(limit if size > limit else MAX_OUTPUT)

        try:
            async with asyncio.timeout(timeout):
                proc = await self.conn.create_process(command, encoding=None)
                if input:
                    _feed(proc, input.encode())
                await asyncio.gather(read(proc.stdout, out), read(proc.stderr, err))
                await proc.wait_closed()
        except TimeoutError as exc:
            raise SSHError(f"command timed out after {timeout:.0f}s") from exc
        except (OSError, asyncssh.Error) as exc:
            raise self._error(exc) from exc
        finally:
            if proc is not None:
                proc.close()
        if proc.exit_status is None:
            raise ConnectionLost()
        return RunResult(proc.exit_status, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"), time.monotonic() - start)

    def wrap(self, script: str, privileged: bool = True, env: dict[str, str] | None = None) -> tuple[str, str]:
        """Return (command, stdin payload) to run a POSIX sh script, optionally as root.

        ``env`` values are passed as shell-quoted variable assignments; the SSH
        client address is always forwarded as NS_SSH_CLIENT (sudo strips it).
        """
        env = dict(env or {})
        assigns = " ".join(f"{k}={shlex.quote(str(v))}" for k, v in env.items())
        inner_env = f'env NS_SSH_CLIENT="$SSH_CLIENT" {assigns}'.strip()
        mode = self.target.sudo_mode if (privileged and not self.is_root) else "none"
        if mode == "nopasswd":
            return f"sudo -n {inner_env} sh -s", script
        if mode == "password":
            # The password is fed on stdin, never on the command line. The marker
            # protects against sudo not asking (cached/NOPASSWD): the inner shell
            # discards everything up to the marker, so the password is never executed.
            # (behind sudo $SSH_CLIENT is empty: the shell in front of it hands it on as an argument)
            reader = f"NS_SSH_CLIENT=$1; export NS_SSH_CLIENT; while IFS= read -r l; do [ \"$l\" = {SUDO_MARKER} ] && exec env {assigns} sh -s; done"
            cmd = f"sudo -S -k -p '' sh -c {shlex.quote(reader)} sh \"$SSH_CLIENT\""
            payload = f"{self.target.sudo_password or self.target.password or ''}\n{SUDO_MARKER}\n{script}"
            return cmd, payload
        return f"{inner_env} sh -s", script

    async def run_script(self, script: str, privileged: bool = True, timeout: float = 300,
                         env: dict[str, str] | None = None, limit: int | None = None, out: Any = None) -> RunResult:
        cmd, payload = self.wrap(script, privileged, env)
        return await self.run(cmd, input=payload, timeout=timeout, limit=limit, out=out)

    async def stream_script(self, script: str, on_output, privileged: bool = True, timeout: float = 1800) -> RunResult:
        """Run a script and call ``on_output(text)`` with output chunks as they arrive."""
        cmd, payload = self.wrap(script, privileged)
        return await self.stream(cmd, payload, on_output, timeout)

    async def stream(self, cmd: str, payload: str, on_output, timeout: float = 1800) -> RunResult:
        """Run a command with ``payload`` on stdin, calling ``on_output(text)`` with output as it arrives. The result has
        only the last MAX_TAIL characters: a long job is not stopped because it prints much."""
        start = time.monotonic()
        chunks: deque[str] = deque()
        size = 0
        try:
            proc = await self.conn.create_process(cmd, encoding="utf-8", errors="replace", stderr=asyncssh.STDOUT)
        except (OSError, asyncssh.Error) as exc:
            raise self._error(exc) from exc
        _feed(proc, payload)

        async def pump() -> None:
            nonlocal size
            while data := await proc.stdout.read(4096):
                chunks.append(data)
                size += len(data)
                while size > MAX_TAIL:
                    size -= len(chunks.popleft())
                await on_output(data)

        try:
            await asyncio.wait_for(pump(), timeout)
            await asyncio.wait_for(proc.wait_closed(), 30)
        except asyncio.TimeoutError as exc:
            proc.close()
            raise SSHError(f"timed out after {timeout:.0f}s") from exc
        except (OSError, asyncssh.Error) as exc:
            raise self._error(exc) from exc
        if proc.exit_status is None:
            raise ConnectionLost()
        return RunResult(proc.exit_status, "".join(chunks), "", time.monotonic() - start)

    async def root_shell(self) -> "RootShell":
        sh = RootShell(self)
        await sh.start()
        return sh

    async def close(self) -> None:
        self.conn.close()
        try:
            await asyncio.wait_for(self.conn.wait_closed(), 5)
        except Exception:  # noqa: BLE001
            pass

    async def __aenter__(self) -> "Connection":
        return self

    async def __aexit__(self, *exc) -> None:
        await self.close()


async def connect(target: Target, timeout: float = 20) -> Connection:
    """Connect and authenticate. Pins the host key on first use (caller stores it)."""
    expected = {f.rstrip("=") for f in target.expected_fps}
    pinned_fp = fingerprint(target.pinned_host_key).rstrip("=") if target.pinned_host_key else None
    if target.pinned_host_key and (not expected or pinned_fp in expected):
        # the login itself accepts no other key. One connection, not two: firewalls count them (ufw's "limit": 6 within 30 seconds)
        presented = asyncssh.import_public_key(target.pinned_host_key).export_public_key("openssh").decode().strip()
    else:
        # nothing pinned yet, or the admin verified other fingerprints (e.g. the Ed25519 key while an older
        # NovaShield pinned the RSA key): the server must present one of the verified keys, which is then pinned
        presented = await fetch_host_key(target.address, target.port, timeout)
        if expected and fingerprint(presented).rstrip("=") not in expected:
            # a server has one host key per type and presents the most preferred one first; the admin may have
            # verified another one (e.g. the Ed25519 key of a server that also has an ML-DSA key)
            first, presented = presented, await _fetch_verified_host_key(target, timeout, expected, _algs_for(presented))
            if presented is None:
                raise HostKeyMismatch(target.expected_fps[0], fingerprint(first), verified=True)
    trusted = asyncssh.import_public_key(presented)

    kwargs: dict = dict(
        host=target.address, port=target.port, username=target.username,
        known_hosts=([trusted], [], []), agent_path=None, client_keys=[],
        connect_timeout=timeout, login_timeout=timeout, keepalive_interval=30,
        config=[],  # never read ~/.ssh/config of the NovaShield container
    )
    if target.private_key:
        try:
            kwargs["client_keys"] = [asyncssh.import_private_key(target.private_key, target.passphrase or None)]
        except (asyncssh.KeyImportError, ValueError) as exc:
            raise SSHError(f"cannot load private key: {exc}") from exc
    if target.password:
        kwargs["password"] = target.password
    else:
        kwargs["password"] = None
        kwargs["kbdint_auth"] = False
    try:
        conn = await asyncssh.connect(**kwargs)
    except asyncssh.HostKeyNotVerifiable as exc:
        try:
            other = fingerprint(await fetch_host_key(target.address, target.port, timeout, _algs_for(presented)))
        except SSHError:
            other = "unknown"
        raise HostKeyMismatch(fingerprint(presented), other) from exc
    except asyncssh.PermissionDenied as exc:
        raise SSHError(f"authentication failed for {target.username}@{target.address}") from exc
    except (OSError, asyncssh.Error, asyncio.TimeoutError) as exc:
        raise SSHError(f"connection to {target.address}:{target.port} failed: {exc or type(exc).__name__}") from exc
    return Connection(target, conn, presented)


async def _fetch_verified_host_key(target: Target, timeout: float, expected: set[str], seen: list[str]) -> str | None:
    """Ask for the server's other host key types; return the first key whose fingerprint the admin verified."""
    for algs in HOST_KEY_ALG_GROUPS:
        if set(algs) & set(seen):
            continue
        try:
            key = await fetch_host_key(target.address, target.port, timeout, algs)
        except SSHError:  # the server has no host key of this type
            continue
        if fingerprint(key).rstrip("=") in expected:
            return key
    return None


class RootShell:
    """A root shell kept open over one SSH session.

    It stays root while the scripts it runs change the very sudo rules and keys that opened it - used to
    switch a server to the gate and to roll the switch back if the new access does not work.
    """

    def __init__(self, conn: Connection):
        self.conn = conn
        self.proc = None

    async def start(self) -> None:
        cmd, prefix = self.conn.wrap("", privileged=True)
        try:
            self.proc = await self.conn.conn.create_process(cmd, encoding="utf-8", errors="replace", stderr=asyncssh.STDOUT)
        except (OSError, asyncssh.Error) as exc:
            raise SSHError(str(exc) or type(exc).__name__) from exc
        if prefix:
            self.proc.stdin.write(prefix)
        r = await self.run("id -u", timeout=60)
        if r.stdout.strip().split("\n")[-1].strip() != "0":
            raise SSHError(f"could not open a root shell: {r.stdout.strip()[-200:]}")

    async def run(self, script: str, timeout: float = 300) -> RunResult:
        marker = "NS_DONE_" + secrets.token_hex(6)
        start = time.monotonic()
        out: list[str] = []
        size = 0

        async def read() -> int:
            nonlocal size
            while True:
                line = await self.proc.stdout.readline()
                size += len(line)
                if size > MAX_OUTPUT:
                    raise OutputTooLarge(MAX_OUTPUT)
                if not line:
                    raise SSHError("root shell closed: " + "".join(out)[-300:])
                if line.startswith(marker):
                    return int(line.split()[1])
                out.append(line)

        try:
            self.proc.stdin.write(f"sh -s <<'{marker}_EOF'\n{script.rstrip()}\n{marker}_EOF\necho \"{marker} $?\"\n")
            code = await asyncio.wait_for(read(), timeout)
        except asyncio.TimeoutError as exc:
            raise SSHError(f"timed out after {timeout:.0f}s") from exc
        except (OSError, asyncssh.Error) as exc:
            raise self.conn._error(exc) from exc
        return RunResult(code, "".join(out), "", time.monotonic() - start)

    async def close(self) -> None:
        if self.proc is not None:
            try:
                self.proc.stdin.write_eof()
            except (OSError, asyncssh.Error):
                pass
            self.proc.close()
