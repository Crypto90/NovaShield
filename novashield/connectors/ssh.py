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
from dataclasses import dataclass, field

import asyncssh

log = logging.getLogger("novashield.ssh")

SUDO_MARKER = "__NOVASHIELD_BEGIN__"


class SSHError(Exception):
    """Connection or authentication problem."""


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


def generate_keypair(comment: str = "novashield") -> tuple[str, str]:
    key = asyncssh.generate_private_key("ssh-ed25519", comment=comment)
    return key.export_private_key("openssh").decode(), key.export_public_key("openssh").decode().strip()


def public_from_private(private_key: str, passphrase: str | None = None) -> str:
    key = asyncssh.import_private_key(private_key, passphrase or None)
    return key.export_public_key("openssh").decode().strip()


PREFERRED_HOST_KEY_ALGS = ["ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
                           "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"]
FP_RE = re.compile(r"SHA256:[A-Za-z0-9+/]{43}=?")


def parse_fingerprints(text: str) -> list[str]:
    """Pull SHA256 fingerprints out of pasted `ssh-keygen -lf` output (any number of lines)."""
    return list(dict.fromkeys(m.rstrip("=") for m in FP_RE.findall(text or "")))


def _algs_for(public_key_openssh: str) -> list[str]:
    alg = asyncssh.import_public_key(public_key_openssh).algorithm.decode()
    return ["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"] if alg == "ssh-rsa" else [alg]


async def fetch_host_key(address: str, port: int, timeout: float = 15, algs: list[str] | None = None) -> str:
    """Return the server's host key without authenticating (Ed25519 preferred, or the pinned key's type)."""
    try:
        key = await asyncio.wait_for(asyncssh.get_server_host_key(
            address, port, server_host_key_algs=algs or PREFERRED_HOST_KEY_ALGS, config=[]), timeout)
    except (OSError, asyncssh.Error, asyncio.TimeoutError) as exc:
        raise SSHError(f"cannot reach {address}:{port}: {exc or type(exc).__name__}") from exc
    if key is None:
        raise SSHError("server did not present a host key")
    return key.export_public_key("openssh").decode().strip()


class Connection:
    """An authenticated SSH connection to a target."""

    def __init__(self, target: Target, conn: asyncssh.SSHClientConnection, host_key: str):
        self.target = target
        self.conn = conn
        self.host_key = host_key

    @property
    def is_root(self) -> bool:
        return self.target.username == "root"

    async def run(self, command: str, input: str | None = None, timeout: float = 120) -> RunResult:
        start = time.monotonic()
        try:
            res = await self.conn.run(command, input=input, check=False, timeout=timeout,
                                      encoding="utf-8", errors="replace")
        except asyncssh.TimeoutError as exc:
            raise SSHError(f"command timed out after {timeout:.0f}s") from exc
        except (OSError, asyncssh.Error) as exc:
            raise SSHError(str(exc) or type(exc).__name__) from exc
        status = res.exit_status if res.exit_status is not None else (255 if res.exit_signal else 0)
        return RunResult(status, res.stdout or "", res.stderr or "", time.monotonic() - start)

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
            reader = f"while IFS= read -r l; do [ \"$l\" = {SUDO_MARKER} ] && exec {inner_env} sh -s; done"
            cmd = f"sudo -S -k -p '' sh -c {shlex.quote(reader)}"
            payload = f"{self.target.sudo_password or self.target.password or ''}\n{SUDO_MARKER}\n{script}"
            return cmd, payload
        return f"{inner_env} sh -s", script

    async def run_script(self, script: str, privileged: bool = True, timeout: float = 300,
                         env: dict[str, str] | None = None) -> RunResult:
        cmd, payload = self.wrap(script, privileged, env)
        return await self.run(cmd, input=payload, timeout=timeout)

    async def stream_script(self, script: str, on_output, privileged: bool = True, timeout: float = 1800) -> RunResult:
        """Run a script and call ``on_output(text)`` with output chunks as they arrive."""
        cmd, payload = self.wrap(script, privileged)
        return await self.stream(cmd, payload, on_output, timeout)

    async def stream(self, cmd: str, payload: str, on_output, timeout: float = 1800) -> RunResult:
        """Run a command with ``payload`` on stdin, calling ``on_output(text)`` with output as it arrives."""
        start = time.monotonic()
        chunks: list[str] = []
        try:
            proc = await self.conn.create_process(cmd, encoding="utf-8", errors="replace", stderr=asyncssh.STDOUT)
        except (OSError, asyncssh.Error) as exc:
            raise SSHError(str(exc) or type(exc).__name__) from exc
        proc.stdin.write(payload)
        proc.stdin.write_eof()

        async def pump() -> None:
            while True:
                data = await proc.stdout.read(4096)
                if not data:
                    break
                chunks.append(data)
                await on_output(data)

        try:
            await asyncio.wait_for(pump(), timeout)
            await asyncio.wait_for(proc.wait_closed(), 30)
        except asyncio.TimeoutError as exc:
            proc.close()
            raise SSHError(f"timed out after {timeout:.0f}s") from exc
        except (OSError, asyncssh.Error) as exc:
            raise SSHError(str(exc) or type(exc).__name__) from exc
        status = proc.exit_status if proc.exit_status is not None else 255
        return RunResult(status, "".join(chunks), "", time.monotonic() - start)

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
        presented = await fetch_host_key(target.address, target.port, timeout, _algs_for(target.pinned_host_key))
        pinned = asyncssh.import_public_key(target.pinned_host_key)
        if pinned.export_public_key("openssh").decode().strip() != presented:
            raise HostKeyMismatch(pinned.get_fingerprint("sha256"), fingerprint(presented))
    else:
        # nothing pinned yet, or the admin verified other fingerprints (e.g. the Ed25519 key while an older
        # NovaShield pinned the RSA key): the server must present one of the verified keys, which is then pinned
        presented = await fetch_host_key(target.address, target.port, timeout)
        if expected and fingerprint(presented).rstrip("=") not in expected:
            raise HostKeyMismatch(target.expected_fps[0], fingerprint(presented), verified=True)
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
    except asyncssh.HostKeyNotVerifiable as exc:  # race: key changed between fetch and connect
        raise HostKeyMismatch(fingerprint(target.pinned_host_key or presented), "unknown") from exc
    except asyncssh.PermissionDenied as exc:
        raise SSHError(f"authentication failed for {target.username}@{target.address}") from exc
    except (OSError, asyncssh.Error, asyncio.TimeoutError) as exc:
        raise SSHError(f"connection to {target.address}:{target.port} failed: {exc or type(exc).__name__}") from exc
    return Connection(target, conn, presented)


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
        if r.stdout.strip().splitlines()[-1:] != ["0"]:
            raise SSHError(f"could not open a root shell: {r.stdout.strip()[-200:]}")

    async def run(self, script: str, timeout: float = 300) -> RunResult:
        marker = "NS_DONE_" + secrets.token_hex(6)
        start = time.monotonic()
        self.proc.stdin.write(f"sh -s <<'{marker}_EOF'\n{script.rstrip()}\n{marker}_EOF\necho \"{marker} $?\"\n")
        out: list[str] = []

        async def read() -> int:
            while True:
                line = await self.proc.stdout.readline()
                if not line:
                    raise SSHError("root shell closed: " + "".join(out)[-300:])
                if line.startswith(marker):
                    return int(line.split()[1])
                out.append(line)

        try:
            code = await asyncio.wait_for(read(), timeout)
        except asyncio.TimeoutError as exc:
            raise SSHError(f"timed out after {timeout:.0f}s") from exc
        return RunResult(code, "".join(out), "", time.monotonic() - start)

    async def close(self) -> None:
        if self.proc is not None:
            try:
                self.proc.stdin.write_eof()
            except (OSError, asyncssh.Error):
                pass
            self.proc.close()
