# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""SSH transport with host-key pinning (trust on first use) and safe privilege escalation."""
from __future__ import annotations

import asyncio
import logging
import shlex
import time
from dataclasses import dataclass

import asyncssh

log = logging.getLogger("novashield.ssh")

SUDO_MARKER = "__NOVASHIELD_BEGIN__"


class SSHError(Exception):
    """Connection or authentication problem."""


class HostKeyMismatch(SSHError):
    def __init__(self, expected_fp: str, presented_fp: str):
        super().__init__(
            f"SSH host key changed! pinned {expected_fp}, server presented {presented_fp}. "
            "Possible man-in-the-middle attack or reinstalled server. Connection refused."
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


async def fetch_host_key(address: str, port: int, timeout: float = 15) -> str:
    """Return the server's host key without authenticating."""
    try:
        key = await asyncio.wait_for(asyncssh.get_server_host_key(address, port), timeout)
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
    presented = await fetch_host_key(target.address, target.port, timeout)
    if target.pinned_host_key:
        pinned = asyncssh.import_public_key(target.pinned_host_key)
        if pinned.export_public_key("openssh").decode().strip() != presented:
            raise HostKeyMismatch(pinned.get_fingerprint("sha256"), fingerprint(presented))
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
