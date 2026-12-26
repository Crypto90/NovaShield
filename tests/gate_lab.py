# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""A small server in a folder: the real gate, collector, log stream and agent with every path redirected into it."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from novashield import gate

KEY_NS = "AAAAC3NzaC1lZDI1NTE5AAAAIN9EoUMWt4B05Z3dYabaPZ5Xm7sEVCOONBV0bDEgd3pJ"
KEY_ALICE = "AAAAC3NzaC1lZDI1NTE5AAAAIGbVh0Yq0cKx3l0m5tQm0c1n2v3b4n5m6a7s8d9f0g1h"
KEY_ROOT = "AAAAC3NzaC1lZDI1NTE5AAAAIHk1l2m3n4b5v6c7x8z9a1s2d3f4g5h6j7k8l9q0w1e2"
P256 = "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBB"  # beginning of a NIST P-256 key
KEY_P1, KEY_P2 = P256 + "H" * 87, P256 + "Q" * 87
NS_IP = "198.51.100.10"


def _busybox() -> bool:
    """A busybox the lab can use: tools in PATH come before its own (Ubuntu's build runs its own first, the lab's stand-ins never)."""
    bb = shutil.which("busybox")
    if not bb:
        return False
    with tempfile.TemporaryDirectory() as d:
        tool = Path(d) / "df"
        tool.write_text("#!/bin/sh\necho lab\n")
        tool.chmod(0o755)
        return subprocess.run([bb, "ash", "-c", "df"], env={"PATH": f"{d}:/usr/bin:/bin"}, capture_output=True, text=True).stdout == "lab\n"


SHELLS = (["dash"] if shutil.which("dash") else []) + (["busybox"] if _busybox() else []) or ["sh"]


class Lab:
    """``shell``: dash, sh, or busybox (then every tool is busybox's own)."""

    def __init__(self, root: Path, shell: str = "sh"):
        self.root = root
        self.lib, self.etc, self.home, self.bin = root / "lib", root / "etc/novashield", root / "home", root / "bin"
        self.passwd, self.sudoers = root / "etc/passwd", root / "etc/sudoers.d"
        for d in (self.lib, self.etc, self.home, self.bin, self.sudoers, root / "etc/ssh/sshd_config.d", root / "var/lib", root / "usrbin", root / "units"):
            d.mkdir(parents=True, exist_ok=True)
        self.passwd.write_text("")
        (root / "etc/shadow").write_text("")
        self.log = root / "calls.log"
        self.shell = [shutil.which(shell)] + (["ash"] if shell == "busybox" else [])
        path = str(self.bin)
        if shell == "busybox":
            bb = root / "bb"
            bb.mkdir()
            for t in subprocess.run([self.shell[0], "--list"], capture_output=True, text=True).stdout.split():
                (bb / t).symlink_to(self.shell[0])
            path += f":{bb}"
        self.path = path + ":/usr/sbin:/usr/bin:/sbin:/bin"
        me = str(os.geteuid())
        self.tool("id", '[ "$1" = -u ] && { echo 0; exit 0; }\nexec /usr/bin/id "$@"')
        self.tool("su", 'shift 3; c=$1; n=$2; shift 3\nexec "$NS_LAB_SH" -c "$c" sh "$@"')  # su -s SH -c CMD NAME sh ARGS
        for t in ("logger", "ufw", "firewall-cmd", "restorecon", "nohup"):
            self.tool(t)
        # nft: "table" is what the kernel has loaded; "hook" runs right after a ruleset was loaded
        self.table, self.hook = root / "table", root / "hook"
        self.tool("nft", f'case "$1" in -c) ;; -f) cp "$2" {self.table}; [ ! -f {self.hook} ] || . {self.hook} ;; '
                         f'delete) [ "$4" != novashield ] || rm -f {self.table} ;; list) [ -f {self.table} ] ;; esac')
        self.tool("systemctl", 'case "$*" in "reload ssh") exit 0 ;; esac\nexit 0')
        self.tool("sshd", 'case "$1" in -t) exit 0 ;; -T) echo "port 22"; echo "port 2222"; echo "listenaddress [::]:2200" ;; esac')
        self.tool("visudo", 'grep -q "^BROKEN" "$2" && exit 1\nexit 0')
        self.tool("sudo", 'exit 1')
        self.me = me
        for name in gate.SOURCES:
            self.install(name)

    def redirect(self, text: str) -> str:
        r = self.root
        for a, b in (("LIB=/usr/local/lib/novashield", f"LIB={self.lib}"), ("ETC=/etc/novashield", f"ETC={self.etc}"),
                     ("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", f"PATH={self.path}"),
                     ("/etc/passwd", str(self.passwd)), ("/etc/shadow", f"{r}/etc/shadow"), ("/etc/sudoers.d", str(self.sudoers)),
                     ("/etc/sudoers ", f"{r}/etc/sudoers "), ("/etc/ssh/", f"{r}/etc/ssh/"), ("/var/lib/novashield", f"{r}/var/lib/novashield"),
                     ("/usr/local/bin/novashield-gate", f"{r}/usrbin/novashield-gate"), ("/etc/systemd/system/", f"{r}/units/"),
                     ("/run/systemd/system", f"{r}/no-systemd"), ("find /usr /bin /sbin /opt ", f"find {r}/usrbin "), ("mkdir -p /run/sshd", "true"), ("/var/log/", f"{r}/var/log/"), ("-user 0", f"-user {self.me}"),
                     ("su -s /bin/sh", "su -s sh"), ("SPOOL=/run/novashield-agent", f"SPOOL={r}/spool")):
            text = text.replace(a, b)
        return text

    def install(self, name: str, text: str | None = None) -> Path:
        f, new = self.lib / name, self.lib / f".new-{name}"  # (written beside it: the one that is there may just be starting)
        new.write_text(self.redirect(gate.files()[name] if text is None else text))
        new.chmod(0o755)
        return new.replace(f)

    def tool(self, name: str, body: str = "exit 0", log: bool = True) -> None:
        f = self.bin / name
        f.unlink(missing_ok=True)
        f.write_text("#!/bin/sh\n" + (f'echo "{name} $*" >> {self.log}\n' if log else "") + body + "\n")
        f.chmod(0o755)

    def calls(self) -> list[str]:
        return self.log.read_text().splitlines() if self.log.exists() else []

    def user(self, name: str, *keys: str, locked: bool = True, sudo: str = "") -> Path:
        """An account with these authorized_keys lines; returns the key file."""
        h = self.home / name
        (h / ".ssh").mkdir(parents=True)
        with self.passwd.open("a") as f:
            f.write(f"{name}:x:{1000 + len(self.passwd.read_text().splitlines())}:1000::{h}:/bin/sh\n")
        with (self.root / "etc/shadow").open("a") as f:
            f.write(f"{name}:{'!' if locked else '$6$x'}:1::::::\n")
        ak = h / ".ssh/authorized_keys"
        ak.write_text("".join(k + "\n" for k in keys))
        ak.chmod(0o600)
        if sudo:
            (self.sudoers / name).write_text(sudo)
            (self.sudoers / name).chmod(0o440)
        return ak

    def gate_line(self, key: str = KEY_NS) -> str:
        return f'restrict,command="{self.lib}/gate",from="{NS_IP}" ssh-ed25519 {key} novashield'

    def gate_rule(self, name: str = "novashield") -> str:
        return f"Defaults:{name} !requiretty\n{name} ALL=(root) NOPASSWD: {self.lib}/gate\n"

    def conf(self, **values: str) -> None:
        (self.etc / "gate.conf").write_text("".join(f"{k}={v}\n" for k, v in values.items()))

    def env(self, **env: str) -> dict[str, str]:
        return {"PATH": "/usr/bin:/bin", "HOME": str(self.root), "NS_LAB_SH": str(self.shell[0]) if len(self.shell) == 1 else f"{self.root}/bb/ash", **env}

    def argv(self, *args: str) -> list[str]:
        return [*self.shell, str(self.lib / "gate"), *args]

    def run(self, *args: str, data: str = "", **env: str) -> subprocess.CompletedProcess:
        """The gate as root on the server."""
        return subprocess.run(self.argv(*args), input=data, capture_output=True, text=True, timeout=60, env=self.env(**env))

    def open(self, *args: str, root: bool = False) -> subprocess.Popen:
        """A session that stays open: the gate runs, its input is not complete yet."""
        argv = self.argv(*args) if root else self.argv("__root", NS_IP, *args)
        return subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                env=self.env(SUDO_USER="novashield", SUDO_UID="1000"), start_new_session=True)

    def ssh(self, *args: str, data: str = "", user: str = "novashield") -> subprocess.CompletedProcess:
        """The gate as sudo starts it for NovaShield's SSH session."""
        return self.run("__root", NS_IP, *args, data=data, SUDO_USER=user, SUDO_UID="1000")
