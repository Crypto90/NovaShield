# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Runs the script of a playbook in a folder: every path of the server points into it, and only the tools in its ``bin`` can be started
(plain text tools of this machine, and stand-ins written by the tests). The timer of the dead-man's switch is not started: ``fire``
runs what it would run."""
from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

from novashield.remediation import playbooks as pbs

TOOLS = ("awk basename cat chmod cp cut date dirname echo env false find grep head id install ls mkdir mktemp mv nohup printf readlink sed sha256sum sort stat tail "
         "tee touch tr true uname uniq wc").split()
PATHS = re.compile(r"(?<![\w/.$}])/(etc|run|var|proc|usr/lib/sysctl\.d|lib/modules)\b")
# deletes inside the folder only
RM = """import os, shutil, sys
for p in (os.path.abspath(x) for x in sys.argv[1:] if not x.startswith("-")):
    if not p.startswith(ROOT + "/"): sys.exit("outside of the test folder: " + p)
    if os.path.isdir(p) and not os.path.islink(p): shutil.rmtree(p)
    elif os.path.lexists(p): os.remove(p)"""


class Lab:
    def __init__(self, root: Path, shell: str = "sh"):
        self.root, self.bin = root, root / "bin"
        for d in ("bin", "etc/default", "run", "var/log", "var/backups", "proc/sys", "tmp"):
            (root / d).mkdir(parents=True, exist_ok=True)
        for t in TOOLS:
            if path := shutil.which(t):
                (self.bin / t).symlink_to(path)
        self.shell = [shutil.which(shell)] + (["ash"] if shell == "busybox" else [])
        self.tool("sh", f'exec {" ".join(self.shell)} "$@"')
        self.tool("rm", RM)
        self.tool("sleep")
        self.tool("setsid", f'echo "$*" >> {root}/timers')  # the timer of the dead-man's switch: noted, not started

    def tool(self, name: str, body: str = "exit 0") -> None:
        """A stand-in: a shell script, or a Python program when it starts with "import"."""
        f = self.bin / name
        f.unlink(missing_ok=True)
        f.write_text(f"#!{sys.executable}\nROOT = {str(self.root)!r}\n{body}\n" if body.startswith("import") else f"#!/bin/sh\n{body}\n")
        f.chmod(0o755)

    def file(self, path: str, text: str | None = None) -> str:
        """Writes a file of the server (text given) and returns what is in it now ("" when it does not exist)."""
        f = self.root / path.lstrip("/")
        if text is not None:
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(text)
        return f.read_text() if f.exists() else ""

    def redirect(self, script: str) -> str:
        script = re.sub(r"^export PATH=.*$", f"export PATH={self.bin} TMPDIR={self.root}/tmp", script, flags=re.M)
        return PATHS.sub(lambda m: f"{self.root}/{m.group(1)}", script)

    def sh(self, script: str, env: dict[str, str] | None = None, args: tuple[str, ...] = ()) -> subprocess.CompletedProcess:
        f = self.root / "script.sh"
        f.write_text(self.redirect(script))
        return subprocess.run([*self.shell, str(f), *args], env={"PATH": str(self.bin), "TMPDIR": f"{self.root}/tmp", **(env or {})}, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=120)

    def run(self, playbook: str, info: dict, params: dict | None = None, token: str = "t1", manual: bool = False, env: dict[str, str] | None = None):
        return self.sh(pbs.render(pbs.get(playbook), {"ssh_ports": [22], "facts": {}, **info}, params or {}, token, **({"manual": True} if manual else {})), env)

    def timer(self, token: str = "t1") -> Path:
        return self.root / f"run/novashield-rollback-{token}.sh"

    def fire(self, token: str = "t1") -> str:
        """The time of the dead-man's switch is up."""
        r = subprocess.run([*self.shell, str(self.timer(token))], env={"PATH": str(self.bin)}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=120)
        return r.stdout
