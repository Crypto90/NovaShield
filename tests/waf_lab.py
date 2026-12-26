# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""A make-believe server for the WAF playbook: its script runs on files below a folder of the test, with small stand-ins for the
web servers and the package manager. They write down how they were called. Nothing else is in the script's PATH but plain tools: the
web servers and services of the machine the test runs on are out of its reach."""
import re
import shutil
import subprocess
import textwrap
from pathlib import Path

from novashield.remediation import playbooks as pbs
from novashield.scanner import parse

NGINX, NGINX_ON = "etc/nginx/novashield-waf/main.conf", "etc/nginx/conf.d/zz-novashield-waf.conf"
APACHE, APACHE_LAST = "etc/modsecurity/novashield-waf.conf", "etc/apache2/conf-enabled/novashield-waf-last.conf"
LOG = "var/log/novashield-waf/audit.log"
TOOLS = ("awk", "basename", "cat", "chmod", "cp", "cut", "date", "dash", "env", "find", "grep", "head", "ln", "ls", "mkdir", "mktemp", "mv", "rm", "sed", "sh",
         "sha256sum", "sort", "tail", "touch", "tr", "wc")
SYSTEM = "/usr/bin:/bin:/usr/sbin:/sbin"  # where the playbook looks for them, too
STANDINS = {
    "chown": "", "apt-get": "", "getenforce": "echo Disabled", "curl": "printf 200", "sleep": "", "cron": "", "ps": "echo cron", "systemctl": "exit 1",
    # nginx -T shows the configuration, -t tests it; a reload opens the log anew only when nothing was open before
    "nginx": r"""
        case "$1" in
          -T) for f in ROOT/etc/nginx/conf.d/*.conf ROOT/etc/nginx/sites-enabled/*; do [ -f "$f" ] && echo "# configuration file $f:" && cat "$f"; done ;;
          -t) for n in $(sed -n 's/.*"id:\([0-9]*\),.*/\1/p' ROOT/etc/nginx/novashield-waf/main.conf 2>/dev/null); do  # a number exists once
                ! grep -qs "id:'$n'" ROOT/etc/nginx/modsecurity.conf || { echo "nginx: [emerg] \"location\" directive Rule id: $n is duplicated" >&2; exit 1; }
              done
              ! grep -rqs nonsense ROOT/etc/nginx ;;
          -s) [ -s ROOT/run/nginx.pid ] || { echo 'nginx: [error] invalid PID number "" in "/run/nginx.pid"' >&2; exit 1; }
              [ -L ROOT/proc/11/fd/5 ] || ln -s ROOT/var/log/novashield-waf/audit.log ROOT/proc/11/fd/5 ;;
        esac""",
    "service": """
        [ "$1" = nginx ] && rm -f ROOT/proc/11/fd/5 && ln -s ROOT/var/log/novashield-waf/audit.log ROOT/proc/11/fd/5
        [ "$1" = apache2 ] && if [ -e ROOT/etc/apache2/mods-enabled/security2.load ]; then echo mod_security2.so; fi > ROOT/proc/12/maps
        exit 0""",
    "apache2ctl": """
        case "$*" in
          -M) [ -e ROOT/etc/apache2/mods-enabled/security2.load ] && echo ' security2_module (shared)'; exit 0 ;;
          *DUMP_INCLUDES) echo 'Included configuration files:'; for f in ROOT/etc/apache2/*.conf ROOT/etc/modsecurity/*.conf ROOT/usr/share/modsecurity-crs/rules/*.conf; do echo "    (12) $f"; done ;;
          configtest) ! grep -rqs nonsense ROOT/etc/apache2 ROOT/etc/modsecurity ;;
        esac""",
    "a2enmod": "touch ROOT/etc/apache2/mods-enabled/security2.load",
    "a2dismod": "rm -f ROOT/etc/apache2/mods-enabled/security2.load",
}


class Server:
    def __init__(self, root: Path, *web: str):
        """`web`: "nginx" and/or "apache"."""
        self.root, self.calls, self.web = root, root / "calls", web[0]  # (the machine of the test may have an nginx, too)
        for d in ("etc/nginx/conf.d", "etc/nginx/sites-enabled", "etc/modsecurity/crs", "etc/cron.d", "var/log", "run", "proc/11/fd", "proc/12",
                  "usr/share/modsecurity-crs/rules", "usr/local/sbin", "bin", *(["etc/apache2/mods-enabled", "etc/apache2/conf-enabled", "run/apache2"] if "apache" in web else [])):
            (root / d).mkdir(parents=True, exist_ok=True)
        self.write("etc/modsecurity/crs/crs-setup.conf", "# setup\n")
        self.write("run/nginx.pid", "11\n")
        if "apache" in web:
            self.write("run/apache2/apache2.pid", "12\n")
            self.write("proc/12/maps", "")
        for name in TOOLS:
            if tool := shutil.which(name, path=SYSTEM):
                (root / "bin" / name).symlink_to(tool)
        for name, text in STANDINS.items():
            if name == "nginx" and "nginx" not in web or name == "apache2ctl" and "apache" not in web:
                continue
            f = root / "bin" / name
            f.write_text(f'#!/bin/sh\necho "{name} $*" >> {self.calls}\n' + textwrap.dedent(text).replace("ROOT", str(root)) + "\n")
            f.chmod(0o755)

    def write(self, path: str, text: str) -> Path:
        (self.root / path).parent.mkdir(parents=True, exist_ok=True)
        (self.root / path).write_text(text)
        return self.root / path

    def text(self, path: str) -> str:
        return (self.root / path).read_text()

    def here(self, script: str) -> str:
        # (all at once: the test's own folder may lie below one of them)
        script = re.sub(r"(?<![\w.$}])/(?=(?:etc|var|run|proc|usr/share|usr/local/sbin)/)", lambda m: f"{self.root}/", script)
        script = script.replace(f"SecAuditLog {self.root}/", "SecAuditLog /")  # part of the file's checksum
        out = re.sub(r"(?m)^export PATH=.*$", f"export PATH={self.root}/bin", script)
        assert "/usr/sbin" not in out
        return out

    def shell(self, script: str, **env) -> subprocess.CompletedProcess:
        return subprocess.run([shutil.which("dash", path=SYSTEM) or "/bin/sh", "-c", script], capture_output=True, text=True, timeout=60,
                              env={"PATH": f"{self.root}/bin", **env})

    def run(self, policy: dict | None = None, allow: tuple = (), **params) -> subprocess.CompletedProcess:
        """The playbook with this policy and allowlist. What the stand-ins were asked for is in `called` afterwards."""
        self.calls.write_text("")
        info, params = {"waf_policy": policy or {"mode": "block"}, "allowlist": list(allow)}, {"server": self.web, **params}
        r = self.shell(self.here(pbs.render(pbs.get("waf_modsecurity"), info, params, "t1")))
        self.called = self.calls.read_text().splitlines()
        return r

    def facts(self) -> dict:
        """What the collector says about the WAF of this server."""
        script = (Path(pbs.__file__).parents[1] / "scanner" / "collect.sh").read_text()
        part = script[script.index("if has nginx && lim 60 nginx -T"):script.index("if has smbd")]
        head = 'has() { command -v "$1" >/dev/null 2>&1; }; lim() { shift; "$@"; }; ACTL=$(command -v apache2ctl)\n'
        return parse.parse_websites(self.shell(self.here(head + part)).stdout.splitlines())
