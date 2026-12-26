# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The web playbooks against the real nginx and Apache, without root: every path of the scripts lies below a test directory, and
small wrappers stand for the programs of the system. Port 80 of the test machine is a free port of the lab."""
import http.client
import os
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest

from novashield.remediation import playbooks as pbs

PATHS = ("/etc/nginx", "/etc/apache2", "/etc/httpd", "/etc/modsecurity", "/var/log/nginx", "/var/log/apache2", "/var/log/httpd", "/var/backups/novashield",
         "/var/lib/novashield-traps-web", "/run/novashield")
SHELL = "/bin/dash" if os.path.exists("/bin/dash") else "sh"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def request(port: int, path: str = "/", host: str = "a.example", method: str = "GET", headers: dict | None = None) -> tuple[int, dict, str]:
    """(status, headers, body); 444: the connection was closed without an answer."""
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        c.putrequest(method, path, skip_host=True)
        for k, v in {"Host": host, "User-Agent": "Mozilla/5.0", **(headers or {})}.items():
            c.putheader(k, v)
        c.endheaders()
        r = c.getresponse()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read().decode("latin-1")
    except (ConnectionError, http.client.RemoteDisconnected):
        return 444, {}, ""
    finally:
        c.close()


class Lab:
    def __init__(self, tmp: Path) -> None:
        if not shutil.which("curl") or not os.path.isdir("/proc/self"):
            pytest.skip("needs curl and /proc")
        self.root, self.port, self.proc = tmp, free_port(), None
        self.bin = tmp / "bin"
        self.bin.mkdir()
        (tmp / "www").mkdir()
        (tmp / "www" / "index.html").write_text("hello")
        for d in ("var/log/nginx", "var/log/apache2", "var/backups/novashield", "var/lib", "run"):
            (tmp / d).mkdir(parents=True)
        self.wrap("systemctl", "exit 1")
        self.wrap("hostname", "echo")
        self.wrap("pgrep", "exit 0")
        self.wrap("curl", f'exec {shutil.which("curl")} --noproxy "*" --connect-to :80:127.0.0.1:{self.port} --connect-to :443:127.0.0.1:1 "$@"')

    def wrap(self, name: str, script: str) -> None:
        f = self.bin / name
        f.write_text(f"#!/bin/sh\n{script}\n")
        f.chmod(0o755)

    def at(self, text: str) -> str:
        """The text with the paths of the system below the test directory (those that are there already stay)."""
        return re.sub(f"(?<!{re.escape(str(self.root))})({'|'.join(PATHS)})", lambda m: f"{self.root}{m.group(1)}", text)

    def write(self, path: str, text: str) -> Path:
        f = Path(self.at(path))
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(self.at(text))
        return f

    def read(self, path: str) -> str:
        return Path(self.at(path)).read_text()

    def run(self, script: str, code: int | None = 0, **params) -> str:
        """A playbook (by its name) or a script. Returns what it prints."""
        if script in pbs.PLAYBOOKS:
            info = {"allowlist": params.pop("allow", []), "traps": params.pop("traps", None)}
            script = pbs.render(pbs.PLAYBOOKS[script], info, params, f"t{time.time_ns()}", renew=params.pop("renew", False))
        script = self.at(script).replace("export PATH=", f"export PATH={self.bin}:")
        r = subprocess.run([SHELL], input=script, text=True, capture_output=True, timeout=120, env={"PATH": f"{self.bin}:{os.environ.get('PATH', '')}"})
        assert code is None or r.returncode == code, r.stdout + r.stderr
        return r.stdout + r.stderr

    def get(self, path: str = "/", host: str = "a.example", **kw) -> tuple[int, dict, str]:
        return request(self.port, path, host, **kw)

    def wait(self) -> None:
        for _ in range(200):
            try:
                with socket.create_connection(("127.0.0.1", self.port), 0.2):
                    return
            except OSError:
                time.sleep(0.05)
        raise AssertionError("the web server did not start: " + self.log())

    def log(self) -> str:
        f = self.root / "err.log"
        return f.read_text(errors="replace")[-3000:] if f.exists() else ""

    def stop(self) -> None:
        if self.proc is not None:
            self.proc.terminate()
            self.proc.wait(20)
            self.proc = None


class Nginx(Lab):
    def __init__(self, tmp: Path, http: str = "", after: str = "") -> None:
        super().__init__(tmp)
        self.exe = shutil.which("nginx") or ("/usr/sbin/nginx" if os.path.exists("/usr/sbin/nginx") else "")
        if not self.exe:
            pytest.skip("no nginx")
        self.wrap("nginx", f'exec {self.exe} -e {tmp}/err.log -c {tmp}/etc/nginx/nginx.conf "$@"')
        tmpdirs = "".join(f"{x}_temp_path {tmp}/{x};" for x in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
        for d in ("conf.d", "sites-enabled", "sites-available", "snippets"):
            (tmp / "etc/nginx" / d).mkdir(parents=True)
        self.write("/etc/nginx/nginx.conf", ("user root;\n" if os.geteuid() == 0 else "") + f"worker_processes 1;\npid {tmp}/n.pid;\nerror_log {tmp}/err.log;\nevents {{}}\nhttp {{\n"
                   f"  {tmpdirs}\n  access_log {tmp}/var/log/nginx/access.log;\n  {http}\n  include /etc/nginx/conf.d/*.conf;\n  include /etc/nginx/sites-enabled/*;\n  {after}\n}}\n")

    def site(self, name: str, body: str = "", where: str = "/etc/nginx/sites-available/{}") -> str:
        """A site as the distributions lay it out; body: more lines of its server block."""
        path = where.format(name)
        lines = "".join(f"    {line}\n" for line in body.splitlines())
        self.write(path, f"server {{\n    listen 127.0.0.1:{self.port};\n    server_name {name};\n{lines}"
                         + ("" if "location / " in body else f"    location / {{ root {self.root}/www; }}\n") + "}\n")
        if "sites-available" in path:
            self.enable(name)
        return path

    def enable(self, name: str, on: bool = True) -> None:
        link = self.root / "etc/nginx/sites-enabled" / name
        link.unlink(missing_ok=True)
        if on:
            link.symlink_to(self.root / "etc/nginx/sites-available" / name)

    def start(self) -> "Nginx":
        self.proc = subprocess.Popen([str(self.bin / "nginx"), "-g", "daemon off;"], start_new_session=True, stderr=subprocess.DEVNULL)
        self.wait()
        return self

    def test(self) -> subprocess.CompletedProcess:
        return subprocess.run([str(self.bin / "nginx"), "-t"], capture_output=True, text=True)


class Apache(Lab):
    def __init__(self, tmp: Path) -> None:
        super().__init__(tmp)
        self.exe = next((x for x in ("/usr/sbin/apache2", "/usr/sbin/httpd") if os.path.exists(x)), "")
        mods = next((d for d in ("/usr/lib/apache2/modules", "/usr/lib64/httpd/modules") if os.path.isdir(d)), "")
        if not self.exe or not mods:
            pytest.skip("no Apache")
        for d in ("conf-available", "conf-enabled", "sites-enabled"):
            (tmp / "etc/apache2" / d).mkdir(parents=True)
        conf = tmp / "etc/apache2/apache2.conf"
        self.wrap("apache2ctl", f'case "$1" in configtest) set -- -t ;; graceful) set -- -k graceful ;; esac\nexec {self.exe} -f {conf} "$@"')
        self.wrap("a2enmod", "exit 0")
        self.wrap("a2enconf", f'shift; ln -sf {tmp}/etc/apache2/conf-available/$1.conf {tmp}/etc/apache2/conf-enabled/$1.conf')
        self.wrap("a2disconf", f'shift; rm -f {tmp}/etc/apache2/conf-enabled/$1.conf')
        load = "\n".join(f"LoadModule {m}_module {mods}/mod_{m}.so" for m in
                         ("mpm_event", "authz_core", "authz_host", "dir", "mime", "alias", "include", "filter", "ratelimit", "env", "setenvif", "headers", "reqtimeout", "log_config", "rewrite",
                          "proxy", "proxy_http", "remoteip", "unixd") if os.path.exists(f"{mods}/mod_{m}.so"))
        (tmp / "mime.types").write_text("text/html html\ntext/plain txt\n")
        conf.write_text(f"""ServerRoot {tmp}
ServerName localhost
Listen 127.0.0.1:{self.port}
PidFile {tmp}/h.pid
ErrorLog {tmp}/err.log
Mutex file:{tmp}
{load}
LogFormat "%h %l %u %t \\"%r\\" %>s %O \\"%{{Referer}}i\\" \\"%{{User-Agent}}i\\"" combined
CustomLog {tmp}/var/log/apache2/access.log combined
TypesConfig {tmp}/mime.types
StartServers 1
<Directory />
  AllowOverride None
  Require all denied
</Directory>
IncludeOptional {tmp}/etc/apache2/conf-enabled/*.conf
IncludeOptional {tmp}/etc/apache2/sites-enabled/*.conf
""")

    def site(self, name: str, body: str = "") -> None:
        self.write(f"/etc/apache2/sites-enabled/{name}.conf", f"<VirtualHost 127.0.0.1:{self.port}>\n  ServerName {name}\n  DocumentRoot {self.root}/www\n"
                   f"  <Directory {self.root}>\n    Require all granted\n  </Directory>\n{body}\n</VirtualHost>\n")

    def start(self) -> "Apache":
        self.proc = subprocess.Popen([str(self.bin / "apache2ctl"), "-D", "FOREGROUND"], start_new_session=True, stderr=subprocess.DEVNULL)
        self.wait()
        return self


def lab_fixture(kind):
    """The lab of a test, stopped at its end."""
    @pytest.fixture()
    def make(tmp_path):
        labs = []

        def build(**kw):
            labs.append(kind(tmp_path, **kw))
            return labs[-1]
        yield build
        for lab in labs:
            lab.stop()
    return make
