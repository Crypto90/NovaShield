# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The push agent keeps the firewall rules loaded, goes on by itself after an update, and there is one of it at a time."""
import http.server
import os
import shutil
import signal
import ssl
import subprocess
import threading
import time

import pytest

from gate_lab import SHELLS, Lab
from novashield import gate

# the server's answers: files in the folder "web"; "fail": paths that get an error
CURL = r"""data=""; pin=""; url=""
while [ $# -gt 0 ]; do case "$1" in --data-binary) data=${2#@}; shift ;; --pinnedpubkey) pin=$2; shift ;; https://*) url=$1 ;; esac; shift; done
path=${url#https://ns.example}
echo "$path pin=$pin" >> @web/requests
[ -z "$pin" ] || [ ! -f @web/other-certificate ] || { echo "curl: (90) SSL: public key does not match" >&2; exit "$(cat @web/other-certificate)"; }
if [ -f @web/fail ] && echo "$path" | grep -q "$(cat @web/fail)"; then echo "curl: (22) error: 503" >&2; exit 22; fi
case "$path" in */stream) [ ! -s "$data" ] || cat "$data" >> @web/lines; cat @web/answer ;; */shield) cat @web/rules ;; esac
exit 0"""
RULES = gate.shield_data({"allow4": [], "allow6": [], "block4": ["203.0.113.0/24"], "block6": []}, [22], False, False)
FAST = {"  sleep 3\n": "  sleep 0.2\n", "TABLE_AT)) -ge 60": "TABLE_AT)) -ge 1"}


class Server(Lab):
    def __init__(self, root, shell):
        super().__init__(root, shell)
        self.web = root / "web"
        self.web.mkdir()
        self.spool = root / "spool"
        self.conf(TIER="protect", CONFIRM_SECONDS="1")
        (self.etc / "agent.conf").write_text("URL=https://ns.example\nPIN=\n")
        (self.etc / "agent.header").write_text("Authorization: Bearer x\n")
        (self.web / "rules").write_text(RULES)
        self.answer("abc")
        self.tool("curl", CURL.replace("@web", str(self.web)), log=False)
        self.tool("getent", f'[ "$1" = ahosts ] && [ -f {self.web}/dns ] || exit 2; while read -r a; do echo "$a STREAM ns.example"; done < {self.web}/dns', log=False)
        self.tool("nft", f'case "$1 $2" in "-c -f") ;; "-f "*) cp "$2" {self.table}; echo x >> {root}/loads ;; "delete table") rm -f {self.table} ;; '
                         f'"list tables") [ ! -f {self.table} ] || echo "table inet novashield" ;; list*) [ -f {self.table} ] ;; esac', log=False)
        self.tool("date", f'[ "$1" = +%s ] && [ -f {root}/later ] || exec /usr/bin/date "$@"; echo $(($(/usr/bin/date +%s) + $(cat {root}/later)))', log=False)
        self.install("collect.sh", "exit 0\n")
        self.install("watch.sh", "i=0; while echo \"S $$ $i\"; do i=$((i + 1)); sleep 0.1; done\n")
        text = gate.files()["agent.sh"]
        for a, b in FAST.items():
            assert text.count(a) == 1, a
            text = text.replace(a, b)
        self.install("agent.sh", text)
        self.started = []

    def answer(self, shield, **more):
        new = self.web / "answer.new"
        new.write_text("".join(f"{k}={v}\n" for k, v in {"shield": shield, **more}.items()))
        new.rename(self.web / "answer")

    def later(self, seconds):
        """The server's clock goes forward (from the time it really is)."""
        new = self.root / "later.new"
        new.write_text(str(seconds))
        new.rename(self.root / "later")

    def rounds(self, more):
        n = len(self.requests("/stream"))
        self.until(lambda: len(self.requests("/stream")) > n + more)

    def start(self):
        p = subprocess.Popen(self.argv("agent"), env=self.env(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        self.started.append(p)
        return p

    def loads(self):
        f = self.root / "loads"
        return len(f.read_text().split()) if f.exists() else 0

    def hash(self):
        f = self.spool / "shield.hash"
        return f.read_text().strip() if f.exists() else ""

    def requests(self, part=""):
        f = self.web / "requests"
        return [l for l in f.read_text().splitlines() if part in l] if f.exists() else []

    def until(self, what, seconds=60):
        end = time.time() + seconds
        while time.time() < end:
            if what():
                return
            time.sleep(0.05)
        raise AssertionError(f"{self.requests()[-10:]} loads={self.loads()} hash={self.hash()}")

    def processes(self, name):
        """Processes that run this script of the lab."""
        out = []
        for p in os.listdir("/proc"):
            try:
                with open(f"/proc/{p}/cmdline", "rb") as f:
                    args = f.read().decode(errors="replace").split("\0")
                with open(f"/proc/{p}/stat") as f:
                    state = f.read().rpartition(") ")[2][0]
            except (OSError, IndexError):
                continue
            if f"{self.lib}/{name}" in args and state != "Z":
                out.append(int(p))
        return out


@pytest.fixture(params=SHELLS)
def server(request, tmp_path):
    s = Server(tmp_path, request.param)
    yield s
    for pid in s.processes("agent.sh") + s.processes("watch.sh"):
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    for p in s.started:
        p.wait()


def test_rules_that_are_gone_are_loaded_again(server):
    server.start()
    server.until(lambda: server.hash() == "abc" and server.table.exists())
    assert server.loads() == 1
    server.table.unlink()  # the firewall was restarted
    server.until(lambda: server.table.exists() and server.hash() == "abc" and server.loads() == 2)
    time.sleep(2.5)
    assert server.loads() == 2  # and then left alone
    # switched off and on again on the server
    assert server.run("shield-off").returncode == 0 and not server.table.exists()
    server.rounds(8)
    assert server.loads() == 2 and server.hash() == ""
    assert server.run("shield-on").returncode == 0
    server.until(lambda: server.table.exists() and server.hash() == "abc")


def test_the_rules_follow_novashields_address(server):
    dns = server.web / "dns"
    dns.write_text("198.51.100.20\n198.51.100.21\n")
    server.start()
    server.until(lambda: server.hash() == "abc")
    assert "elements = { 198.51.100.20 }" in server.table.read_text()
    dns.write_text("198.51.100.21\n198.51.100.20\n")  # the same addresses in another order
    time.sleep(2.5)
    dns.unlink()  # no answer
    time.sleep(2.5)
    assert server.loads() == 1
    dns.write_text("198.51.100.99\n")
    server.until(lambda: server.loads() == 2 and server.hash() == "abc")
    assert "elements = { 198.51.100.99 }" in server.table.read_text()


def test_what_did_not_work_is_tried_again_after_a_while(server):
    (server.web / "fail").write_text("status=loaded")  # NovaShield does not answer through the new rules
    server.start()
    server.until(lambda: server.requests("status=error"))
    assert server.hash() == ""
    server.rounds(4)
    assert len(server.requests("status=error")) == 1  # not every three seconds
    server.later(301)
    server.until(lambda: len(server.requests("status=error")) == 2)
    server.later(700)  # then after 10 minutes
    server.rounds(4)
    assert len(server.requests("status=error")) == 2
    (server.web / "fail").unlink()
    server.later(1000)
    server.until(lambda: server.hash() == "abc" and server.table.exists())
    n = server.loads()
    server.answer("def")  # another list is loaded at once
    server.until(lambda: server.hash() == "def" and server.loads() == n + 1)


def test_rules_nobody_wants_are_removed_until_they_are_gone(server):
    server.start()
    server.until(lambda: server.hash() == "abc")
    server.install("gate", gate.files()["gate"].replace("cmd_shield_remove() {\n", f"cmd_shield_remove() {{\n  [ ! -f {server.root}/stuck ] || return 5\n"))
    (server.root / "stuck").write_text("")
    server.answer("off")
    server.rounds(3)
    assert server.hash() == "abc" and server.table.exists()
    (server.root / "stuck").unlink()
    server.later(301)
    server.until(lambda: server.hash() == "off" and not server.table.exists())


def test_rules_an_older_agent_could_not_remove_go_with_the_new_one(server):
    server.table.write_text("table inet novashield\n")
    (server.etc / "shield.nft").write_text("table inet novashield\n")  # loaded again at the next start of the server
    server.conf(TIER="monitor")
    server.spool.mkdir()
    (server.spool / "shield.hash").write_text("off\n")  # noted, although the gate had refused
    server.answer("off")
    server.start()
    server.until(lambda: not server.table.exists() and server.hash() == "off")
    assert not (server.etc / "shield.nft").exists()


def test_an_update_goes_on_as_the_new_agent(server):
    p = server.start()
    server.until(lambda: len(server.requests("/stream")) > 3 and server.hash() == "abc")
    old = set(server.processes("watch.sh"))
    # the gate installs new files (its check of the signature is not the point here)
    server.install("gate", gate.files()["gate"].replace("cmd_update() {", 'cmd_update() {\n  say "NOVASHIELD: gate updated"; return 0\n'))
    server.lib.joinpath("agent.sh").write_text(server.lib.joinpath("agent.sh").read_text() + f"\n# {'new' * 10}\n")
    (server.web / "requests").unlink()
    server.answer("abc", update="1")
    server.until(lambda: server.requests("/hello"))  # the new one introduces itself
    server.answer("abc")
    server.rounds(5)
    assert p.poll() is None and len(server.processes("watch.sh")) == 1 and not old & set(server.processes("watch.sh"))
    assert len(server.requests("/hello")) == 1 and server.loads() == 1
    # every line comes once, from one log stream
    (server.web / "lines").write_text("")
    lines = lambda: (server.web / "lines").read_text().splitlines()  # noqa: E731
    server.until(lambda: len(lines()) > 10)
    assert len({l.split()[1] for l in lines()}) == 1 and len(set(lines())) == len(lines())


@pytest.mark.parametrize("shell", SHELLS)
def test_a_process_that_has_just_ended_is_no_error(shell):
    """The agent looks at every process when it starts; one of the list may be gone by then."""
    line = next(l for l in gate.files()["agent.sh"].splitlines() if "/cmdline" in l)
    r = subprocess.run([shutil.which(shell), *(["ash"] if shell == "busybox" else []), "-c", f'p=/proc/0; {line}\necho "[$c]"'], capture_output=True, text=True)
    assert (r.stdout, r.stderr) == ("[]\n", "")


def test_there_is_one_agent_at_a_time(server):
    first = server.start()
    server.until(lambda: len(server.requests("/stream")) > 2)
    # what an agent leaves behind that ends without its log stream (as older ones did)
    first.kill()
    first.wait()
    assert server.processes("watch.sh")
    second = server.start()
    server.until(lambda: len(server.requests("/hello")) == 2 and len(server.processes("watch.sh")) == 1)
    third = server.start()  # started twice by mistake
    server.until(lambda: len(server.requests("/hello")) == 3 and len(server.processes("watch.sh")) == 1)
    assert second.wait(timeout=60) and third.poll() is None
    third.terminate()
    assert third.wait(timeout=60) == 0  # ended as it was asked to, not a failure for systemd
    server.until(lambda: not server.processes("watch.sh") and not server.processes("agent.sh"))  # nothing stays behind


def test_of_agents_that_start_together_one_stays(server):
    """Each of them has found the others before the first one is ended: they must not end each other."""
    text, found = server.lib.joinpath("agent.sh").read_text(), '  [ -n "$found" ] || return 0\n'
    assert text.count(found) == 1
    server.install("agent.sh", text.replace(found, found + "  sleep 0.5\n"))
    for _ in range(3):
        started = [server.start() for _ in range(3)]
        server.until(lambda: sum(p.poll() is None for p in started) <= 1)
        time.sleep(0.5)
        assert [p.poll() is None for p in started] == [False, False, True]
    server.until(lambda: server.requests("/hello") and len(server.processes("watch.sh")) == 1)
    server.rounds(3)
    assert sum(p.poll() is None for p in server.started) == 1  # of all of them


def test_an_agent_that_was_not_seen_ends_the_later_one(server):
    text = server.lib.joinpath("agent.sh").read_text()
    assert text.count("[ $n -lt 30 ]") == 1
    server.install("agent.sh", text.replace("[ $n -lt 30 ]", "[ $n -lt 3 ]"))
    # started first, but not an agent yet when the other one looks (one that goes on as a new version is not seen for a moment, too)
    early = subprocess.Popen(["sh", "-c", 'while [ ! -f "$0" ]; do sleep 0.1; done; exec "$@"', str(server.root / "go"), *server.argv("agent")],
                             env=server.env(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    server.started.append(early)
    time.sleep(0.2)
    late = server.start()
    server.until(lambda: server.requests("/stream"))
    assert len(server.requests("/hello")) == 1
    (server.root / "go").touch()
    assert late.wait(timeout=60)
    server.until(lambda: len(server.requests("/hello")) == 2 and len(server.processes("watch.sh")) == 1)
    server.rounds(3)
    assert early.poll() is None


@pytest.mark.parametrize("code", ["90", "4"])  # another key - or a curl that cannot compare keys
def test_which_certificate_the_agent_trusts(server, code):
    pin = "sha256//" + "A" * 43 + "="
    (server.etc / "agent.conf").write_text(f"URL=https://ns.example\nPIN={pin}\n")
    server.start()
    server.until(lambda: server.requests("/stream"))
    assert all(f"pin={pin}" in l for l in server.requests())  # NovaShield's own: exactly this key
    server.start()
    (server.web / "requests").unlink()
    (server.web / "other-certificate").write_text(code)  # a reverse proxy: curl checks its certificate as usual
    server.start()
    server.until(lambda: [l for l in server.requests("/stream") if l.endswith("pin=")])
    assert server.requests("/hello")[-1].endswith("pin=")


@pytest.mark.skipif(not shutil.which("curl"), reason="needs curl")
@pytest.mark.parametrize("own", [True, False])
def test_the_pinned_certificate_with_curl(tmp_path, own):
    from novashield.__main__ import ensure_certificate

    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    cert, key = ensure_certificate(tmp_path / "a")
    shown = (cert, key) if own else ensure_certificate(tmp_path / "b")

    class Answer(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "8")  # (newer versions of curl want to know where the answer ends)
            self.end_headers()
            self.wfile.write(b"hello=0\n")

        def log_message(self, *args):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Answer)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*map(str, shown))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    text = gate.files()["agent.sh"]
    calls = text[text.index("call() {"):text.index("# the gate's agent entry")]
    (tmp_path / "agent.header").write_text("Authorization: Bearer x\n")
    script = f"set -u; ETC={tmp_path}; URL=https://127.0.0.1:{srv.server_port}; PIN={gate.tls_pin(cert.read_bytes())}\n{calls}\ntrust; echo \"[$T]\"; call GET /x"
    try:
        r = subprocess.run(["sh"], input=script, capture_output=True, text=True, timeout=60, env={"PATH": os.environ["PATH"], "no_proxy": "*"})
    finally:
        srv.shutdown()
        srv.server_close()
    if own:
        assert r.returncode == 0 and "--pinnedpubkey" in r.stdout and "hello=0" in r.stdout, r.stderr
    else:  # neither NovaShield's key nor valid for the address
        assert r.returncode == 60 and r.stdout.startswith("[]") and "hello" not in r.stdout


def test_the_reason_of_a_failed_update_is_readable(tmp_path):
    """A busybox without character classes takes the letters of their name instead, and only those were left."""
    tr = tmp_path / "tr"
    tr.write_text(f'#!/bin/sh\ncase $2 in "[:"*) set -- "$1" ":[]print" ;; esac\nexec {shutil.which("tr")} "$@"\n')
    tr.chmod(0o755)
    (tmp_path / "update.out").write_text("checking\n\x1b[1mNOVASHIELD-GATE:\x1b[0m the signature is not valid\t(key 7)\n\n")
    line = next(l for l in gate.files()["agent.sh"].splitlines() if l.strip().startswith("why="))
    r = subprocess.run(["sh", "-c", f'SPOOL={tmp_path}\n{line}\necho "$why"'], env={"PATH": f"{tmp_path}:{os.environ['PATH']}"}, capture_output=True, text=True, timeout=20)
    assert r.stdout == "[1mNOVASHIELD-GATE:[0m the signature is not valid(key 7)\n"
