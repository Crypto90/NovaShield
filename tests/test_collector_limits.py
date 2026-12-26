# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Collector, log stream and push agent always come to an end: time limits, size limits, and a note when something was left out."""
import asyncio
import json
import os
import re
import shutil
import signal
import subprocess
import time
from datetime import datetime

import pytest

from gate_lab import SHELLS, Lab
from novashield import gate, shield
from novashield.scanner import checks as checks_mod
from novashield.scanner import parse

NOW = datetime(2026, 12, 22, 12, 0)
HANG = 'case "$*" in "-P"|"-Pi") exec sleep 60 ;; esac\nexec /bin/df "$@"'
KEYGEN = shutil.which("ssh-keygen") is not None
DAY = time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime(time.time() - 600))
WEB = '{ip} - - [' + DAY + '] "GET {url} HTTP/1.1" 404 153 "{ref}" "{ua}"\n'


@pytest.fixture(params=SHELLS)
def lab(request, tmp_path):
    lab = Lab(tmp_path, request.param)
    lab.conf(TIER="monitor")
    (tmp_path / "var/log/nginx").mkdir(parents=True)
    return lab


def _collect(lab, mode="probe", edit=lambda text: text, timeout=90, since=0):
    """(facts, raw, sections) of a run; ``edit`` changes the script (shorter limits, a system without timeout)."""
    lab.install("collect.sh", edit(gate.files()["collect.sh"]))
    r = subprocess.run(lab.argv("collect", mode, "0", str(int(since)), "0", "0"), env=lab.env(), capture_output=True, text=True, timeout=timeout)
    assert r.returncode == 0, r.stderr
    return (*parse.parse_all(r.stdout), parse.split_sections(r.stdout))


def _part(*names):
    """The collector with these sections of a scan only, without the slow ones in between."""
    def edit(text):
        head, rest = text.split('[ "$NS_MODE" = "probe" ] && finish\n')
        body = [rest[rest.index(f"sec {n}\n"):] for n in names]
        return head[:head.index("sec meta\n")] + "sec meta\necho uid=0\nsec sshd\n" + "".join(b[:b.index("\nsec ", 5)] + "\n" for b in body) + "finish\n"
    return edit


@pytest.mark.parametrize("tool", [True, False], ids=["timeout", "no-timeout"])
def test_a_hanging_disk_does_not_stop_the_probe(lab, tool):
    lab.tool("df", HANG, log=False)

    def edit(text):
        text = text.replace("lim 10 df", "lim 1 df")
        return text if tool else text.replace("if has timeout; then", "if false; then")

    start = time.monotonic()
    facts, _, sections = _collect(lab, edit=edit)
    assert time.monotonic() - start < 30 and "shield" in sections and facts["health"]["mem_total_mb"] > 0
    assert any(d["mount"] == "/" for d in facts["disks"]) or not re.search(r"^/\S* / ", open("/proc/mounts").read(), re.M)
    assert "a network mount does not answer" in facts["meta"]["_warning"]


@pytest.mark.parametrize("tool", [True, False], ids=["timeout", "no-timeout"])
def test_nothing_is_noted_when_everything_answers(lab, tool):
    (lab.root / "var/log/nginx/access.log").write_text(WEB.format(ip="203.0.113.7", url="/", ref="-", ua="curl") * 4000)
    start = time.monotonic()
    facts, raw, sections = _collect(lab, edit=lambda t: t if tool else t.replace("if has timeout; then", "if false; then"))
    assert time.monotonic() - start < 45  # what watches the time does not outlive the run
    assert "_warning" not in facts["meta"] and sections["notes"] == [] and len(raw["web_log"]) == 4001


@pytest.mark.skipif(not KEYGEN, reason="needs ssh-keygen")
def test_only_regular_key_files_are_read(lab):
    key = lab.root / "k"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "alice@laptop", "-f", str(key)], check=True)
    pub = (lab.root / "k.pub").read_text().strip()
    lab.user("alice", 'from="192.0.2.5" ' + pub)
    os.mkfifo(lab.user("bob").with_name("authorized_keys2"))
    lab.user("carol").unlink()
    (lab.home / "carol/.ssh/authorized_keys").symlink_to("/dev/zero")
    big = lab.user("dave", pub)
    with big.open("r+b") as f:
        f.truncate(3 << 30)
    start = time.monotonic()
    facts, _, sections = _collect(lab, "scan", _part("ssh_keys"))
    assert time.monotonic() - start < 25
    users = [k["user"] for k in facts["ssh_keys"]]
    assert users[0] == "alice" and set(users) <= {"alice", "dave"} and facts["ssh_keys"][0]["comment"] == "alice@laptop"
    # an ssh-keygen that cannot read from standard input (before OpenSSH 7.2) gets the file
    real = shutil.which("ssh-keygen")
    lab.tool("ssh-keygen", f'[ "$2" != - ] || {{ echo "-: No such file"; exit 1; }}\nexec {real} "$@"', log=False)
    assert "alice" in [k["user"] for k in _collect(lab, "scan", _part("ssh_keys"))[0]["ssh_keys"]]


@pytest.mark.skipif(not KEYGEN, reason="needs ssh-keygen")
@pytest.mark.parametrize("stdin", [True, False], ids=["stdin", "file-only"])
def test_every_key_sshd_would_take_is_listed(lab, stdin):
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "laptop", "-f", str(lab.root / "k")], check=True)
    pub = (lab.root / "k.pub").read_bytes()
    if not stdin:  # before OpenSSH 7.2
        lab.tool("ssh-keygen", f'[ "$2" != - ] || {{ echo "-: No such file"; exit 1; }}\nexec {shutil.which("ssh-keygen")} "$@"', log=False)
    fill = {"lines": b"\n" * 1_000_100, "blanks": b" \t\n" * 400_000, "nuls": b"\0" * 1_000_100 + b"\n", "comments": b"# old key\n" * 150_000}
    for name, front in fill.items():
        lab.user(name).write_bytes(front + pub)
    facts, _, _ = _collect(lab, "scan", _part("ssh_keys"))
    assert [k["user"] for k in facts["ssh_keys"]] == list(fill) and "_warning" not in facts["meta"]
    # what is not read to its end is named
    for name, front in (("big", b"\n" * 21_000_000), ("words", b"x y z\n" * 200_000)):
        lab.user(name).write_bytes(front + pub)
    facts, _, sections = _collect(lab, "scan", _part("ssh_keys"))
    assert {k["user"] for k in facts["ssh_keys"]} >= set(fill)
    assert [n.split("/.ssh")[0].rsplit("/")[-1] for n in sections["notes"] if "only its beginning was read" in n] == ["big", "words"]


@pytest.mark.skipif(not KEYGEN, reason="needs ssh-keygen")
def test_keys_that_only_start_one_command_are_marked(lab):
    """They sign nobody in: NovaShield's gate, a backup. ssh-keygen does not show it."""
    pub = {}
    for name in ("gate", "backup", "own"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(lab.root / name)], check=True)
        pub[name] = (lab.root / f"{name}.pub").read_text().strip()
    lab.user("alice", f'restrict,command="{lab.lib}/gate",from="192.0.2.5" {pub["gate"]}', f'Command="rsync --server" {pub["backup"]}', f'from="192.0.2.0/24" {pub["own"]}')
    lab.user("bob", pub["gate"])
    keys = _collect(lab, "scan", _part("ssh_keys"))[0]["ssh_keys"]
    assert [(k["user"], k["comment"], k.get("command", False)) for k in keys] == [("alice", "gate", True), ("alice", "backup", True), ("alice", "own", False), ("bob", "gate", False)]


def _drift(facts, previous):
    parse.complete_from(facts, previous)
    ctx = checks_mod.Context(kind="linux", facts=facts, settings={}, previous=json.loads(json.dumps(previous)))
    return {r.check_id: r.evidence for r in checks_mod.drift(ctx) if r.status == "warn"}


def test_key_files_that_do_not_answer_are_skipped(lab):
    """The accounts after them are read all the same, and the next scan does not take the missing keys for new ones."""
    key = "ssh-ed25519 {:A<68} {}"
    for n in range(4):
        lab.user(f"share{n}", key.format(f"S{n}", f"share{n}"))
    for n in range(2):
        lab.user(f"local{n}", key.format(f"L{n}", f"local{n}"))
    keys = _part("ssh_keys")
    quick = lambda t: keys(t).replace("KEYS_S=10", "KEYS_S=1").replace("KEYS_S=2", "KEYS_S=1").replace("KG=0 ", "has() { false; }; KG=0 ")  # noqa: E731
    users = lambda facts: sorted(k["user"] for k in facts["ssh_keys"])  # noqa: E731
    everybody = [f"local{n}" for n in range(2)] + [f"share{n}" for n in range(4)]
    before, _, sections = _collect(lab, "scan", quick)
    assert users(before) == everybody and before["incomplete"] == {} and sections["notes"] == []
    lab.tool("head", 'case "$*" in *share*authorized_keys*) exec sleep 60 ;; esac\nexec /usr/bin/head "$@"', log=False)
    with (lab.home / "local1/.ssh/authorized_keys").open("a") as f:
        f.write(key.format("NEW", "new") + "\n")
    during, _, sections = _collect(lab, "scan", quick)
    assert users(during) == ["local0", "local1", "local1"] and during["incomplete"] == {"ssh_keys": [f"share{n}" for n in range(4)]}
    assert [n.partition(" did not")[0].rsplit("/")[-1] for n in sections["notes"]] == ["authorized_keys"] * 2 + ["2 more key files"]
    found = _drift(during, before)
    assert list(found) == ["CHG-001"] and found["CHG-001"].startswith("local1") and "share" not in found["CHG-001"]
    assert users(during) == sorted([*everybody, "local1"]) and during["incomplete"] == {}
    first, _, _ = _collect(lab, "scan", quick)  # an outage at the very first scan
    parse.complete_from(first, None)
    assert first["incomplete"]["ssh_keys"] == [f"share{n}" for n in range(4)]
    (lab.bin / "head").unlink()
    after, _, _ = _collect(lab, "scan", quick)
    assert _drift(after, during) == {} and _drift(after, first) == {} and users(after) == sorted([*everybody, "local1"])
    assert "share0" in _drift(after, {**before, "ssh_keys": [k for k in before["ssh_keys"] if k["user"] != "share0"]})["CHG-001"]


def test_services_and_ports_that_took_too_long_are_not_new_next_time(lab):
    (lab.root / "no-systemd").mkdir()
    suid = lab.root / "usrbin/passwd"
    suid.write_text("")
    suid.chmod(0o4755)
    units = 'case "$1" in list-unit-files) echo "ssh.service enabled"; {} echo "nginx.service enabled" ;; esac'
    ports = 'echo "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*"; {} echo "tcp LISTEN 0 128 0.0.0.0:443 0.0.0.0:*"'
    part = lambda t: _part("listening", "persistence")(t).replace("lim 60 systemctl", "lim 2 systemctl").replace("lim 60 ss ", "lim 2 ss ")  # noqa: E731
    scans = []
    for wait in ("", "sleep 8;", ""):
        lab.tool("systemctl", units.format(wait), log=False)
        lab.tool("ss", ports.format(wait), log=False)
        scans.append(_collect(lab, "scan", part))
    before, during, after = (s[0] for s in scans)
    assert before["persistence"]["suid"] == during["persistence"]["suid"] == [str(suid)]
    assert before["incomplete"] == {} and [l["port"] for l in before["listening"]] == [22, 443] and before["persistence"]["enabled_units"] == ["nginx.service", "ssh.service"]
    assert during["incomplete"] == {"persistence": ["enabled_units"], "listening": ["tcp", "udp"]} and [l["port"] for l in during["listening"]] == [22]
    assert [n.partition(":")[0] for n in scans[1][2]["notes"]] == ["open ports", "autostart services"]
    first = json.loads(json.dumps(during))
    assert _drift(during, before) == {} and [l["port"] for l in during["listening"]] == [22, 443] and _drift(after, during) == {}
    parse.complete_from(first, None)
    assert _drift(after, first) == {}


SS = "{}  {} 0  4096  {}  {}  users:((\"{}\",pid=7,fd=3))"


def _ss(proto, addr, name="svc"):
    return SS.format(proto, "LISTEN" if proto == "tcp" else "UNCONN", addr, "[::]:*" if addr.startswith("[") else "0.0.0.0:*", name)


def _listed(lab, lines, tool="ss"):
    """A scan of the open ports, with these lines from the tool."""
    (lab.root / "ports").write_text("".join(l + "\n" for l in lines))
    if tool == "ss":
        lab.tool("ss", f"exec cat {lab.root}/ports", log=False)
    elif tool == "netstat":
        lab.tool("netstat", f"echo Active; echo Proto; exec cat {lab.root}/ports", log=False)
    else:
        (lab.root / "net").mkdir(exist_ok=True)
        for f in ("tcp", "tcp6", "udp", "udp6"):
            (lab.root / "net" / f).write_text("sl local rem st\n" + "".join(l.partition(" ")[2] + "\n" for l in lines if l.split()[0] == f))
    skip = {"ss": 0, "netstat": 1, "proc": 2}[tool]
    part = lambda t: _part("listening")(t).replace("/proc/net/", f"{lab.root}/net/").replace("if has ss;", "if has ss && [ {} = 0 ];".format(skip)).replace(  # noqa: E731
        "elif has netstat;", "elif has netstat && [ {} = 1 ];".format(skip))
    facts, _, sections = _collect(lab, "scan", part)
    return facts, {(l["proto"], l["addr"], l["port"]) for l in facts["listening"]}, sections


def test_ports_other_machines_can_reach_come_first(lab):
    own = [_ss("udp", f"127.0.{i // 250}.{i % 250 + 1}:{20000 + i}") for i in range(12_000)]
    reach = [_ss("udp", "0.0.0.0:53"), _ss("tcp", "127.0.0.1:631"), _ss("tcp", "[::1]:25"), _ss("tcp", "0.0.0.0:443", "nginx"), _ss("tcp", "[::]:22", "sshd")]
    facts, ports, sections = _listed(lab, own + reach)
    assert {("udp", "0.0.0.0", 53), ("tcp", "127.0.0.1", 631), ("tcp", "::1", 25), ("tcp", "0.0.0.0", 443), ("tcp", "::", 22)} < ports and len(ports) == 1003
    assert facts["incomplete"] == {} and sections["notes"] == ["more than 1000 open ports that only the server itself can reach - the rest is not in the list"]
    assert {(l["port"], l["process"]) for l in facts["listening"] if l["exposed"]} == {(53, "svc"), (443, "nginx"), (22, "sshd")}
    # one line for each address and port, however many sockets share it
    assert _listed(lab, reach * 3000)[2]["notes"] == []


def test_a_port_that_many_processes_hold(lab):
    """ss names the one that has opened it last. It is never cut off, however many others there are."""
    held = lambda *names: _ss("tcp", "0.0.0.0:25").replace('("svc",pid=7,fd=3)', ",".join(f'("{n}",pid={2000 - i},fd=6)' for i, n in enumerate(names)))  # noqa: E731
    quiet, _, _ = _listed(lab, [held("master")])
    busy, _, _ = _listed(lab, [held(*["smtpd"] * 40, "postscreen", *["smtpd"] * 40, "master")])
    (port,) = busy["listening"]
    assert port["process"] == "master" and set(port["processes"]) == {"master", "postscreen", "smtpd"}
    assert _drift(busy, quiet) == _drift(quiet, busy) == {}
    busy["process_names"] = ["master", "nc", "smtpd"]
    assert _drift(_listed(lab, [held(*["nc"] * 40)])[0], busy)["CHG-003"] == "tcp/25 (nc)"


def test_more_ports_than_the_list_holds(lab):
    """The next scan does not take what was missing for new, and new TCP ports are still found."""
    before, _, _ = _listed(lab, [_ss("tcp", "0.0.0.0:22", "sshd"), _ss("udp", "0.0.0.0:53", "named")])
    many = [_ss("udp", f"0.0.0.0:{20000 + i}", "media") for i in range(11_000)]
    during, ports, sections = _listed(lab, [*many, _ss("udp", "0.0.0.0:53", "named"), _ss("tcp", "0.0.0.0:22", "sshd"), _ss("tcp", "0.0.0.0:8443", "java")])
    assert len(ports) == 10_000 and during["incomplete"] == {"listening": ["udp"]} and len(sections["notes"]) == 1 and "the rest (UDP)" in sections["notes"][0]
    first = json.loads(json.dumps(during))
    found = _drift(during, before)["CHG-003"]
    assert found.startswith("tcp/8443 (java), udp/20000 (media)") and "udp/53 " not in found and during["incomplete"] == {}
    parse.complete_from(first, None)
    after = _listed(lab, [_ss("udp", "0.0.0.0:53", "named"), _ss("tcp", "0.0.0.0:22", "sshd"), _ss("tcp", "0.0.0.0:9000", "php")])[0]
    assert _drift(after, first)["CHG-003"] == "tcp/9000 (php)"  # the TCP list was complete at the first scan already
    busy = [_ss("tcp", f"0.0.0.0:{20000 + i}", "media") for i in range(11_000)]
    facts, ports, _ = _listed(lab, [_ss("udp", "0.0.0.0:53"), *busy])
    assert facts["incomplete"] == {"listening": ["tcp", "udp"]} and len(ports) == 10_000 and not any(p[0] == "udp" for p in ports)


def test_the_kept_ports_have_a_limit():
    """Other ports in every scan: the list does not grow without end, and what other machines can reach stays in it."""
    port = lambda n, addr="0.0.0.0": {"proto": "tcp", "addr": addr, "port": n, "process": "", "family": "4", "exposed": addr == "0.0.0.0"}  # noqa: E731
    before = {"sshd": {}, "listening": [port(443)] + [port(n, "127.0.0.1") for n in range(1000, 4000)]}
    for scan in range(4):
        facts = {"sshd": {}, "listening": [port(10_000 * (scan + 1) + n) for n in range(9_500)], "incomplete": {"listening": ["tcp", "udp"]}}
        parse.complete_from(facts, before)
        assert len(facts["listening"]) == parse.MAX_PORTS and port(443) in facts["listening"]
        before = facts


def test_a_process_name_with_a_line_break(lab):
    names = ("x\n#incomplete", "x\nlistening=tcp", "\ntcp 1 1 *:99 a", "\nudp 1 1 *:53 a", "\ntcp LISTEN 0 ", "\ntcp L 0 0 *:9 ")
    lines = [_ss("tcp", f"127.0.0.1:{7000 + i}", n) for i, n in enumerate(names)] + [_ss("tcp", "*:99", "java"), _ss("udp", "*:53", "named"), _ss("tcp", "*:9", "discard")]
    facts, ports, sections = _listed(lab, lines)
    assert facts["incomplete"] == {} and sections["notes"] == [] and {("tcp", "*", 99), ("udp", "*", 53), ("tcp", "*", 9)} < ports and len(ports) == 9
    assert {l["process"] for l in facts["listening"] if l["port"] in (53, 99)} == {"java", "named"}
    assert _drift(_listed(lab, lines + [_ss("tcp", "0.0.0.0:8080", "new")])[0], facts)["CHG-003"] == "tcp/8080 (new)"


@pytest.mark.parametrize("tool", ["netstat", "proc"])
def test_open_ports_without_ss(lab, tool):
    if tool == "netstat":
        own = [f"udp        0      0 127.0.0.1:{20000 + i}         0.0.0.0:*                           9/x" for i in range(12_000)]
        reach = ["tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      1/sshd", "udp6       0      0 :::53                   :::*                                2/named",
                 "tcp6       0      0 ::1:25                  :::*                    LISTEN      3/master"]
    else:
        own = [f"udp 1: 0100007F:{20000 + i:04X} 00000000:0000 07" for i in range(12_000)]
        reach = ["tcp 1: 00000000:0016 00000000:0000 0A", "tcp 2: 00000000:0016 0A0200C0:C001 01", "tcp 3: 0F0200C0:C350 0A0200C0:01BB 01",
                 "udp6 1: 00000000000000000000000000000000:0035 00000000000000000000000000000000:0000 07",
                 "tcp6 1: 00000000000000000000000001000000:0019 00000000000000000000000000000000:0000 0A"]
    facts, ports, sections = _listed(lab, own + reach, tool)
    assert {(l["proto"], l["port"]) for l in facts["listening"] if l["exposed"]} == {("tcp", 22), ("udp", 53)}
    assert ("tcp", "::1", 25) in ports and len(ports) == 1002 and facts["incomplete"] == {} and len(sections["notes"]) == 1


def test_the_tag_of_a_run_is_in_no_argument(lab):
    """Every account of the server can read the arguments of a running command."""
    lab.tool("awk", f'exec {lab.root}/bb/awk "$@"' if len(lab.shell) > 1 else f'exec {shutil.which("awk")} "$@"')
    _web_logs(lab, a=WEB.format(ip="203.0.113.7", url="/a", ref="-", ua="curl"))
    r = subprocess.run(lab.argv("collect", "probe", "0", "0", "0", "0"), env=lab.env(), capture_output=True, text=True, timeout=90)
    tag = re.match(r"@@NS-([0-9a-f]{16}):meta\n", r.stdout).group(1)
    calls = "\n".join(lab.calls())
    assert "function fit" in calls and tag not in calls and "/a HTTP/1.1" in r.stdout


def test_what_a_scan_left_out_stays_on_the_page_until_the_next_one(lab):
    from novashield import engine
    from novashield.db import session_scope
    from novashield.models import Finding, Host, Scan
    from novashield.settings_store import set_settings

    with session_scope() as db:
        set_settings(db, {"osv_enabled": False, "external_scan_enabled": False, "exposure_check_enabled": False})
        h = Host(name=f"notes-{lab.root.name}", address="192.0.2.90", kind="linux", options={"access": {"mode": "agent", "tier": "monitor"}})
        db.add(h)
        db.flush()
        hid = h.id

    def report(*notes, scan=True):
        return "\n".join(f"@@NS-0011223344556677:{s}" + (f"\n{t}" if t else "") for s, t in (
            ("meta", "uid=0"), ("os_release", "ID=debian"), ("health", "nproc=1"), *((("sshd", "#mode=file"),) if scan else ()), ("notes", "\n".join(notes)))) + "\n"

    def state():
        with session_scope() as db:
            last = db.query(Scan).filter(Scan.host_id == hid).order_by(Scan.id.desc()).first()
            return db.get(Host, hid).status_detail, [(f.severity, f.status, f.evidence) for f in db.query(Finding).filter(Finding.scan_id == last.id, Finding.check_id == "NSA-009")]

    notes = ["/home/a/.ssh/authorized_keys did not answer - its keys were not read", "open ports: the list is not complete, this took too long"]
    asyncio.run(engine.scan_host(hid, pushed=report(*notes)))
    assert state() == ("; ".join(notes) + ".", [("low", "warn", "; ".join(notes))])
    asyncio.run(engine.probe_host(hid, pushed=report(scan=False)))
    assert state() == ("", [("low", "warn", "; ".join(notes))])
    asyncio.run(engine.scan_host(hid, pushed=report()))
    assert state() == ("", [])
    with session_scope() as db:
        set_settings(db, {"osv_enabled": True, "external_scan_enabled": True, "exposure_check_enabled": True})


def _caddy(headers=None, ua="curl/8", uri="/", status=404, ts=None):
    h = {"Accept": ["*/*"], **(headers or {}), "User-Agent": [ua], "X-Last": ["1"]}
    return json.dumps({"level": "info", "ts": ts or time.time() - 60, "logger": "http.log.access", "msg": "handled request", "request": {
        "remote_ip": "203.0.113.9", "remote_port": "4711", "client_ip": "203.0.113.9", "proto": "HTTP/2.0", "method": "GET", "host": "example.org", "uri": uri,
        "headers": h, "tls": {"resumed": False, "proto": "h2"}}, "user_id": "", "duration": 0.01, "size": 0, "status": status,
        "resp_headers": {"Server": ["Caddy"]}}, separators=(",", ":"))


def _waf(messages, value):  # (0: an entry without them, the WAF left them out)
    return json.dumps({"transaction": {"client_ip": "203.0.113.9", "time_stamp": "Tue Dec 22 11:00:00 2026", "request": {
        "method": "POST", "http_version": 1.1, "uri": "/form", "headers": {"Host": "example.org", "User-Agent": "agent \"x\"", "Cookie": value}},
        "response": {"body": "<html>", "http_code": 200}, **({"producer": {"modsecurity": "x"}, "messages": [
            {"message": f"Rule {i}", "details": {"match": f"Matched {value}", "ruleId": str(942100 + i), "data": value, "tags": ["a", "b"]}} for i in range(messages)] + [
            {"message": "Inbound Anomaly Score Exceeded", "details": {"match": "", "ruleId": "949110", "data": "", "tags": []}}]} if messages else {})}}, separators=(",", ":"))


def _html(matched):  # HTML somebody saves, by what a rule says it matched
    return _waf(1, VALUE).replace('"modsecurity":"x"', '"modsecurity":"x","connector":"x","components":["OWASP_CRS/3.3.5\\""]').replace(
        '"942100","data":"', f'"941130","data":"Matched Data: {matched} found within ARGS:t: ')


def _waf2(messages, value):  # mod_security 2 (Apache)
    return json.dumps({"transaction": {"time": "22/Dec/2026:11:00:00.123456 +0000", "transaction_id": "x", "remote_address": "203.0.113.9"}, "request": {
        "request_line": "GET /a?b=c HTTP/1.1", "headers": {"User-Agent": "agent", "Cookie": value}, "body": [value]}, "response": {"status": 403, "headers": {}},
        "audit_data": {"messages": [f'Warning. Pattern match "x" at ARGS:a. [file "/a.conf"] [line "1"] [id "{942100 + i}"] [msg "Rule {i}"] [data "{value}"]'
                                    for i in range(messages)], "engine_mode": "ENABLED"} if messages else {}}, separators=(",", ":"))


VALUE = 'a "b" \\ {"status":200}, [1] ' * 120
LONG = {  # line -> kind of event
    "long-headers": (_caddy({f"X-{i}": [VALUE[:2100]] for i in range(40)}, ua="sqlmap/1.7", uri="/shop"), "web_scanner"),
    "own-names": (_caddy({"Status": ["200"], "status": ["200"], "Client_ip": ["192.0.2.1"], "Fill": [VALUE] * 30}, uri="/.git/config"), "web_exploit"),
    "short-values": (_caddy({"Fill": ["a:b"] * 200_000}, uri="/?x=<script>"), "web_injection"),
    "quotes": (_caddy({"Fill": ['"' * 300_000, "\\" * 300_000]}, uri="/?x=<script>"), "web_injection"),
    "waf": (_waf(40, VALUE), "waf_alert"),
    # a WAF that only detects, and the answer is the application's
    "waf-detects": (_waf(3, VALUE).replace('"http_code":200', '"http_code":403').replace('"modsecurity":"x"', '"modsecurity":"x","secrules_engine":"DetectionOnly"'), "waf_alert"),
    "waf-many": (_waf(400, VALUE[:600]), "waf_alert"),
    "waf-editor": (_html("g;base64"), "waf_protocol"),
    "waf-entity": (_html("<!ENTITY a SYSTEM"), "waf_alert"),
    "waf-apache": (_waf2(40, VALUE), "waf_block"),
    "waf-none": (_waf(0, VALUE), "waf_alert"),
    "waf-apache-none": (_waf2(0, VALUE), "waf_block"),
}


def test_another_httpd_is_left_alone(lab):
    """The program httpd is Apache's or the one of BusyBox, which starts a web server when it is asked for its version."""
    script = 'case "$1" in -v) echo "Server version: %s" ;; -S) echo "  port 80 namevhost www.example.org (/etc/x:1)" ;; esac'
    for version, asked in (("small/1.0", False), ("Apache/2.4.62 (AlmaLinux)", True)):  # (the folder of this test must not have Apache's name in it)
        lab.tool("httpd", script % version)
        servers = _collect(lab, "scan", _part("websites"))[0]["websites"]["servers"]
        assert (f"httpd|Server version: {version}" in servers) is asked and any(s.startswith("httpd|") for s in servers) is asked
        assert ("httpd -v" in lab.calls()) is asked and any(c.startswith("httpd") for c in lab.calls()) is asked


def _reads(line):
    """What NovaShield reads of a JSON line."""
    d = json.loads(line)
    if "transaction" not in d:
        r = d["request"]
        return d["ts"], d["status"], d["user_id"], r["client_ip"], r["remote_ip"], r["method"], r["uri"], r["headers"]["User-Agent"][0]
    t = d["transaction"]
    if "client_ip" not in t:
        return t["time"], t["remote_address"], d["request"]["request_line"], d["request"]["headers"]["User-Agent"], d["response"]["status"], \
            [m.partition(" [data ")[0] for m in d["audit_data"].get("messages", [])][:30]
    rules = [(m["message"], m["details"]["ruleId"]) for m in t.get("messages", [])]
    return t["client_ip"], t["time_stamp"], t["request"]["method"], t["request"]["uri"], t["request"]["headers"]["User-Agent"], t["response"]["http_code"], rules[:30], rules[-1:]


def _same_event(line, name):
    full, kind = LONG[name]
    ev = shield.parse_web_line(line, NOW)[0]
    assert len(line) < 60_000 and _reads(line) == _reads(full) and (ev.kind, ev.ip) == (kind, "203.0.113.9"), name


def test_a_long_json_line_becomes_a_shorter_complete_one(lab):
    log = lab.root / "var/log/caddy"
    log.mkdir()
    (log / "site.log").write_text("".join(l + "\n" for l, _ in LONG.values()) + LONG["short-values"][0] + "\n")
    start = time.monotonic()
    facts, raw, _ = _collect(lab)
    assert time.monotonic() - start < 40 and "_warning" not in facts["meta"]
    lines = [l for l in raw["web_log"] if not l.startswith("#")]
    assert len(lines) == len(LONG) + 1
    for line, name in zip(lines, LONG):
        _same_event(line, name)


def test_the_stream_passes_on_every_long_line(lab):
    log = lab.root / "var/log/caddy"
    log.mkdir()
    (log / "site.log").write_text("")
    p = subprocess.Popen(lab.argv("watch"), env=lab.env(), stdout=subprocess.PIPE, text=True, start_new_session=True)
    try:
        while p.stdout.readline() != "READY\n":
            pass
        time.sleep(1)
        with (log / "site.log").open("a") as f:
            f.write("".join(l + "\n" for l, _ in LONG.values()) + _caddy() + "\n")
        start, got = time.monotonic(), []
        while len(got) <= len(LONG) and time.monotonic() - start < 60:  # (a heartbeat comes every 5 s)
            line = p.stdout.readline()
            if line.startswith("W "):
                got.append(line[2:].rstrip("\n"))
        assert len(got) == len(LONG) + 1 and time.monotonic() - start < 40
        for line, name in zip(got, LONG):
            _same_event(line, name)
        assert json.loads(got[-1])["request"]["headers"]["X-Last"] == ["1"]  # an ordinary line stays as it is
    finally:
        _end(p)


def test_long_log_lines_stay_readable_and_within_the_limit(lab):
    log = lab.root / "var/log/nginx/access.log"
    with log.open("w") as f:
        for i in range(4000):
            f.write(WEB.format(ip=f"203.0.113.{i % 250}", url="/.env?" + "a" * 7000, ref="\\x22" * 1500, ua="sqlmap/1.7 " + "b" * 3000))
    caddy = lab.root / "var/log/caddy"
    caddy.mkdir()
    (caddy / "site.log").write_text(_caddy(uri="/?q=" + 'ä"\\' * 2500, ua="nikto" + "\\" * 9000) + "\n")
    _, raw, sections = _collect(lab)
    lines = [l for l in raw["web_log"] if not l.startswith("#")]
    assert 1000 < len(lines) < 4000 and sum(len(l) + 1 for l in lines) <= 20_100_000 and max(map(len, lines)) < 10_000
    kinds = {shield.parse_web_line(l, NOW)[0].kind for l in lines}
    assert kinds == {"web_scanner"} and lines[0].startswith("{") != lines[-1].startswith("{")  # every line is still recognized
    note, = sections["notes"]
    assert "only the newest lines were read" in note and "access.log" in note and "site.log" not in note


def test_busy_json_logs_are_read_completely(lab):
    caddy = lab.root / "var/log/caddy"
    caddy.mkdir()
    browser = {"Accept-Language": ["de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7"], "Sec-Ch-Ua": ['"Chromium";v="142", "Not_A Brand";v="99"'], "Cookie": ["REDACTED" * 40]}
    for n in range(4):
        (caddy / f"site{n}.log").write_text("".join(_caddy(browser, "Mozilla/5.0 (X11; Linux x86_64)", f"/{n}/{i}", 200) + "\n" for i in range(1000)))
    (lab.root / "var/log/nginx/access.log").write_text("")
    facts, raw, _ = _collect(lab, edit=lambda t: t.replace("clip 20000000", "clip 2500000"))
    lines = [l for l in raw["web_log"] if not l.startswith("#")]
    assert sum(p.stat().st_size for p in caddy.iterdir()) > 3_000_000 and len(lines) == 4000 and "_warning" not in facts["meta"]
    assert [shield.parse_web_line(l, NOW)[1]["path"] for l in lines] == [f"/{n}/{i}" for n in range(4) for i in range(1000)]


@pytest.mark.parametrize("kind", ["clf", "json"])
def test_lines_that_were_not_read_are_named_once(lab, kind):
    log = lab.root / "var/log/nginx/access.log"
    if kind == "clf":
        short, long = WEB.format(ip="203.0.113.77", url="/x", ref="-", ua="x"), WEB.format(ip="203.0.113.7", url="/" + "a" * 72_000, ref="-", ua="x")
    else:
        short, long = _caddy(uri="/x", ts=time.time() - 600) + "\n", _caddy(uri="/" + "a" * 72_000, ts=time.time() - 600) + "\n"
    with log.open("w") as f:
        f.write(short * 1000 + long * 500)
    (lab.root / "var/log/nginx/other-access.log").write_text(short * 10)
    facts, raw, sections = _collect(lab)
    assert 300 < sum(not l.startswith("#") for l in raw["web_log"]) < 510 + 10
    note, = sections["notes"]
    assert note == f"web logs: more than fits into one report - only the newest lines were read ({log})"
    # NovaShield has read further than that already: nothing is missing
    assert _collect(lab, since=time.time() - 300)[2]["notes"] == []


def _web_logs(lab, **logs):
    for name, text in logs.items():
        (lab.root / f"var/log/nginx/{name}-access.log").write_text(text)


def _paths(raw):
    return [e[1]["path"] for e in (shield.parse_web_line(l, NOW) for l in raw["web_log"] if not l.startswith("#")) if e[1]]


def test_a_log_that_does_not_answer_is_named_and_the_others_are_read(lab):
    line = WEB.format(ip="203.0.113.7", url="/{}", ref="-", ua="curl")
    _web_logs(lab, a=line.replace("{}", "a"), b=line.replace("{}", "b"), c=line.replace("{}", "c"))
    lab.tool("tail", 'case "$*" in *b-access.log) exec sleep 60 ;; esac\nexec /usr/bin/tail "$@"', log=False)
    facts, raw, sections = _collect(lab, edit=lambda t: t.replace("WAIT=20", "WAIT=2"))
    assert _paths(raw) == ["/a", "/c"] and "shield" in sections
    assert sections["notes"] == [f"{lab.root}/var/log/nginx/b-access.log did not answer within 2 seconds - it was not read"]


def _written(path, text, ago):
    path.parent.mkdir(exist_ok=True)
    path.write_text(text)
    os.utime(path, (time.time() - ago,) * 2)


def test_a_server_with_many_sites(lab):
    """The WAF's log is always read, then the logs somebody wrote to last. What is left out is said, when there is something new in it."""
    line = WEB.format(ip="203.0.113.7", url="/{}", ref="-", ua="curl")
    var = lab.root / "var/log"
    for n in range(48):  # the first ones are the newest: 0 to 44 since the last report
        _written(var / f"nginx/site {n:02}.access.log", line.replace("{}", f"old{n}") * 2000 + line.replace("{}", str(n)), 60 + 10 * n)
    _written(var / "novashield-waf/audit.log", line.replace("{}", "waf"), 90000)
    _, raw, sections = _collect(lab, since=time.time() - 60 - 445)
    paths = _paths(raw)
    assert paths[0] == "/waf" and {p for p in paths if "old" not in p} == {"/waf", *(f"/{n}" for n in range(40))}
    assert sections["notes"] == ["web logs: 5 more were written to and not read - there is room for 40"]
    assert len(paths) == 1 + 40 * (48000 // 41)  # all of them together stay below what NovaShield takes
    assert _collect(lab, since=time.time() - 300)[2]["notes"] == []


def test_the_stream_follows_the_log_of_the_waf_and_every_site(lab):
    var = lab.root / "var/log"
    logs = [var / "novashield-waf/audit.log", *(var / f"nginx/site{n:02}.access.log" for n in range(30))]
    for f in logs:
        _written(f, "", 5)
    p = subprocess.Popen(lab.argv("watch"), env=lab.env(), stdout=subprocess.PIPE, text=True, start_new_session=True)
    try:
        while p.stdout.readline() != "READY\n":
            pass
        time.sleep(1)
        for f in logs:
            with f.open("a") as out:
                out.write(f"{f.parent.name}/{f.name}\n")
        got, start = set(), time.monotonic()
        while len(got) < len(logs) and time.monotonic() - start < 30:
            line = p.stdout.readline()
            if line.startswith("W "):
                got.add(line[2:].strip())
        assert got == {f"{f.parent.name}/{f.name}" for f in logs}
    finally:
        _end(p)


def test_many_logs_that_do_not_answer(lab):
    """A network mount that is gone, with the logs of all sites: less time for each, and the rest of the report arrives."""
    _web_logs(lab, **{f"site{n:02}": "x\n" for n in range(14)})
    lab.tool("tail", 'case "$*" in *-access.log) exec sleep 60 ;; esac\nexec /usr/bin/tail "$@"', log=False)
    start = time.monotonic()
    _, _, sections = _collect(lab, edit=lambda t: t.replace("WAIT=20", "WAIT=5"))
    assert time.monotonic() - start < 38 and "shield" in sections and len(sections["notes"]) == 14


SLOW_AWK = 'case "$*" in *"function fit"*) exec 5<&0; {}; exec {} "$@" <&5 ;; esac\nexec {} "$@"'


def _awk(lab, wait):
    real = f"{lab.root}/bb/awk" if len(lab.shell) > 1 else shutil.which("awk")
    lab.tool("awk", SLOW_AWK.format(wait, real, real), log=False)


def test_the_time_limit_of_a_log_is_for_reading_it_only(lab):
    """However long the lines take after that: the newest ones and the next logs are read too."""
    line = WEB.format(ip="203.0.113.7", url="/{}", ref='\\"' * 3000, ua="sqlmap/1.7")
    _web_logs(lab, a=line.replace("{}", "old") * 60 + line.replace("{}", "newest"), b=line.replace("{}", "b"))
    _awk(lab, "sleep 4")
    _, raw, sections = _collect(lab, edit=lambda t: t.replace("WAIT=20", "WAIT=2"))
    assert _paths(raw) == ["/old"] * 60 + ["/newest", "/b"] and sections["notes"] == []
    assert all(l.endswith(' "sqlmap/1.7"') and len(l) < 2500 for l in raw["web_log"] if not l.startswith("#"))


def test_logs_that_take_too_long_are_sent_as_they_are(lab):
    line = WEB.format(ip="203.0.113.7", url="/{}", ref="-", ua='\\"' * 3000)
    _web_logs(lab, a=line.replace("{}", "x") * 300 + line.replace("{}", "newest"), b=line.replace("{}", "b"))
    _awk(lab, "exec sleep 60")
    facts, raw, sections = _collect(lab, edit=lambda t: t.replace("lim 50 awk", "lim 1 awk"))
    paths = _paths(raw)
    assert paths[-2:] == ["/newest", "/b"] and set(paths[:-2]) == {"/x"} and 150 < len(paths) < 200
    assert sum(not l.startswith("#") for l in raw["web_log"]) == len(paths)  # whole lines only
    assert "web logs: too much for this server to go through in time - only the last 1 MB of each was read" in sections["notes"]


def _nextcloud(quotes):
    """A failed login as Docker stores it: Nextcloud's JSON entry inside Docker's."""
    entry = json.dumps({"reqId": "x", "level": 2, "time": "2026-12-22T11:00:00+00:00", "remoteAddr": "203.0.113.9", "user": "--", "app": "core", "method": "POST",
                        "url": "/login?" + '"' * quotes + "&<>" * 900, "message": "Login failed: 'alice' (Remote IP: 203.0.113.9)", "userAgent": "x", "version": "30"}, separators=(",", ":"))
    text = json.dumps({"log": entry + "\n", "stream": "stdout", "time": "2026-12-22T11:00:00.000000000Z"}, separators=(",", ":"))
    return text.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")


def test_entries_of_a_container_log_stay_whole(lab):
    log = lab.root / "ct-json.log"
    lines = [_nextcloud(q) for q in (1, 3000, 6000)]
    assert len(lines[-1]) > 38_000
    log.write_text("".join(l + "\n" for l in lines))
    lab.tool("journalctl", "exit 1", log=False)
    lab.tool("docker", f'case "$1" in ps) echo 0123 ;; inspect) echo "nextcloud:30 {log}" ;; esac', log=False)
    _, raw, sections = _collect(lab)
    marked = [l[:-1] + ',"parts":1}' for l in lines]  # the beginnings of messages are sent as well
    assert raw["app_log"] == ["#docker=nextcloud:30", *marked] and sections["notes"] == []
    p = subprocess.Popen(lab.argv("watch"), env=lab.env(), stdout=subprocess.PIPE, text=True, start_new_session=True)
    try:
        while p.stdout.readline() != "READY\n":
            pass
        _followed(log)
        with log.open("a") as f:
            f.write("".join(l + "\n" for l in lines))
        got = _read_lines(p, "A ", 3)
        assert got == ["A " + l for l in marked]
    finally:
        _end(p)


def _followed(path, seconds=30):
    """Waits until the stream reads the end of this file."""
    end = time.monotonic() + seconds
    while time.monotonic() < end and not any(l.endswith(f" {path}") and " -F " in l for l in subprocess.run(["ps", "-eo", "args="], capture_output=True, text=True).stdout.splitlines()):
        time.sleep(0.2)
    time.sleep(1)


def _read_lines(p, start, count, seconds=30):
    got, end = [], time.monotonic() + seconds
    while len(got) < count and time.monotonic() < end:  # (a heartbeat comes every 5 s)
        line = p.stdout.readline().rstrip("\n")
        if line.startswith(start):
            got.append(line)
    return got


def test_a_slow_start_of_docker_and_the_journal(lab):
    """Right after a restart of the server: both are followed as soon as they answer, and nothing else waits for them."""
    log = lab.root / "ct-json.log"
    log.write_text("")
    lab.tool("journalctl", 'case "$*" in "-n 1 "*) sleep 30 ;; *_COMM=sshd*) echo "journal line"; exec sleep 600 ;; *) exec sleep 600 ;; esac', log=False)
    lab.tool("docker", f"""n=$(cat {lab.root}/n 2>/dev/null || echo 0); echo $((n + 1)) > {lab.root}/n
case "$1$n" in ps0) exec sleep 30 ;; ps1) exit 1 ;; ps*) echo 0123 ;; inspect*) echo "vaultwarden/server {log}" ;; esac""", log=False)
    lab.install("watch.sh", gate.files()["watch.sh"].replace("lim 30 journalctl", "lim 1 journalctl").replace("lim 60 docker ps", "lim 8 docker ps").replace("sleep 20\n", "sleep 1\n"))
    p = subprocess.Popen(lab.argv("watch"), env=lab.env(), stdout=subprocess.PIPE, text=True, start_new_session=True)
    try:
        seen = []
        while "READY" not in seen or not any(l.startswith("M ") for l in seen):
            seen.append(p.stdout.readline().rstrip("\n"))
        assert "S journal line" in seen + _read_lines(p, "S ", int("S journal line" not in seen))
        asked, end = lab.root / "n", time.monotonic() + 30  # (docker is started next to the others, whenever its turn comes)
        while not (asked.exists() and asked.read_text().strip()) and time.monotonic() < end:
            time.sleep(0.1)
        assert int(asked.read_text()) == 1  # Docker has not answered yet
        _followed(log)
        with log.open("a") as f:
            f.write('{"log":"[2026-12-22 11:00:00.000][vaultwarden::api::identity][ERROR] Username or password is incorrect. Try again. IP: 203.0.113.9."}\n')
        assert len(_read_lines(p, "A ", 1)) == 1
    finally:
        _end(p)


def test_a_huge_log_starts_with_a_whole_line(lab):
    inner = '198.51.100.7 - - [' + DAY + '] \\x22GET / HTTP/1.1\\x22 200 1 '
    line = WEB.format(ip="203.0.113.7", url="/x", ref="-", ua=inner * 200)
    with (lab.root / "var/log/nginx/access.log").open("w") as f:
        for _ in range(40_000_000 // len(line)):
            f.write(line)
    _, raw, _ = _collect(lab)
    assert len(raw["web_log"]) > 1000 and all(l.startswith("203.0.113.7 - - [") for l in raw["web_log"][1:])


def test_collector_and_stream_share_their_helpers():
    src = {n: gate.files()[n] for n in ("collect.sh", "watch.sh")}
    for start, end in (("# A command that can hang", "[ $# -gt 0 ] && lim 10 df"), ("# A long log line is shortened", "ALL < 3000000 ? json(s) : s")):
        parts = {t[t.index(start):t.index(end)] for t in src.values()}
        assert len(parts) == 1


def _end(p):
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    p.communicate()


def test_metrics_go_on_when_a_disk_hangs(lab):
    lab.tool("df", HANG, log=False)
    lab.install("watch.sh", gate.files()["watch.sh"].replace("lim 5 df", "lim 1 df").replace("sleep 10\n", "sleep 1\n"))
    p = subprocess.Popen(lab.argv("watch"), env=lab.env(), stdout=subprocess.PIPE, text=True, start_new_session=True)
    try:
        got = []
        end = time.time() + 20
        while len(got) < 3 and time.time() < end:
            line = p.stdout.readline()
            if line.startswith("M "):
                got.append(line)
        assert len(got) == 3 and all(len(l.partition("|")[0].split()) == 7 for l in got)
    finally:
        _end(p)


# --------------------------------------------------------------------------- push agent

CURL = r"""data=""; method=""; url=""; code=200
while [ $# -gt 0 ]; do case "$1" in --data-binary) data=${2#@}; shift ;; -X) method=$2; shift ;; https://*) url=$1 ;; esac; shift; done
n=$(mktemp "$NS_WEB/XXXXXX"); n=${n##*/}  # two calls may run at the same time: each has a name of its own
path=${url#https://ns.example}
[ -z "$data" ] || cp "$data" "$NS_WEB/$n.body"
if [ -f "$NS_WEB/limit" ] && [ -n "$data" ] && [ "$(wc -c < "$data")" -gt "$(cat "$NS_WEB/limit")" ]; then code=413; fi
echo "$n $code $path" >> "$NS_WEB/requests"
[ $code = 200 ] || { echo "curl: (22) The requested URL returned error: $code" >&2; exit 22; }
case "$path" in */stream) cat "$NS_WEB/answer" 2>/dev/null ;; */report*) echo "cursors=5 6" ;; esac
exit 0"""


class Agent:
    def __init__(self, lab, edit=lambda text: text):
        self.lab, self.web = lab, lab.root / "web"
        self.web.mkdir()
        (lab.root / "spool").mkdir(exist_ok=True)
        (lab.etc / "agent.conf").write_text("URL=https://ns.example\nPIN=\n")
        (lab.etc / "agent.header").write_text("Authorization: Bearer x\n")
        lab.tool("curl", CURL, log=False)
        lab.tool("getent", "exit 0")
        lab.install("agent.sh", edit(gate.files()["agent.sh"]).replace("  sleep 3\n", "  sleep 1\n"))
        self.p = None

    def start(self):
        self.p = subprocess.Popen([*self.lab.shell, str(self.lab.lib / "agent.sh")], env=self.lab.env(NS_WEB=str(self.web)),
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)

    def requests(self, part=""):
        f = self.web / "requests"
        return [l.split(" ", 2) for l in f.read_text().splitlines() if part in l] if f.exists() else []

    def wait(self, part, count=1, seconds=30):
        end = time.time() + seconds
        while time.time() < end:
            got = self.requests(part)
            if len(got) >= count and (self.lab.root / "spool/report.lock").exists() is False:
                return got
            time.sleep(0.2)
        raise AssertionError(f"no {part}: {self.requests()}")

    def body(self, n):
        return (self.web / f"{n}.body").read_text(errors="replace")


@pytest.fixture
def agent(lab):
    made = []

    def make(collector, edit=lambda text: text, watch="sleep 600\n"):
        a = Agent(lab, edit)
        lab.install("collect.sh", collector)
        lab.install("watch.sh", watch)
        made.append(a)
        return a

    yield make
    for a in made:
        if a.p:
            _end(a.p)


SECTIONS = "".join(f"echo '@@NS-0011223344556677:{s}'\necho 'x={s}'\n" for s in ("meta", "health", "disks", "inodes", "processes"))
WEBLOG = "echo '@@NS-0011223344556677:web_log'\nhead -c 300000 /dev/zero | tr '\\0' 'y'; echo\necho '@@NS-ffffffffffffffff:health'\necho '@@NS-0011223344556677:shield'\necho nft=0\n"
NOTES = "echo '@@NS-0011223344556677:notes'\n"


def test_agent_sends_a_large_report_without_the_log_lines(agent):
    a = agent(SECTIONS + WEBLOG + NOTES)
    (a.web / "limit").write_text("100000")
    a.start()
    first, second = a.wait("/report", 2)[:2]
    assert (first[1], second[1]) == ("413", "200") and first[2] == second[2] == "/api/agent/v1/report?mode=scan"
    sections = parse.split_sections(a.body(second[0]))
    assert sections["web_log"] == [] and sections["shield"] == ["nft=0"] and sections["health"] == ["x=health"]
    assert "too large" in parse.parse_all(a.body(second[0]))[0]["meta"]["_warning"]
    assert (a.lab.root / "spool/cursors").read_text().strip() == "5 6"


def test_agent_does_not_offer_more_than_novashield_takes(agent):
    a = agent(SECTIONS + WEBLOG + NOTES, edit=lambda t: t.replace("MAX_BYTES=30000000", "MAX_BYTES=100000"))
    a.start()
    got = a.wait("/report")
    assert [g[1] for g in got] == ["200"] and len(a.body(got[0][0])) < 2000


def test_agent_ends_a_collector_that_hangs(agent):
    mark = f"sleep {100000 + os.getpid()}"
    a = agent(SECTIONS + f"echo '@@NS-0011223344556677:docker'\nsh -c '{mark}; :'\n", edit=lambda t: t.replace("max=1800", "max=2"))
    a.start()
    got = a.wait("/report")
    assert got[0][2].endswith("mode=probe")  # an unfinished scan does not count as one
    facts, _ = parse.parse_all(a.body(got[0][0]))
    assert "the scan was stopped after" in facts["meta"]["_warning"] and "docker" in facts["meta"]["_warning"]
    time.sleep(0.5)
    assert mark not in subprocess.run(["ps", "-eo", "args="], capture_output=True, text=True).stdout
    assert (a.lab.root / "spool/scan.again").exists()


def test_agent_says_why_there_is_no_scan_until_there_is_one(agent):
    """A scan that hangs, probes, and a complete scan."""
    a = agent(SECTIONS + '[ "$NS_MODE" = probe ] || [ -f "$0.ok" ] || sleep 600\n' + NOTES,
              edit=lambda t: t.replace("max=1800", "max=2").replace("PROBE_S=300", "PROBE_S=2").replace("LAST_SCAN)) -ge 3600", "LAST_SCAN)) -ge 8"))
    a.start()
    said = lambda n: parse.parse_all(a.body(n))[0]["meta"].get("_warning", "")  # noqa: E731
    got = a.wait("/report", 3)
    assert {g[2].rpartition("=")[2] for g in got} == {"probe"} and len({said(g[0]) for g in got}) == 1 and "the scan was stopped after" in said(got[0][0])
    (a.lab.lib / "collect.sh.ok").write_text("")
    a.wait("mode=scan")
    count = len(a.requests("/report"))
    last = a.wait("/report", count + 1)[-1]
    assert last[2].endswith("mode=probe") and said(last[0]) == ""


def test_agent_drops_an_old_lock(agent):
    a = agent(SECTIONS + NOTES, edit=lambda t: t.replace('rmdir "$SPOOL/report.lock" 2>/dev/null\n\ncall', "\n\ncall"))
    lock = a.lab.root / "spool/report.lock"
    lock.mkdir()
    a.start()
    end = time.time() + 30
    while len(a.requests("/stream")) < 2 and time.time() < end:
        time.sleep(0.2)
    assert a.requests("/stream") and not a.requests("/report")  # another report may be running
    os.utime(lock, (time.time() - 3600,) * 2)
    assert a.wait("/report")


def test_agent_tells_when_the_settings_of_the_server_change(agent):
    a = agent(SECTIONS + NOTES, edit=lambda t: t.replace("SAID_AT)) -ge 60", "SAID_AT)) -ge 1"))
    a.start()
    a.wait("/hello")
    a.wait("/stream", 4)
    assert len(a.requests("/hello")) == 1
    said = lambda: gate.parse_version(a.body(a.requests("/hello")[-1][0]))  # noqa: E731
    assert said()["pg"] == [2, 10, 100] and not said()["shield_disabled"]
    assert a.lab.run("set-pg-min", "3", "20", "50").returncode == 0
    a.wait("/hello", 2)
    assert said()["pg"] == [3, 20, 50]
    assert a.lab.run("shield-off").returncode == 0
    a.wait("/hello", 3)
    assert said()["shield_disabled"]
    n = len(a.requests("/stream"))
    a.wait("/stream", n + 4)
    assert len(a.requests("/hello")) == 3


def _waiting(a, web, first=""):
    """Lines the agent has not sent yet: these, then so many web requests of 2 KB."""
    (a.lab.root / "spool/lines").write_text(first + "".join(f"W {i:05d} {'0' * 2000}\n" for i in range(web)))


def _numbers(text):
    """The web requests in it. Every one is whole."""
    web = [l for l in text.splitlines() if l.startswith("W ")]
    assert all(re.match(r"W \d{5} 0{2000}$", l) for l in web)
    return [int(l[2:7]) for l in web]


OTHERS = "S 1 useradd[7]: new user: name=someone\nA 2 dovecot: auth failed\nT 3 direct /root/.aws/credentials\nM 4 0.1 2 1.0 2.0 0.0\n"


def test_agent_sends_all_lines_novashield_takes_at_once(agent):
    a = agent(SECTIONS + NOTES)
    _waiting(a, 3900, OTHERS)  # 7.8 MB
    a.start()
    text = a.body(a.wait("/stream", 2)[0][0])
    assert text.startswith(OTHERS) and _numbers(text) == list(range(3900))
    assert a.body(a.requests("/stream")[1][0]) == ""
    assert parse.parse_all(a.body(a.wait("/report")[0][0]))[0]["meta"].get("_warning", "") == ""


def test_agent_leaves_out_web_requests_before_anything_else(agent):
    a = agent(SECTIONS + NOTES)
    _waiting(a, 6000, OTHERS)  # 12 MB
    a.start()
    text = a.body(a.wait("/stream")[0][0])
    got = _numbers(text)
    # the newest ones, 8 MB of them. The tail of Ubuntu 26.04 gives more than it was asked for now and then, up to 1.5 MB on a busy
    # machine (NovaShield takes 9 MB, and what it refuses is shortened: see below)
    assert 7_990_000 < len(text) < 11_000_000 and got == list(range(got[0], 6000))
    assert [l for l in text.splitlines() if l[:1] != "W"] == OTHERS.splitlines()
    assert "some are missing, web requests first" in parse.parse_all(a.body(a.wait("/report")[0][0]))[0]["meta"]["_warning"]


def test_agent_does_not_send_too_many_other_lines_either(agent):
    a = agent(SECTIONS + NOTES)
    _waiting(a, 1000, "".join(f"S {i:05d} {'x' * 2000}\n" for i in range(5000)))
    a.start()
    text = a.body(a.wait("/stream")[0][0])
    other = [l for l in text.splitlines() if l.startswith("S ")]
    assert len(text) <= 8_000_000 and _numbers(text) == list(range(1000))
    assert [int(l[2:7]) for l in other] == list(range(5000 - len(other), 5000)) and all(len(l) == 2008 for l in other) and len(other) > 1900


def test_agent_keeps_lines_until_novashield_answers(agent):
    a = agent(SECTIONS + NOTES, watch="sleep 3; echo 'S later'; sleep 600\n")
    (a.web / "limit").write_text("0")  # nothing is accepted
    _waiting(a, 3000, OTHERS)  # 6 MB
    a.start()
    end = time.time() + 30
    while time.time() < end and not any("S later\n" in a.body(n) for n, _, _ in a.requests(" 413 /api/agent/v1/stream")):
        time.sleep(0.3)
    (a.web / "limit").unlink()
    n = len(a.requests("/stream"))
    a.wait("/stream", n + 3)
    first, *tries = [a.body(n) for n, _, _ in a.requests(" 413 /api/agent/v1/stream")]
    sent = "".join(a.body(n) for n, _, _ in a.requests(" 200 /api/agent/v1/stream"))
    assert _numbers(first) == list(range(3000)) and tries and all(len(t) < 5_500_000 for t in tries)
    got = _numbers(sent)
    assert got == list(range(got[0], 3000)) and len(got) > 1900  # once
    assert sorted(l for l in sent.splitlines() if l[:1] != "W") == sorted([*OTHERS.splitlines(), "S later"])


def test_agent_that_is_started_again_still_has_these_lines(agent):
    a = agent(SECTIONS + NOTES)
    (a.lab.root / "spool/lines.send").write_text("S taken before\n")  # as agents before 0.6.2 leave it
    (a.web / "limit").write_text("0")  # nothing is accepted
    _waiting(a, 10, OTHERS)
    a.start()
    a.wait(" 413 /api/agent/v1/stream", 2)
    _end(a.p)
    (a.web / "limit").unlink()
    a.start()
    a.wait(" 200 /api/agent/v1/stream", 3)
    sent = "".join(a.body(n) for n, _, _ in a.requests(" 200 /api/agent/v1/stream"))
    assert _numbers(sent) == list(range(10)) and [l for l in sent.splitlines() if l[:1] != "W"] == OTHERS.splitlines()  # once


def test_agent_keeps_room_for_other_lines_than_web_requests(agent):
    a = agent(SECTIONS + NOTES, watch="for i in 1 2 3 4 5 6 7 8 9; do printf 'W %05d %02000d\\n' $i 0; done; for i in 1 2 3 4 5 6 7 8 9; do echo \"S $i\"; done\n"
                                      "sleep 600\n",
              edit=lambda t: t.replace("  sleep 3\n", "  sleep 5\n").replace("max=12000000", "max=10000").replace("max=16000000", "max=16000"))
    a.start()
    text = a.body(a.wait("/stream")[0][0])
    assert _numbers(text) == [1, 2, 3, 4, 5] and re.findall(r"^S (\d)$", text, re.M) == list("123456789")
    assert "some are missing" in parse.parse_all(a.body(a.wait("/report")[0][0]))[0]["meta"]["_warning"]


@pytest.mark.parametrize("code,again", [(429, False), (503, True)])
def test_agent_makes_a_refused_scan_again_unless_there_are_too_many(agent, code, again):
    a = agent(SECTIONS + NOTES)
    a.lab.tool("curl", CURL.replace("echo \"$n $code $path\"", f'case "$path" in */report*) code={code} ;; esac\necho "$n $code $path"'), log=False)
    a.start()
    assert a.wait("mode=scan")[0][1] == str(code)
    assert (a.lab.root / "spool/scan.again").exists() is again


def test_agent_ends_when_the_gate_is_gone(agent):
    a = agent(SECTIONS + NOTES)
    a.start()
    a.wait("/stream")
    (a.lab.lib / "gate").unlink()
    assert a.p.wait(timeout=10) == 0
