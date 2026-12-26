# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Commands over SSH: limited output, limited time, and a broken connection is an error everywhere."""
import asyncio
import json
import os
import subprocess
import time
from contextlib import asynccontextmanager
from datetime import timedelta

import asyncssh
import pytest

from novashield import engine, gate, realtime, scheduler, shield
from novashield.connectors import ssh
from novashield.connectors.ssh import RunResult, SSHError
from novashield.db import session_scope
from novashield.models import Finding, Host, Job, Scan, ThreatEvent, ThreatIP, utcnow
from novashield.remediation import runner
from novashield.scanner import parse

from scan_helpers import quiet_scheduler
from test_scanner import SAMPLE

GATE = "NOVASHIELD-GATE version=aaaaaaaaaaaa tier=manage forced=1 user=novashield from=- files=x cover=3,14 shield=-\nroot=ok\n"
ACCESS = {"mode": "gate", "tier": "manage", "version": "aaaaaaaaaaaa"}


@asynccontextmanager
async def server(answer):
    """An SSH server; ``answer(process, command)`` handles every command. Yields a Target for it."""
    host_key, key = asyncssh.generate_private_key("ssh-ed25519"), asyncssh.generate_private_key("ssh-ed25519")

    async def handle(p):
        try:
            await answer(p, p.command)
        except (OSError, asyncssh.Error):
            pass

    srv = await asyncssh.create_server(asyncssh.SSHServer, "127.0.0.1", 0, server_host_keys=[host_key], process_factory=handle,
                                       authorized_client_keys=asyncssh.import_authorized_keys(key.export_public_key().decode()))
    try:
        yield ssh.Target("127.0.0.1", srv.sockets[0].getsockname()[1], "root", private_key=key.export_private_key().decode())
    finally:
        srv.close()


async def endless(p):
    while True:
        p.stdout.write("line of a report\n" * 4000)
        await p.stdout.drain()


async def cut_off(p, text):
    p.stdout.write(text)
    await p.stdout.drain()
    await asyncio.sleep(0.1)
    p.channel.get_connection().abort()


# --------------------------------------------------------------------------- the connection


def test_results_of_ordinary_commands():
    async def answer(p, cmd):
        if cmd == "cat":
            text = await p.stdin.read()
            p.stdout.write(text)
            p.stderr.write("to the side")
            p.exit(3)
        elif cmd == "killed":
            p.stdout.write("half")
            p.exit_with_signal("KILL")
        elif cmd == "sleep":
            await asyncio.sleep(60)
        else:
            p.exit(0)

    async def run():
        async with server(answer) as t, await ssh.connect(t) as c:
            text = "Grüße \n" * 100_000
            r = await c.run("cat", input=text)
            assert (r.exit_status, r.stdout, r.stderr) == (3, text, "to the side")
            assert (await c.run("true")).exit_status == 0
            assert (await c.run("killed")).exit_status != 0
            with pytest.raises(SSHError, match="timed out after 1s"):
                await c.run("sleep", timeout=1)
            seen = []

            async def out(chunk):
                seen.append(chunk)
            r = await c.stream("cat", text, out)
            assert (r.exit_status, r.stdout[-7:], "".join(seen)) == (3, "to the side"[-7:], text + "to the side")
    asyncio.run(run())


def test_a_login_to_a_known_server_is_one_connection():
    """Firewalls count connections: with two for every login, a few logins in a row were refused."""
    async def run():
        async def nothing(p, cmd):
            p.exit(0)
        async with server(nothing) as t:
            seen, real = [], asyncio.get_running_loop().create_connection

            async def counted(*a, **k):
                seen.append(a[1:])
                return await real(*a, **k)
            asyncio.get_running_loop().create_connection = counted
            async with await ssh.connect(t) as c:
                t.pinned_host_key = c.host_key
            seen.clear()
            async with await ssh.connect(t) as c:
                assert c.host_key == t.pinned_host_key and len(seen) == 1
            t.expected_fps = [ssh.fingerprint(t.pinned_host_key)]
            async with await ssh.connect(t):
                assert len(seen) == 2
            other = asyncssh.generate_private_key("ssh-ed25519").export_public_key().decode().strip()
            t.pinned_host_key, presented, t.expected_fps = other, t.pinned_host_key, []
            with pytest.raises(ssh.HostKeyMismatch) as e:  # before anything of the login is sent
                await ssh.connect(t)
            assert (e.value.expected_fp, e.value.presented_fp) == (ssh.fingerprint(other), ssh.fingerprint(presented))
    asyncio.run(run())


@pytest.mark.parametrize("mode", ["none", "nopasswd", "password"])
def test_scripts_know_where_novashield_comes_from(tmp_path, mode):
    """The address sshd tells the account; sudo takes it out of the environment."""
    sudo = tmp_path / "sudo"
    sudo.write_text("""#!/bin/sh
while :; do case $1 in -S) read -r pw; [ "$pw" = "it's" ] || exit 1; shift ;; -p) shift 2 ;; -*) shift ;; *) break ;; esac; done
exec env -i PATH="$PATH" "$@"
""")
    sudo.chmod(0o755)
    conn = ssh.Connection(ssh.Target("192.0.2.1", 22, "chris", sudo_mode=mode, sudo_password="it's"), None, "")
    cmd, text = conn.wrap('echo "$NS_SSH_CLIENT|$A"', env={"A": "a 'b' $c"})
    env = {"PATH": f"{tmp_path}:{os.environ['PATH']}", "SSH_CLIENT": "2001:db8::5 50000 22"}
    r = subprocess.run(["sh", "-c", cmd], input=text, env=env, capture_output=True, text=True, timeout=20)
    assert r.stdout == "2001:db8::5 50000 22|a 'b' $c\n", r.stderr


def test_output_of_a_command_is_limited(monkeypatch):
    monkeypatch.setattr(ssh, "MAX_OUTPUT", 3_000_000, raising=False)
    monkeypatch.setattr(ssh, "MAX_TAIL", 100_000, raising=False)

    async def answer(p, cmd):
        if cmd == "much":
            for _ in range(40):
                p.stdout.write("x" * 65536)
                await p.stdout.drain()
            p.stdout.write("the end")
            p.exit(0)
        elif cmd == "errors":
            while True:
                p.stderr.write("line of an error\n" * 4000)
                await p.stderr.drain()
        else:
            await endless(p)

    async def run():
        async with server(answer) as t:
            async with await ssh.connect(t) as c:
                with pytest.raises(SSHError, match="sent more than"):
                    await asyncio.wait_for(c.run("collect", timeout=30), 25)
                with pytest.raises(SSHError, match="sent more than 3 MB"):  # whatever may stand in the output itself
                    await asyncio.wait_for(c.run("errors", timeout=30, limit=1 << 40), 25)
            async with await ssh.connect(t) as c:
                assert len((await c.run("much")).stdout) == 40 * 65536 + 7

                async def out(_):
                    pass
                r = await c.stream("much", "", out)
                assert r.exit_status == 0 and len(r.stdout) <= 100_000 and r.stdout.endswith("the end")
    asyncio.run(run())


def test_a_broken_connection_is_an_error():
    async def answer(p, cmd):
        if cmd == "no-status":
            p.stdout.write("half a report")
            p.close()
        else:
            await cut_off(p, "half a report")

    async def run():
        async def out(_):
            pass
        async with server(answer) as t:
            for call in (lambda c: c.run("x"), lambda c: c.run("no-status"), lambda c: c.stream("x", "", out), lambda c: c.stream("no-status", "", out)):
                async with await ssh.connect(t) as c:
                    with pytest.raises(ssh.ConnectionLost):
                        await call(c)
            async with await ssh.connect(t) as c:
                with pytest.raises(ssh.ConnectionLost):
                    await c.run("x")
                with pytest.raises(ssh.ConnectionLost):  # the next command on the same connection
                    await c.run("x")
    asyncio.run(run())


def test_the_root_shell_ends_with_an_error_too(monkeypatch):
    monkeypatch.setattr(ssh, "MAX_OUTPUT", 1_000_000, raising=False)

    async def answer(p, cmd):
        n = 0
        async for line in p.stdin:
            if line.startswith("echo "):  # the end marker of a script
                n += 1
                if n == 1:
                    p.stdout.write("0\n" + line[6:].split()[0] + " 0\n")
                elif cmd.endswith("NS_MORE=1 sh -s"):
                    await endless(p)
                else:
                    p.channel.get_connection().abort()

    async def run():
        async with server(answer) as t:
            async with await ssh.connect(t) as c:
                sh = await c.root_shell()
                with pytest.raises(SSHError):
                    await asyncio.wait_for(sh.run("installer"), 10)
            async with await ssh.connect(t) as c:
                sh = ssh.RootShell(c)
                sh.proc = await c.conn.create_process("env NS_MORE=1 sh -s", encoding="utf-8", stderr=asyncssh.STDOUT)
                await sh.run("first")
                with pytest.raises(SSHError, match="sent more than"):
                    await asyncio.wait_for(sh.run("second"), 20)
    asyncio.run(run())


# --------------------------------------------------------------------------- scans and probes


@pytest.fixture()
def fleet(monkeypatch):
    """A gate server in the database; ``fleet.serve(answer, coroutine function)`` runs with it behind a real SSH server."""
    class Fleet:
        notes: list = []
        connects = 0
        syncs = 0

        def serve(self, answer, what):
            async def go():
                async with server(answer) as t:
                    async def opener(host_id, purpose="scan"):
                        self.connects += 1
                        return await ssh.connect(t)
                    monkeypatch.setattr(engine, "open_host", opener)
                    return await asyncio.wait_for(what(), 40)
            return asyncio.run(go())

        def host(self):
            with session_scope() as db:
                h = db.get(Host, self.hid)
                db.expunge(h)
                return h

        def scans(self):
            with session_scope() as db:
                return [(s.status, s.error, db.query(Finding).filter(Finding.scan_id == s.id, Finding.status == "fail").count())
                        for s in db.query(Scan).filter(Scan.host_id == self.hid).order_by(Scan.id).all()]

    async def nothing(*a, **k):
        return None

    async def synced(conn, host_id, **k):
        f.syncs += 1
        return await sync_shield(conn, host_id, **k)
    f = Fleet()
    f.notes = []
    sync_shield = engine.sync_shield
    monkeypatch.setattr(engine, "sync_shield", synced)
    monkeypatch.setattr(engine, "notify", lambda *a, **k: f.notes.append(a[2]))
    monkeypatch.setattr(engine, "external_scan", nothing)
    monkeypatch.setattr(engine.internetdb, "exposure", nothing)
    monkeypatch.setattr(engine, "_sem", None)
    with session_scope() as db:
        from novashield.models import Setting

        db.merge(Setting(key="osv_enabled", value=False))
        db.merge(Setting(key="external_scan_enabled", value=False))
        h = Host(name=f"ssh-{time.time_ns()}", address="192.0.2.77", kind="linux", status="online", options={"access": dict(ACCESS)})
        db.add(h)
        db.flush()
        f.hid = h.id
        known = [ip for ip, in db.query(ThreatIP.ip)]
    yield f
    with session_scope() as db:
        db.query(ThreatEvent).filter(ThreatEvent.host_id == f.hid).delete()
        db.query(ThreatIP).filter(ThreatIP.ip.not_in(known)).delete()
        db.query(Setting).filter(Setting.key.in_(["osv_enabled", "external_scan_enabled"])).delete()


def collector(reports, probe=None, seen=None):
    """The gate of a server whose collector gives these answers one after another: text, or a function(process).
    ``probe``: the answer to every probe, if it is another one; ``seen`` gets the kind of every report asked for."""
    todo = list(reports)

    async def answer(p, cmd):
        if cmd.endswith(" version"):
            p.stdout.write(GATE)
            p.exit(0)
        elif " collect " in cmd:
            if seen is not None:
                seen.append(cmd.split(" collect ")[1].split()[0])
            what = probe if probe and " collect probe" in cmd else todo.pop(0) if len(todo) > 1 else todo[0]
            if callable(what):
                return await what(p)
            p.stdout.write(what)
            p.exit(0)
        else:
            p.exit(0)
    return answer


HALF = SAMPLE[:SAMPLE.index("@@NS:firewall")]


def test_a_report_that_was_cut_off_is_no_finished_scan(fleet):
    fleet.serve(collector([lambda p: cut_off(p, HALF), SAMPLE]), lambda: engine.scan_host(fleet.hid))
    first, second = fleet.scans()
    assert first[0] == "failed" and "connection was lost" in first[1]
    assert second[0] == "done" and second[2] > 20  # once more over a new connection: the complete report
    assert fleet.host().status == "online" and not [n for n in fleet.notes if "unreachable" in n]
    assert engine.access_of(fleet.host())["mode"] == "gate"


def test_a_connection_that_always_breaks_is_an_outage(fleet):
    always = collector([lambda p: cut_off(p, HALF)])
    fleet.serve(always, lambda: engine.scan_host(fleet.hid))
    assert [s[0] for s in fleet.scans()] == ["failed", "failed"]
    h = fleet.host()
    assert h.status == "online" and h.last_probe_at is None and fleet.notes == []  # a probe follows at once and decides
    fleet.serve(always, lambda: engine.probe_host(fleet.hid))
    assert fleet.host().status == "offline" and len([n for n in fleet.notes if "unreachable" in n]) == 1
    assert engine.access_of(fleet.host())["mode"] == "gate"  # a broken connection says nothing about the access


async def stopped(p):
    p.stdout.write(HALF)
    p.exit(137)


def test_a_collector_stopped_on_the_server_is_no_finished_scan(fleet):
    fleet.serve(collector([stopped]), lambda: engine.scan_host(fleet.hid))
    assert [s[0] for s in fleet.scans()] == ["failed"] and "exit 137" in fleet.scans()[0][1]


@pytest.fixture()
def rounds(fleet, monkeypatch):
    """rounds(answer, n): n rounds of the scheduler for the fleet's server only, one after another."""
    quiet_scheduler(monkeypatch)
    started = []
    monkeypatch.setattr(scheduler, "spawn", started.append)
    with session_scope() as db:
        others = [h.id for h in db.query(Host).filter(Host.enabled.is_(True), Host.id != fleet.hid)]
        db.query(Host).filter(Host.id.in_(others)).update({"enabled": False}, synchronize_session=False)

    def run(answer, n):
        async def go():
            for _ in range(n):
                with session_scope() as db:
                    h = db.get(Host, fleet.hid)
                    if h.last_probe_at:
                        h.last_probe_at -= timedelta(hours=1)
                await scheduler.tick()
                while started or engine._bg:
                    await asyncio.gather(*engine._bg, *[started.pop() for _ in list(started)])
        fleet.serve(answer, go)
    yield run
    with session_scope() as db:
        db.query(Host).filter(Host.id.in_(others)).update({"enabled": True}, synchronize_session=False)


def later(fleet):
    """The time a failed scan waits is over."""
    with session_scope() as db:
        db.get(Host, fleet.hid).last_scan_try -= timedelta(hours=4)


def waits(fleet) -> bool:
    return not engine.scan_due(fleet.host(), utcnow(), timedelta(hours=6))


@pytest.mark.parametrize("breaks,asked", [(lambda p: cut_off(p, HALF), ["scan", "scan"]), (stopped, ["scan"])])
def test_a_server_whose_scan_always_breaks_is_still_watched(fleet, rounds, breaks, asked):
    seen = []
    server = collector([breaks], probe=SAMPLE, seen=seen)
    rounds(server, 5)
    assert seen == asked + ["probe"] * 4 and fleet.host().status == "online"
    for _ in range(3):  # the scan is repeated a while later, and told once when it never works
        later(fleet)
        rounds(server, 2)
    assert seen == asked + ["probe"] * 4 + (asked + ["probe"]) * 3 and fleet.host().status == "online"
    assert [n.split(" ", 1)[1] for n in fleet.notes if "scanned" in n] == ["could not be scanned"]
    assert not [n for n in fleet.notes if "reachable" in n]
    rounds(collector([SAMPLE]), 1)  # still waiting
    assert fleet.scans()[-1][0] == "failed" and fleet.host().scan_fails == 4  # what is repeated at once counts as one
    later(fleet)
    rounds(collector([SAMPLE]), 1)
    assert fleet.scans()[-1][0] == "done" and (fleet.host().scan_fails, fleet.host().scan_told) == (0, False)


def test_probe_tries_a_new_connection_once(fleet):
    fleet.serve(collector([lambda p: cut_off(p, "@@NS:meta\nuid=0\n"), SAMPLE]), lambda: engine.probe_host(fleet.hid))
    assert fleet.connects == 2 and fleet.host().status == "online" and fleet.host().last_probe_at
    assert not [n for n in fleet.notes if "unreachable" in n]
    fleet.serve(collector([lambda p: cut_off(p, "@@NS:meta\nuid=0\n")]), lambda: engine.probe_host(fleet.hid))
    assert fleet.connects == 4 and fleet.host().status == "offline"


def test_a_report_without_end_is_refused_once_and_visible(fleet, monkeypatch):
    monkeypatch.setattr(engine, "MAX_REPORT", 2_000_000)

    async def long(p):
        p.stdout.write("@@NS:meta\nuid=0\n")
        await endless(p)
    fleet.serve(collector([long]), lambda: engine.scan_host(fleet.hid))
    assert fleet.connects == 1 and [s[0] for s in fleet.scans()] == ["failed"]
    assert "sent more than 2 MB" in fleet.scans()[0][1]
    assert waits(fleet)  # the scheduler waits before it asks again
    fleet.serve(collector([long]), lambda: engine.probe_host(fleet.hid))
    assert fleet.connects == 2 and fleet.host().last_probe_at  # not read twice, and not due again at once
    assert fleet.host().status == "online" and "sent more than 2 MB" in fleet.host().status_detail  # the server does answer
    assert fleet.syncs == 1 and fleet.notes == []  # and it gets its firewall rules all the same


def test_a_collector_that_fails_does_not_stop_the_firewall_rules(fleet):
    async def fails(p):
        p.stderr.write("no such file")
        p.exit(127)
    fleet.serve(collector([fails]), lambda: engine.probe_host(fleet.hid))
    assert fleet.syncs == 1 and fleet.host().status == "offline" and "no such file" in fleet.host().status_detail
    assert len(fleet.notes) == 1


def with_lines(section, *lines):
    """The sample report with more lines in a section. Its logs stand before the section sshd."""
    text = SAMPLE if f"@@NS:{section}\n" in SAMPLE else SAMPLE.replace("@@NS:sshd\n", f"@@NS:{section}\n@@NS:sshd\n")
    return text.replace(f"@@NS:{section}\n", f"@@NS:{section}\n" + "\n".join(lines) + "\n")


CONTAINER = ["docker", "/web", *[""] * 18]
KEYS = [f"250 SHA256:{i:043d} {'a ' * 3900}(ED25519)" for i in range(150)]
RULES = [f"Anywhere                   DENY IN     192.0.2.{i % 256}/32{' ' * 14}# by Fail2Ban after 5 attempts against sshd" for i in range(20_000)]
# name -> (section, how the finding names it, report)
LONG_LISTS = {
    "one line": ("health", with_lines("health", "failed_units=" + "ab " * 600_000)),
    "endless line": ("health", with_lines("health", "x=" + "a" * 9_000_000)),
    "one container": ("containers", with_lines("containers", "ctr=" + "|".join([*CONTAINER[:10], "a;" * 600_000, *CONTAINER[11:]]))),
    "sockets": ("listening", with_lines("listening", *[f"tcp LISTEN 0 4096 192.0.2.7:{i % 65000}   0.0.0.0:*   users:((\"app\",pid={i},fd=3))" for i in range(60_000)])),
    "keys": ("ssh keys", with_lines("ssh_keys", *[f"alice|{k}" for k in KEYS], f"bob|256 SHA256:{'b' * 43} bob@laptop (ED25519)")),
    "rules": ("firewall", with_lines("firewall", "#ufw", "Status: active", "Default: deny (incoming), allow (outgoing), disabled (routed)", *RULES)),
}


@pytest.mark.parametrize("name", LONG_LISTS)
def test_a_long_list_is_cut_and_the_rest_of_the_report_counts(fleet, name):
    section, report = LONG_LISTS[name]

    def finding():
        with session_scope() as db:
            return [(f.status, f.evidence) for f in db.query(Finding).filter(Finding.host_id == fleet.hid, Finding.check_id == "INT-005")]
    fleet.serve(collector([SAMPLE]), lambda: engine.scan_host(fleet.hid))
    expected = fleet.scans()[0][2]
    assert expected > 20 and not finding() and fleet.host().status_detail == ""
    for way in ("ssh", "agent"):
        if way == "ssh":
            fleet.serve(collector([report]), lambda: engine.scan_host(fleet.hid))
        else:
            with session_scope() as db:
                db.get(Host, fleet.hid).options = {"access": {"mode": "agent", "tier": "monitor"}}
            asyncio.run(engine.scan_host(fleet.hid, trigger="agent", pushed=report))
        status, _, found = fleet.scans()[-1]
        assert status == "done" and abs(found - expected) <= 2
        assert fleet.host().status_detail == f"Very long lists: only the beginning and the end of {section} was read."
    assert finding() == [("warn", section)] * 2 and not [n for n in fleet.notes if "scanned" in n or "reachable" in n]


def test_what_stands_around_the_cut_is_read():
    facts, _ = engine._parse_report(LONG_LISTS["keys"][1])
    users = [k["user"] for k in facts["ssh_keys"]]
    assert users[0] == "alice" and "bob" in users and 100 < users.count("alice") < 150
    facts, _ = engine._parse_report(LONG_LISTS["rules"][1])
    sample = parse.parse_all(SAMPLE)[0]
    assert facts["firewall"]["active"] and facts["firewall"]["default_deny"] and set(sample["firewall"]["backends"]) <= set(facts["firewall"]["backends"])
    facts, _ = engine._parse_report(LONG_LISTS["one line"][1])  # only this line is missing
    assert {**facts["health"], "failed_units": None} == {**sample["health"], "failed_units": None}


def test_padding_and_comments_do_not_count():
    """A table of a few hundred kilobytes is complete, however many blanks or words it has."""
    for section, lines in (("firewall", RULES[:5300]), ("ssh_keys", [f"alice|250 SHA256:{i:043d} {' ' * 7800}(ED25519)" for i in range(70)]),
                           ("ssh_keys", [f"alice|{k}" for k in KEYS[:70]])):
        report = collected(with_lines(section, *lines))
        assert report.decode() == with_lines(section, *lines) and not report.cut


FULL = ("a line of a list " * 5 + "\n") * 20_000
TOO_MUCH = {"10 MB": SAMPLE.replace("@@NS:meta\n", "@@NS:meta\nuid=0\n", 1) + "".join(f"@@NS:list{i}\n{FULL}" for i in range(11)),
            "100 sections": SAMPLE + "".join(f"@@NS:list{i}\na line\n" for i in range(110))}


@pytest.mark.parametrize("limit", TOO_MUCH)
def test_a_report_with_too_much_of_everything_is_not_evaluated(fleet, monkeypatch, limit):
    monkeypatch.setattr(engine, "parse_all", None)
    report = TOO_MUCH[limit]
    fleet.serve(collector([report]), lambda: engine.scan_host(fleet.hid))
    assert fleet.scans()[0][0] == "failed" and f"more than {limit}" in fleet.scans()[0][1] and "not evaluated" in fleet.scans()[0][1]
    fleet.serve(collector([report]), lambda: engine.probe_host(fleet.hid))
    assert f"more than {limit}" in fleet.host().status_detail and fleet.connects == 2
    assert fleet.host().status == "online" and fleet.syncs == 1
    with session_scope() as db:
        h = db.get(Host, fleet.hid)
        h.options, h.status_detail = {"access": {"mode": "agent", "tier": "monitor"}}, ""
    asyncio.run(engine.scan_host(fleet.hid, trigger="agent", pushed=report))
    asyncio.run(engine.probe_host(fleet.hid, pushed=report))
    assert f"more than {limit}" in fleet.scans()[1][1] and f"more than {limit}" in fleet.host().status_detail
    assert fleet.host().status == "online" and fleet.notes == []
    with session_scope() as db:
        db.get(Host, fleet.hid).scan_fails = 3  # it was asked for one more
    for _ in range(2):
        asyncio.run(engine.scan_host(fleet.hid, trigger="agent", pushed=report))
    assert [n.split(" ", 1)[1] for n in fleet.notes] == ["could not be scanned"]  # told once, after the third


def test_a_report_ends_with_its_hundredth_section(fleet):
    asked = []

    async def headers(p):
        asked.append(1)
        i = 0
        while True:
            p.stdout.write("".join(f"@@NS:s{n}\n" for n in range(i, i + 5000)))
            i += 5000
            await p.stdout.drain()
    started = time.monotonic()
    fleet.serve(collector([lambda p: (p.stdout.write("@@NS:meta\nuid=0\n"), headers(p))[1]]), lambda: engine.probe_host(fleet.hid))
    assert time.monotonic() - started < 15 and asked == [1]  # read no further, and not asked for once more
    assert fleet.host().status == "online" and "more than 100 sections" in fleet.host().status_detail
    logs_last = SAMPLE.split("@@NS:sshd")[0]
    logs_last += "".join(f"@@NS:s{i}\na line\n" for i in range(99 - logs_last.count("@@NS:"))) + "@@NS:web_log\n" + access(1) + "\n@@NS:more\n"
    fleet.serve(collector([logs_last]), lambda: engine.probe_host(fleet.hid))
    assert "more than 100 sections" in fleet.host().status_detail and "logs" not in fleet.host().status_detail


# --------------------------------------------------------------------------- long logs


def collected(text, size=65536):
    """A report that arrived in pieces of this size."""
    data, report = text.encode(), parse.Report()
    for i in range(0, len(data), size):
        report.extend(data[i:i + size])
    return report


@pytest.mark.parametrize("tag", ["", "-0123456789abcdef"])
def test_a_report_arrives_unchanged_in_pieces_of_any_size(tag):
    text = with_lines("web_log", "@@NS-00000000:certs", "a line", "@@NS", "x" * 300).replace("@@NS:", f"@@NS{tag}:")
    for size in (1, 7, 100, 4096, len(text)):
        report = collected(text, size)
        assert report.decode() == text and not report.cut and not report.lists() and not report.note()
        assert list(dict.fromkeys(name for name, _ in report.parts[1:])) == list(parse.split_sections(text))


@pytest.mark.parametrize("line,header", [("@@NS:extra", True), ("@@NS:extra\r", True), ("@@NS:" + "x" * 40, True), ("@@NS:" + "x" * 41, False),
                                         ("@@NS:extra ", False), ("@@NS:extra\x0c", False), ("@@NS:extra\x85", False), ("@@NS:extra\r\r", False),
                                         ("@@NS:\u00e4rger", False), (" @@NS:extra", False), ("@@NS-0123456789abcdef:extra", False), ("@@NS:meta", False)])
def test_both_readers_know_the_same_headers(line, header):
    text = f"@@NS:meta\nuid=0\n@@NS:web_log\n{line}\na line\n@@NS:health\nnproc=2\n"
    report = collected(text)
    known = [name for name, _ in report.parts[1:]]
    assert known == list(parse.split_sections(report.decode())) and len(known) == 3 + header


def access(i, agent="Mozilla/5.0", ip="203.0.113.7"):
    return f'{ip} - - [{utcnow():%d/%b/%Y:%H:%M:%S} +0000] "GET /page-{i} HTTP/1.1" 200 1 "-" "{agent}"'


def test_of_a_long_log_the_newest_lines_are_kept(monkeypatch):
    monkeypatch.setattr(parse, "LOGS", {"ssh_log": 1, "web_log": 1, "app_log": 1})
    monkeypatch.setattr(parse, "LOG_LINES", 1500)
    rest = parse.split_sections(SAMPLE)
    for agent, kept in (("y" * 1000, range(860, 940)), ("short", range(1499, 1501))):
        lines = [access(i, agent) for i in range(20_000)]
        report = collected(with_lines("web_log", *lines), 5000)
        sections = parse.split_sections(report.decode())
        web = sections.pop("web_log")
        assert sections == rest and report.cut == ["web_log"] and "newest part of the web logs" in report.note()
        assert len(web) in kept and web == lines[-len(web):]
    assert max(len(part) for _, part in collected(with_lines("web_log", *["z" * 100_000] * 100)).parts) < 1_400_000


def test_the_files_of_a_log_share_its_size(monkeypatch):
    monkeypatch.setattr(parse, "LOGS", {"ssh_log": 1, "web_log": 1, "app_log": 1})
    small = [access(i, ip="203.0.113.9") for i in range(40)]
    long, more = [access(i, "y" * 5000) for i in range(400)], [access(i, "z" * 900) for i in range(700)]
    files = {"a-shop": small, "b-blog": long, "c-wiki": more, "d-empty": [], "e-shop": small}
    text = with_lines("web_log", *[line for name, lines in files.items() for line in (f"#file=/var/log/nginx/{name}.access.log", *lines)])
    for size in (900, 65536, len(text)):
        report = collected(text, size)
        web = parse.split_sections(report.decode())["web_log"]
        starts = [i for i, line in enumerate(web) if line.startswith("#file=")]
        assert [web[i] for i in starts] == [f"#file=/var/log/nginx/{name}.access.log" for name in files]  # every file is still there
        kept = [web[i + 1:j] for i, j in zip(starts, [*starts[1:], len(web)])]
        assert kept[0] == small and kept[3] == [] and kept[4][:40] == small
        assert kept[1] == long[-len(kept[1]):] and kept[2] == more[-len(kept[2]):]  # the newest lines of the long ones, as much of each
        assert 420_000 < sum(map(len, kept[1])) < 520_000 and 420_000 < sum(map(len, kept[2])) < 520_000
        assert report.cut == ["web_log"]
    monkeypatch.setattr(parse, "LOG_LINES", 300)
    web = parse.split_sections(collected(text).decode())["web_log"]
    assert 280 < len(web) <= 300 and set(small) <= set(web) and long[-90] in web and more[-90] in web


def test_a_log_of_very_many_files_stays_small(monkeypatch):
    monkeypatch.setattr(parse, "LOGS", {"ssh_log": 1, "web_log": 1, "app_log": 1})
    report = collected(with_lines("web_log", *[f"#file=/var/log/{i}\n{'x' * 300}" for i in range(20_000)], "#file=" + "y" * 3_000_000))
    assert len(report.parts) < 300 and sum(len(p) for _, p in report.parts) < 1_400_000 and report.cut == ["web_log"]
    assert list(parse.split_sections(report.decode())) == list(parse.split_sections(with_lines("web_log", "a line")))


def test_the_rest_of_a_line_whose_beginning_is_missing_is_no_line():
    end = "root|256 SHA256:" + "c" * 43 + " rest (ED25519)"
    report = collected(with_lines("ssh_keys", "alice|" + "a" * 2_000_000 + end, "bob|256 SHA256:" + "b" * 43 + " bob@laptop (ED25519)"))
    keys = parse.parse_all(report.decode())[0]["ssh_keys"]
    assert [k["user"] for k in keys if k["comment"] in ("rest", "bob@laptop")] == ["bob"] and report.lists() == ["ssh keys"]


def test_a_log_never_stops_the_evaluation_of_a_report(fleet, monkeypatch):
    monkeypatch.setattr(parse, "LOGS", {"ssh_log": 1, "web_log": 1, "app_log": 1})
    seen = access(1, ip="203.0.113.88").replace("/page-1 HTTP/1.1\" 200", "/.git/config HTTP/1.1\" 404")
    for lines, detail in (([access(1, "\x85" * 160_000)], ""), ([access(1, "\u2028" * 100_000)], ""), ([access(i, "\\xFF" * 5000) for i in range(300)], "newest part of the web logs")):
        with session_scope() as db:
            h = db.get(Host, fleet.hid)
            h.log_cursors, h.options = {}, {"access": dict(ACCESS)}
            db.query(ThreatEvent).filter(ThreatEvent.host_id == fleet.hid).delete()
        report = with_lines("web_log", *lines, seen)
        for way in ("ssh", "agent"):
            before = fleet.syncs
            if way == "ssh":
                fleet.serve(collector([report]), lambda: engine.probe_host(fleet.hid))
                fleet.serve(collector([report]), lambda: engine.scan_host(fleet.hid))
                assert fleet.syncs == before + 2
            else:
                with session_scope() as db:
                    db.get(Host, fleet.hid).options = {"access": {"mode": "agent", "tier": "monitor"}}
                asyncio.run(engine.probe_host(fleet.hid, pushed=report))
                asyncio.run(engine.scan_host(fleet.hid, trigger="agent", pushed=report))
            assert fleet.host().status == "online" and fleet.scans()[-1][0] == "done"
            assert detail in fleet.host().status_detail if detail else fleet.host().status_detail == ""
        with session_scope() as db:
            assert "203.0.113.88" in {e.ip for e in db.query(ThreatEvent).filter(ThreatEvent.host_id == fleet.hid)}
    assert not [n for n in fleet.notes if "reachable" in n or "answers" in n]


def test_a_probe_reads_what_stands_in_front_of_endless_logs(fleet, monkeypatch):
    monkeypatch.setattr(parse, "LOGS", {"ssh_log": 1, "web_log": 1, "app_log": 1})
    monkeypatch.setattr(engine, "MAX_REPORT", 6_000_000)

    async def long(p):
        p.stdout.write(SAMPLE[:SAMPLE.index("@@NS:sshd")] + "@@NS:web_log\n")
        while True:
            p.stdout.write((access(2) + "\n") * 1000)
            await p.stdout.drain()
    fleet.serve(collector([long]), lambda: engine.probe_host(fleet.hid))
    h = fleet.host()
    assert h.status == "online" and h.facts["disks_now"] and h.health_score is not None and fleet.syncs == 1
    assert h.status_detail == "Very long logs: only the newest part of the web logs was read. The logs could not be read to their end."
    fleet.serve(collector([long]), lambda: engine.scan_host(fleet.hid))  # a scan needs the rest of the report
    assert fleet.scans()[0][0] == "failed" and "sent more than 6 MB" in fleet.scans()[0][1] and fleet.host().status == "online"
    assert not [n for n in fleet.notes if "reachable" in n]


def caddy(path, ip, header):
    """A line of Caddy's log. Its server accepts headers of up to 1 MB."""
    return json.dumps({"level": "info", "ts": time.time(), "logger": "http.log.access.log0", "msg": "handled request",
                       "request": {"remote_ip": ip, "remote_port": "40000", "client_ip": ip, "proto": "HTTP/1.1", "method": "GET", "host": "192.0.2.77",
                                   "uri": path, "headers": {"User-Agent": ["curl/8"], "X-Text": [header]}},
                       "user_id": "", "duration": 0.001, "size": 0, "status": 404, "resp_headers": {"Server": ["Caddy"]}})


LONG = {"a long header": "a" * 270_000, "quotes": '"' * 500_000, "unreadable bytes": "\ufffd" * 1_000_000}


@pytest.mark.parametrize("header", LONG)
def test_requests_with_a_long_header_are_read(fleet, header):
    line = caddy("/.git/config", "203.0.113.90", LONG[header])
    assert len(line) > shield.LINE_MAX["json"]
    raw = parse.parse_all(with_lines("web_log", line))[1]
    assert line in raw["web_log"]
    fleet.serve(collector([with_lines("web_log", line)]), lambda: engine.probe_host(fleet.hid))

    def events(ip):
        with session_scope() as db:
            return [e.kind for e in db.query(ThreatEvent).filter(ThreatEvent.host_id == fleet.hid, ThreatEvent.ip == ip)]
    assert events("203.0.113.90") == ["web_exploit"]

    async def stream(p, cmd):
        for ip, text in (("203.0.113.91", LONG[header]), ("203.0.113.92", "short")):
            p.stdout.write("W " + caddy("/.git/config", ip, text) + "\n")
        await p.stdout.drain()
        await asyncio.sleep(30)
    w = realtime.Watcher(fleet.hid)

    async def watch():
        w.conn = await engine.open_host(fleet.hid)
        task = asyncio.create_task(w._stream())
        try:
            for _ in range(100):
                await asyncio.sleep(0.1)
                if events("203.0.113.92"):
                    break
        finally:
            task.cancel()
            await w.conn.close()
    fleet.serve(stream, watch)
    assert events("203.0.113.91") == events("203.0.113.92") == ["web_exploit"] and w.lines == 2


def test_a_long_answer_about_the_gate_is_refused(fleet):
    async def answer(p, cmd):
        p.stdout.write(GATE + "ab=1 " * 1_000_000)
        p.exit(0)
    fleet.serve(answer, lambda: engine.scan_host(fleet.hid))
    assert "sent more than 2 MB" in fleet.scans()[0][1] and engine.access_of(fleet.host())["mode"] == "gate"


def test_windows_reports_are_limited(fleet):
    with session_scope() as db:
        db.get(Host, fleet.hid).kind = "windows"

    async def values(p, cmd):
        await p.stdin.read()
        p.stdout.write('{"pending": [' + "{}," * 400_000 + "{}]}")
        p.exit(0)

    async def size(p, cmd):
        await p.stdin.read()
        p.stdout.write('{"hostname": "' + "a" * 5_000_000 + '"}')
        p.exit(0)
    for answer, limit in ((values, "500,000 values"), (size, "4 MB")):
        fleet.serve(answer, lambda: engine.scan_host(fleet.hid))
        assert f"sent more than {limit}" in fleet.scans()[-1][1]
        assert fleet.host().status == "error" and limit in fleet.host().status_detail and waits(fleet)
    assert [n.split(" ", 1)[1] for n in fleet.notes] == ["could not be scanned"]  # it does answer, and this is told once


def test_a_probe_is_noted_before_its_report_is_evaluated(fleet, monkeypatch):
    def ends(report):
        assert fleet.host().last_probe_at is not None
        raise KeyboardInterrupt
    monkeypatch.setattr(engine, "parse_all", ends)
    with pytest.raises(KeyboardInterrupt):
        fleet.serve(collector([SAMPLE]), lambda: engine.probe_host(fleet.hid))


# --------------------------------------------------------------------------- firewall changes


def shield_server(sync=None, confirm=None):
    async def answer(p, cmd):
        if cmd.endswith(" shield-sync"):
            await p.stdin.read()
            if sync:
                return await sync(p)
            p.stdout.write("NOVASHIELD: shield loaded - confirm token=abc123 within 90s\n")
        elif " shield-confirm " in cmd:
            if confirm:
                return await confirm(p)
            p.stdout.write("NOVASHIELD: shield confirmed\n")
        p.exit(0)
    return answer


def sync(fleet, force=False):
    async def go():
        async with await engine.open_host(fleet.hid) as c:
            return await engine.sync_shield(c, fleet.hid, force=force)
    return go


def test_rules_count_as_active_only_when_the_server_said_so(fleet):
    with session_scope() as db:
        db.get(Host, fleet.hid).shield_enabled = True

    async def broken(p):
        await cut_off(p, "")
    assert fleet.serve(shield_server(confirm=broken), sync(fleet)) == "rolled back"
    h = fleet.host()
    assert h.shield_status.startswith("error: rolled back") and "Shield change" in fleet.notes[-1]
    assert fleet.serve(shield_server(sync=broken), sync(fleet)) == "error"
    assert "connection was lost" in fleet.host().shield_status
    assert fleet.serve(shield_server(), sync(fleet)) == "synced"
    assert fleet.host().shield_status == "active" and fleet.host().shield_hash
    assert fleet.serve(shield_server(), sync(fleet)) == "unchanged"

    async def refused(p):
        p.stdout.write("nft: could not process rule\n")
        p.exit(1)
    for problem, words in ((broken, "connection was lost"), (refused, "could not process rule")):  # the rules stay the same
        assert fleet.serve(shield_server(sync=problem), sync(fleet, force=True)) == "error"
        assert words in fleet.host().shield_status
        assert fleet.serve(shield_server(), sync(fleet)) == "synced" and fleet.host().shield_status == "active"


# --------------------------------------------------------------------------- jobs, live stream, connection test


def test_a_long_job_keeps_the_end_of_its_output(fleet, monkeypatch):
    monkeypatch.setattr(runner, "notify", lambda *a, **k: None)
    monkeypatch.setattr(runner, "KEEP_OUTPUT", 300_000, raising=False)

    async def answer(p, cmd):
        await p.stdin.read()
        for _ in range(100):
            p.stdout.write("y" * 20_000 + "\n")
            await p.stdout.drain()
        p.stdout.write("all done\n")
        p.exit(0)
    with session_scope() as db:
        j = Job(host_id=fleet.hid, playbook="kill_process", params={"pid": 4242}, status="queued", triggered_by="test")
        db.add(j)
        db.flush()
        jid = j.id
    fleet.serve(answer, lambda: runner.run_job(jid))
    with session_scope() as db:
        j = db.get(Job, jid)
        assert j.status == "success" and j.output.endswith("all done\n") and len(j.output) < 201_000
        assert j.output.startswith("[novashield] long output")


def test_connection_test_reports_a_broken_connection(fleet):
    res = fleet.serve(collector([lambda p: cut_off(p, "")]), lambda: engine.test_connection(fleet.hid))
    assert res["ok"] is False and "connection was lost" in res["error"]


def test_results_need_an_exit_status():
    assert engine._complete(RunResult(0, "report", "", 0.1)) == "report"
    with pytest.raises(SSHError):
        engine._complete(RunResult(255, "report", "", 0.1))
    assert gate.parse_version(GATE)["forced"]
