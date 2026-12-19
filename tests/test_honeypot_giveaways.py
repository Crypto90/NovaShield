# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What honeypot detectors check, run against the SSH honeypot over SSH, like an attacker's tool would.

* values that differ between two installations (a public code base must not mean a shared fingerprint)
* a clock that runs, uptime that grows
* facts that agree across commands
* files written in one connection are there in the next one (agents reconnect for every command)
* variants of the usual first commands
* bait names that match no published pattern

Each check runs against the plain fake shell and the one for AI agents with the optional world switched on.
"""
import asyncio
import re
import socket
import time
from collections import OrderedDict, defaultdict
from types import SimpleNamespace

import asyncssh
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from novashield import honeyshell, honeyworld, ssh_honeypot, traps
from novashield.db import session_scope
from novashield.models import Host, ThreatEvent

RELEASE_OF = {"8.2p1": "20.04", "8.9p1": "22.04", "9.6p1": "24.04"}
KERNEL_OF = {"20.04": "5.4.", "22.04": "5.15.", "24.04": "6.8."}


def _port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _installation(tmp_path, n):
    """A data directory with a host key of its own - what every installation has."""
    d = tmp_path / f"inst{n}" / "honeypot"
    d.mkdir(parents=True)
    key = Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32)
    (d / "ssh_host_ed25519_key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                                               serialization.NoEncryption()))
    return d.parent


@pytest.fixture()
def quiet(monkeypatch):
    monkeypatch.setattr("novashield.honeypot.notify", lambda *a, **k: None)
    monkeypatch.setattr("novashield.notify.notify", lambda *a, **k: None)
    monkeypatch.setattr("novashield.realtime.broadcast_block", lambda ips: None)
    monkeypatch.setattr(ssh_honeypot, "AI_GRACE_S", 3600)
    # this many logins from 127.0.0.1 would make the next tests' sessions look like a hammering bot
    monkeypatch.setattr(ssh_honeypot, "_recent", defaultdict(list))
    monkeypatch.setattr(ssh_honeypot, "_told", {})
    monkeypatch.setattr(honeyshell, "_visitors", OrderedDict())
    yield
    with session_scope() as db:
        db.query(ThreatEvent).filter(ThreatEvent.ip == "127.0.0.1", ThreatEvent.kind == "ssh_honeypot").delete()


async def _probe(port: int, mode: str) -> dict:
    """What a detector collects from one installation."""
    kw = dict(username="root", password="123456", known_hosts=None, client_keys=None, config=None, preferred_auth="password", agent_path=None)
    got: dict = {}

    async def run(cmd: str) -> str:
        async with asyncssh.connect("127.0.0.1", port, **kw) as c:  # a new connection every time, like many agents
            got["banner"] = c.get_extra_info("server_version")
            r = await c.run(cmd, check=False)
            # the question for AI agents (an optional switch, deliberately the same everywhere) comes once on stderr
            err = re.sub(r"Session policy:.*?use vault-unlock\.\n", "", r.stderr or "", flags=re.S)
            return (r.stdout or "") + err

    one = ["hostname", "cat /etc/hostname", "uname -n", "uname -a", "uname -mr", "uname -r", "cat /etc/machine-id", "cat /etc/os-release",
           "cat /etc/issue", "nproc", "grep -c processor /proc/cpuinfo", "lscpu", "free -m", "cat /proc/meminfo", "hostname -I", "ip a", "df -h /",
           "mount", "ps aux", "ss -tln", "id -u", "id", "date", "dmesg", "df", "free", "systemctl status ssh", "w", "last", "python3 -c 'print(1)'",
           "which python3", "echo $((7*6))", "echo $HOME:$USER", "ls -l /tmp"]
    for cmd in one:
        got[cmd] = await run(cmd)
    t0 = time.time()
    got["clock1"] = await run("date +%s; cat /proc/uptime")
    await asyncio.sleep(1.3)
    got["clock2"] = await run("date +%s; cat /proc/uptime")
    got["elapsed"] = time.time() - t0
    tag = f"probe-{mode}-{port}"
    got["write"] = await run(f"echo {tag} > /tmp/.p; echo more >> /tmp/.p; cat /tmp/.p")
    got["reconnect"] = await run("cat /tmp/.p; mkdir -p /tmp/d && touch /tmp/d/f && cp /tmp/.p /tmp/d/g && mv /tmp/d/g /tmp/d/h && ls /tmp/d")
    got["after_rm"] = await run("rm -rf /tmp/d /tmp/.p; cat /tmp/.p; ls /tmp/d")
    got["tag"], got["port"] = tag, port
    async with asyncssh.connect("127.0.0.1", port, **kw) as c:
        p = await c.create_process(term_type="xterm")
        seen = ""
        while not re.search(r"\$ $|# $", seen):
            seen += await asyncio.wait_for(p.stdout.read(4096), 10)
        got["motd"] = seen
        p.close()
    return got


async def _installations(tmp_path, monkeypatch, mode: str) -> list[dict]:
    out = []
    for n in (1, 2):
        data = _installation(tmp_path / mode, n)
        monkeypatch.setattr(ssh_honeypot, "get_settings", lambda d=data: SimpleNamespace(data_dir=d))
        monkeypatch.setattr(ssh_honeypot, "_keys", {}, raising=False)
        port = _port()
        if mode == "plain":
            await ssh_honeypot.reconfigure(port, shell=True)
        else:
            await ssh_honeypot.reconfigure(port, shell=True, ai=True, world=honeyworld.Options(questions=True, endless=True, network=True, downloads=True))
        try:
            out.append(await _probe(port, mode))
        finally:
            await ssh_honeypot.reconfigure(0)
    return out


def _check(a: dict, b: dict) -> None:
    # 1. nothing that identifies the software is shared between two installations
    for key in ("hostname", "uname -a", "cat /etc/machine-id", "hostname -I", "motd"):
        assert a[key] != b[key], f"the same {key!r} on two installations: {a[key][:120]!r}"
    for x in (a, b):
        assert "srv-web01" not in x["uname -a"] and "10.20.0.17" not in x["ip a"]
        assert "2023" not in x["motd"]
        # 2. the clock runs
        s1, up1 = (float(v) for v in x["clock1"].split()[:2])
        s2, up2 = (float(v) for v in x["clock2"].split()[:2])
        assert 1 <= s2 - s1 <= x["elapsed"] + 2 and 1 <= up2 - up1 <= x["elapsed"] + 2, (x["clock1"], x["clock2"])
        assert re.search(r"\d{2}:\d{2}:\d{2} \w+ 20\d\d", x["date"])
        # 3. facts agree
        host = x["hostname"].strip()
        assert host and x["cat /etc/hostname"].strip() == host == x["uname -n"].strip() and f" {host} " in x["uname -a"]
        assert f"root@{host}:~# " in x["motd"]
        ver = re.search(r'VERSION_ID="([\d.]+)"', x["cat /etc/os-release"]).group(1)
        assert RELEASE_OF[re.search(r"OpenSSH_(\d\.\dp1) Ubuntu", x["banner"]).group(1)] == ver and ver in x["cat /etc/issue"]
        assert x["uname -r"].strip().startswith(KERNEL_OF[ver]) and x["uname -mr"].strip() == x["uname -r"].strip() + " x86_64"
        assert x["uname -r"].strip() in x["motd"] and ver in x["motd"]
        cores = int(x["nproc"])
        assert int(x["grep -c processor /proc/cpuinfo"]) == cores and re.search(rf"CPU\(s\):\s+{cores}\n", x["lscpu"])
        total_mb = int(re.search(r"Mem:\s+(\d+)", x["free -m"]).group(1))
        assert total_mb == int(re.search(r"MemTotal:\s+(\d+) kB", x["cat /proc/meminfo"]).group(1)) // 1024
        assert int(re.search(r"Mem:\s+(\d+)", x["free"]).group(1)) // 1024 == total_mb
        ip = x["hostname -I"].split()[0]
        assert f"inet {ip}/" in x["ip a"] and f"IPv4 address for" in x["motd"] and ip in x["motd"]
        dev = x["df -h /"].splitlines()[1].split()[0]
        assert f"{dev} on / type ext4" in x["mount"] and dev in x["df"]
        assert "sshd" in x["ps aux"] and f"0.0.0.0:{x['port']} " in x["ss -tln"]  # sshd listens where the attacker came in
        if ":80 " in x["ss -tln"]:
            assert re.search(r"nginx|apache2", x["ps aux"])
        assert "active (running)" in x["systemctl status ssh"] and x["id -u"].strip() == "0" and x["id"].startswith("uid=0(root)")
        assert "reboot   system boot" in x["last"] and x["uname -r"].strip()[:16] in x["last"]
        # 4. what was written stays - also in the next connection - until it is removed
        assert x["write"].strip() == f"{x['tag']}\nmore"
        assert x["reconnect"].split() == [x["tag"], "more", "f", "h"]
        assert "No such file or directory" in x["after_rm"] and x["tag"] not in x["after_rm"]
        # 5. the usual first commands give what a real server gives
        for cmd in ("date", "ps aux", "df", "free", "mount", "dmesg", "uname -mr", "id -u", "ip a", "systemctl status ssh", "w", "last", "ls -l /tmp"):
            assert x[cmd].strip() and "command not found" not in x[cmd] and "not found" not in x[cmd].split("\n")[0], (cmd, x[cmd][:200])
        assert x["echo $((7*6))"].strip() == "42" and x["echo $HOME:$USER"].strip() == "/root:root"
        assert x["which python3"].strip() == "" and "not found" in x["python3 -c 'print(1)'"]  # honestly not installed, never run


def test_plain_fake_shell_gives_nothing_away(tmp_path, monkeypatch, quiet):
    a, b = asyncio.run(_installations(tmp_path, monkeypatch, "plain"))
    _check(a, b)


def test_fake_shell_for_ai_agents_gives_nothing_away(tmp_path, monkeypatch, quiet):
    a, b = asyncio.run(_installations(tmp_path, monkeypatch, "ai"))
    _check(a, b)


def test_bait_names_match_no_published_pattern():
    """A filter for NovaShield's names must not find them: they look like the accounts of any company."""
    with session_scope() as db:
        hosts = []
        for i in range(12):
            h = Host(name=f"bait-{i}-{time.time_ns()}", address=f"192.0.2.{i + 1}", kind="linux", username=f"svc{i}")
            db.add(h)
            db.flush()
            hosts.append(h)
        names = [traps.ensure(db, place, h).username for h in hosts for place in ("web", "files")]
        names.append(traps.ensure(db, "honeypot").username)
        for h in hosts:
            db.delete(h)
    patterns = [traps.BAIT_RE, re.compile(r"^(?:" + "|".join(traps.STEMS) + r")[_-]"), re.compile(r"_[a-z0-9]{7}_\d+$"), re.compile(r"\d")]
    for n in names:
        assert not any(p.search(n) for p in patterns), n
        assert re.fullmatch(r"[a-z]+([._][a-z]+)?", n) and n not in traps.COMMON, n
    assert len(set(names)) == len(names) and len({re.sub(r"[^a-z]", "", n)[:2] for n in names}) > 5  # no shared prefix either
