# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Honeypot sensors: a server's sshd passes attackers on to NovaShield's honeypot (sensors.py)."""
import asyncio
import getpass
import os
import shutil
import socket
import subprocess
import time

import asyncssh
import pytest

from novashield import honeypot, realtime, sensors, ssh_honeypot
from novashield.db import session_scope
from novashield.models import HoneypotSession, Host, ThreatEvent
from novashield.remediation import playbooks as pbs
from novashield.scanner import checks, parse
from phone_helpers import phone  # noqa: F401
from ports import free_port
from scan_helpers import change
from test_scan_news import lab  # noqa: F401

INFO = {"ssh_ports": [22], "sensor": {"key": "ssh-ed25519 " + "A" * 68 + " novashield-honeypot-sensor", "user": "novashield",
                                      "from": "198.51.100.250"}}


def test_ports_are_checked():
    assert sensors.ports({"ssh_port": 2222, "tcp_ports": "5900, 2323 2323"}) == (2222, [2323, 5900])
    assert sensors.ports({"ssh_port": 0, "tcp_ports": "8080"}) == (0, [8080])
    for bad, msg in [({"ssh_port": 22}, "1024"), ({"ssh_port": 2222, "tcp_ports": "80"}, "1024"), ({"ssh_port": 0}, "at least"),
                     ({"ssh_port": 2222, "tcp_ports": "2222"}, "twice"), ({"ssh_port": "x"}, "numbers"),
                     ({"ssh_port": 0, "tcp_ports": ",".join(str(3000 + i) for i in range(9))}, "at most")]:
        with pytest.raises(ValueError, match=msg):
            sensors.ports(bad)
    with pytest.raises(ValueError, match="real SSH"):
        sensors.ports({"ssh_port": 2222}, [22, 2222])


def test_the_key_can_only_listen():
    line = pbs.sensor_key_line(INFO["sensor"]["key"], [2222, 5900], "198.51.100.250")
    assert line.startswith('restrict,port-forwarding,permitlisten="*:2222",permitlisten="*:5900",command="/bin/false",from="198.51.100.250" ssh-ed25519 ')
    d = pbs.sensor_dropin("novashield", [2222, 5900])
    assert "Match User novashield" in d and "AllowTcpForwarding remote" in d and "PermitListen *:2222 *:5900" in d
    s = pbs.render(pbs.get("honeypot_sensor"), INFO, {"ssh_port": 2222, "tcp_ports": "5900"}, "t1")
    assert "$SSHD -t" in s and "restore" in s and "sshd_config.d" in s
    r = pbs.render(pbs.get("honeypot_sensor"), INFO, {"action": "remove"}, "t1")
    assert "rm -f $DROP" in r and "close_ports" in r
    for bad_info, msg in [({**INFO["sensor"], "user": "root"}, "own account"), ({**INFO["sensor"], "user": "x;y"}, "own account"),
                          ({**INFO["sensor"], "key": "ssh-rsa AAAA evil"}, "bad sensor key")]:
        with pytest.raises(pbs.PlaybookError, match=msg):
            pbs.render(pbs.get("honeypot_sensor"), {**INFO, "sensor": bad_info}, {"ssh_port": 2222}, "t1")
    with pytest.raises(pbs.PlaybookError, match="sensor key"):
        pbs.render(pbs.get("honeypot_sensor"), {"ssh_ports": [22]}, {"ssh_port": 2222}, "t1")
    for script in (s, r):
        subprocess.run(["sh", "-n"], input=script, text=True, check=True)


def test_sensor_key_is_made_once_and_stays_secret():
    with session_scope() as db:
        priv, pub = sensors.key(db)
        again = sensors.key(db)
        from novashield.models import Setting

        stored = db.get(Setting, sensors.KEY_SETTING).value
    assert (priv, pub) == again and pub.startswith("ssh-ed25519 ") and pub.endswith(" novashield-honeypot-sensor")
    assert "PRIVATE KEY" in priv and "PRIVATE KEY" not in str(stored)  # encrypted at rest


# --------------------------------------------------------------------------- through a real sshd


def _sshd():
    for p in ("/usr/sbin/sshd", "/usr/local/sbin/sshd"):
        if os.path.exists(p):
            return p
    return None


@pytest.fixture()
def sshd(tmp_path, monkeypatch):
    """A real sshd run by this user: it accepts only the sensor key, for the sensor's ports."""
    exe = _sshd()
    if not exe:
        pytest.skip("no sshd")
    user = getpass.getuser()
    port, ssh_p, tcp_p, other = free_port(), free_port(), free_port(), free_port()
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(tmp_path / "hostkey")], check=True)
    with session_scope() as db:
        _, pub = sensors.key(db)
    (tmp_path / "conf.d").mkdir()
    (tmp_path / "conf.d" / "50-novashield-sensor.conf").write_text(pbs.sensor_dropin(user, [ssh_p, tcp_p]))
    (tmp_path / "keys").write_text(pbs.sensor_key_line(pub, [ssh_p, tcp_p]) + "\n")
    (tmp_path / "sshd_config").write_text(f"Include {tmp_path}/conf.d/*.conf\nPort {port}\nListenAddress 127.0.0.1\n"
                                          f"HostKey {tmp_path}/hostkey\nPidFile {tmp_path}/sshd.pid\nAuthorizedKeysFile {tmp_path}/keys\n"
                                          "StrictModes no\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"
                                          "AllowTcpForwarding no\nGatewayPorts no\n")
    t = subprocess.run([exe, "-t", "-f", str(tmp_path / "sshd_config")], capture_output=True, text=True)
    if t.returncode != 0:
        pytest.skip("sshd refuses to run here: " + t.stderr[-200:])
    proc = subprocess.Popen([exe, "-D", "-e", "-f", str(tmp_path / "sshd_config")], stderr=open(tmp_path / "sshd.log", "w"),
                            start_new_session=True)
    for _ in range(50):
        try:
            with socket.create_connection(("127.0.0.1", port), 0.2):
                break
        except OSError:
            time.sleep(0.1)
    with session_scope() as db:
        h = Host(name=f"sensor-{time.time_ns()}", address="127.0.0.1", port=port, username=user, kind="linux",
                 host_key=" ".join((tmp_path / "hostkey.pub").read_text().split()[:2]),  # pinned, as NovaShield stores it
                 options={"honeypot_sensor": {"ssh": ssh_p, "tcp": [tcp_p]}})
        db.add(h)
        db.flush()
        hid = h.id
    monkeypatch.setattr(realtime, "broadcast_block", lambda ips: None)
    monkeypatch.setattr(honeypot, "notify", lambda *a, **k: None)
    yield SimpleNs(hid=hid, port=port, ssh_p=ssh_p, tcp_p=tcp_p, other=other, user=user, log=tmp_path / "sshd.log")
    proc.terminate()
    proc.wait(10)
    with session_scope() as db:
        db.query(ThreatEvent).filter(ThreatEvent.host_id == hid).delete()
        db.query(HoneypotSession).filter(HoneypotSession.port.in_([ssh_p, tcp_p])).delete()
        db.delete(db.get(Host, hid))


class SimpleNs:
    def __init__(self, **kw):
        self.__dict__.update(kw)


def _open(*ports, by="sshd"):
    return parse.parse_listening([f'tcp LISTEN 0 128 {a}:{p} {a}:* users:(("{by}",pid=812,fd=9))' for p in ports for a in ("0.0.0.0", "[::]")])


def test_the_ports_of_the_sensor_are_no_news(lab):  # noqa: F811
    """What NovaShield lets sshd open there is no dangerous service. Another program on such a port is, and any other port."""
    decoys = "NovaShield's own decoys (honeypot sensor): "
    lab.facts["firewall"] = {"active": False}
    lab.facts["listening"], lab.external = _open(22), {"open_ports": [22], "expected_ports": [22]}
    lab.scan()
    change(lab.id, options={"honeypot_sensor": {"ssh": 2222, "tcp": [2375, 5900], "at": "2026-12-01T00:00:00Z"}})
    lab.facts["listening"], lab.external["open_ports"] = _open(22, 2222, 2375, 5900), [22, 2222, 2375, 5900]
    lab.facts["internet_view"] = [{"ip": "192.0.2.10", "ports": [22, 5900]}]
    assert lab.scan() == []
    for check, left_out in (("EXP-001", "2375/tcp, 5900/tcp"), ("NET-003", "2375/tcp, 5900/tcp"), ("EXP-007", "2222/tcp, 2375/tcp, 5900/tcp"), ("CHG-003", "2222/tcp, 2375/tcp, 5900/tcp")):
        f = lab.finding(check)
        assert (f.status, f.evidence) == ("pass", decoys + left_out), check
    assert lab.finding("NET-004").status == "pass" and lab.finding("EXP-101").status == "info" and lab.finding("EXP-101").evidence.endswith(decoys + "5900/tcp")
    assert lab.scan() == [] and lab.finding("CHG-003").evidence == ""
    # the sensor is off, and a program of the server has one of its ports
    lab.facts["listening"], lab.external["open_ports"] = [*_open(22, 2222, 2375), *_open(5900, by="Xvnc"), *_open(6379, by="redis-server")], [22, 2222, 2375, 5900, 6379]
    assert {n.event for n in lab.scan()} == {"finding", "change"}
    assert lab.finding("EXP-001").items == ["5900/tcp VNC", "6379/tcp Redis"] and lab.finding("EXP-001").evidence.endswith(decoys + "2375/tcp")
    assert lab.finding("CHG-003").items == ["tcp/5900 (Xvnc)", "tcp/6379 (redis-server)"] and lab.finding("NET-003").items == ["Redis tcp/6379", "VNC tcp/5900"]
    change(lab.id, options={})  # no sensor any more
    lab.facts["listening"] = _open(22, 2375)
    lab.scan()
    assert "2375/tcp Docker" in " ".join(lab.finding("EXP-001").items) and lab.finding("NET-004").status == "fail"


def test_a_port_of_the_servers_own_sshd_is_no_decoy():
    facts = {"listening": _open(2222, 5900), "sshd": {"config": {"port": ["22", "2222"]}}}
    ctx = checks.Context(kind="linux", facts=facts, sensor_ports={2222, 5900})
    assert checks._decoys(ctx) == {5900} and checks._decoys(checks.Context(kind="linux", facts=facts)) == set()


def test_attackers_on_the_sensor_reach_the_honeypot(sshd):
    async def scenario():
        await ssh_honeypot.reconfigure(0, shell=True, ai=False)
        s = sensors.Sensor(sshd.hid)
        s.start()
        try:
            for _ in range(100):
                if s.status["state"] in ("listening", "error"):
                    break
                await asyncio.sleep(0.1)
            assert s.status["state"] == "listening", (s.status, sshd.log.read_text()[-600:])
            if shutil.which("ss"):  # how the scan tells these ports from others (OpenSSH 9.8 and newer: sshd-session)
                here = parse.parse_listening(subprocess.run(["ss", "-H", "-tlnp"], capture_output=True, text=True, timeout=30).stdout.splitlines())
                ctx = checks.Context(kind="linux", facts={"listening": here}, sensor_ports={sshd.ssh_p, sshd.tcp_p})
                assert all(l["process"].startswith("sshd") for l in here if l["port"] in ctx.sensor_ports) and checks._decoys(ctx) == ctx.sensor_ports
            # an attacker logs in to the sensor's SSH honeypot port and runs a command in the fake shell
            async with asyncssh.connect("127.0.0.1", sshd.ssh_p, username="root", password="123456", known_hosts=None, client_keys=None,
                                        config=None, agent_path=None, preferred_auth="password") as c:
                me = ssh_honeypot.identity(sshd.hid)  # a machine of its own, not the one of NovaShield's own port
                assert c.get_extra_info("server_version") == "SSH-2.0-" + me.ssh_version and me.seed != ssh_honeypot.identity().seed
                r = await c.run("uname -a", check=False)
                assert f"Linux {me.hostname} " in r.stdout
            # a scanner touches a decoy port of the sensor
            rd, wr = await asyncio.open_connection("127.0.0.1", sshd.tcp_p)
            wr.write(b"GET / HTTP/1.0\r\n\r\n")
            await wr.drain()
            await asyncio.wait_for(rd.read(), 10)
            wr.close()
            await asyncio.sleep(0.5)
            assert s.status["connections"] >= 2
        finally:
            s.stop()
            await ssh_honeypot.reconfigure(0)

    asyncio.run(scenario())
    with session_scope() as db:
        sess = db.query(HoneypotSession).filter(HoneypotSession.port == sshd.ssh_p).one()
        assert sess.ip == "127.0.0.1" and sess.logged_in and sess.commands == ["uname -a"]
        kinds = {e.kind for e in db.query(ThreatEvent).filter(ThreatEvent.host_id == sshd.hid)}
        assert kinds == {"ssh_honeypot", "honeypot"}  # both counted for the sensor server


def test_the_sensor_key_can_do_nothing_else(sshd):
    async def scenario():
        with session_scope() as db:
            priv, _ = sensors.key(db)
        k = asyncssh.import_private_key(priv)
        async with asyncssh.connect("127.0.0.1", sshd.port, username=sshd.user, client_keys=[k], known_hosts=None, config=None,
                                    agent_path=None) as c:
            r = await asyncio.wait_for(c.run("id", check=False), 15)
            assert "uid=" not in (r.stdout or "")  # the forced command ran, not "id"
            with pytest.raises((asyncssh.ChannelListenError, asyncssh.Error)):
                await c.forward_remote_port("", sshd.other, "127.0.0.1", 9)  # any other port is refused
            with pytest.raises((asyncssh.ChannelOpenError, asyncssh.Error, OSError)):
                await c.open_connection("127.0.0.1", sshd.port)  # no local forwarding either

    asyncio.run(scenario())
