# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What the SSH honeypot offers when a connection starts: the algorithms of the OpenSSH its invented machine runs, in sshd's order
(ssh_honeypot._openssh, honeysys.SSHD_OFFERS).

REAL is what the sshd of Ubuntu's own packages sends - openssh-server 1:8.2p1-4ubuntu0.13 (20.04), 1:8.9p1-3ubuntu0.18 (22.04) and
1:9.6p1-3ubuntu13.20 (24.04), each with its default configuration and an RSA, an ECDSA and an Ed25519 host key. The oldest patch
levels a machine of the honeypot ever ran (0.11, 0.10, 13.5) send the same. `ssh -vv` against an Ubuntu server shows the lists as
"peer server KEXINIT proposal"; the extension markers at the end of the first one are not algorithms.
"""
import asyncio
import copy
import logging
import re
import socket
from types import SimpleNamespace

import asyncssh
import pytest
from cryptography.hazmat.primitives.serialization import load_ssh_public_key

from novashield import honeysys, ssh_honeypot
from test_ssh_honeypot_sessions import KW, pot, run  # noqa: F401  (the fixture)

FOCAL, JAMMY, NOBLE = "OpenSSH_8.2p1 Ubuntu-4ubuntu0.13", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.18", "OpenSSH_9.6p1 Ubuntu-3ubuntu13.20"
_KEX = ("curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,{}"
        "diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256")
_REST = {"cipher": "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com",
         "mac": "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,"
                "hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1",
         "compression": "none,zlib@openssh.com"}
REAL = {
    FOCAL: {"kex": _KEX.format(""), "host_key": "rsa-sha2-512,rsa-sha2-256,ssh-rsa,ecdsa-sha2-nistp256,ssh-ed25519", **_REST},
    JAMMY: {"kex": _KEX.format("sntrup761x25519-sha512@openssh.com,"), "host_key": "rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519", **_REST},
    NOBLE: {"kex": "sntrup761x25519-sha512@openssh.com," + _KEX.format(""), "host_key": "rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519",
            **_REST},
}
REAL = {version: {what: names.split(",") for what, names in lists.items()} for version, lists in REAL.items()}
# asyncssh does these only with a library of the machine it runs on: UMAC with libnettle, sntrup761 with liboqs
NEEDS_A_LIBRARY = {"umac-64-etm@openssh.com", "umac-128-etm@openssh.com", "umac-64@openssh.com", "umac-128@openssh.com",
                   "sntrup761x25519-sha512@openssh.com"}
MARKERS = {"ext-info-s", "kex-strict-s-v00@openssh.com"}
LISTS = ("kex", "host_key", "cipher", "cipher", "mac", "mac", "compression", "compression", "languages", "languages")


@pytest.fixture()
def machine(monkeypatch):
    """The invented machine runs the OpenSSH a test names: machine(version), or machine({sensor: version}) for sensor servers of their own."""
    real = ssh_honeypot.identity
    monkeypatch.setitem(ssh_honeypot._state, "plain", False)

    def runs(versions):
        def identity(sensor=None):
            ident = copy.copy(real(sensor))  # the machine itself stays what it is for the other tests
            ident.ssh_version = versions if isinstance(versions, str) else versions[sensor]
            return ident
        monkeypatch.setattr(ssh_honeypot, "identity", identity)
    return runs


async def read_offer(reader, writer) -> dict:
    """The line a server greets with and the lists of the packet after it (KEXINIT, RFC 4253 7.1) - both directions say the same."""
    version = (await reader.readline()).decode().strip()
    writer.write(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.14\r\n")
    size = int.from_bytes(await reader.readexactly(4), "big")
    packet = await reader.readexactly(size)
    payload = packet[1:size - packet[0]]
    assert payload[0] == 20, payload[0]
    at, got = 17, {"version": version}
    for what in LISTS:
        n = int.from_bytes(payload[at:at + 4], "big")
        names = payload[at + 4:at + 4 + n].decode().split(",") if n else []
        assert got.setdefault(what, names) == names, what
        at += 4 + n
    assert payload[at:] == bytes(5) and not got.pop("languages")  # no guessed packet follows
    algs = [a for a in got["kex"] if a not in MARKERS]
    assert got["kex"][:len(algs)] == algs  # the markers come last
    return {**got, "kex": algs}


async def offer(port: int) -> dict:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        return await asyncio.wait_for(read_offer(reader, writer), 10)
    finally:
        writer.close()


async def own_offer() -> dict:
    """What asyncssh offers by itself with the honeypot's host keys."""
    server = await asyncssh.create_server(asyncssh.SSHServer, "127.0.0.1", 0, server_host_keys=ssh_honeypot._host_keys())
    try:
        return await offer(server.sockets[0].getsockname()[1])
    finally:
        server.close()


def expected(version: str, can: dict | None = None) -> dict:
    """The real lists without what this asyncssh cannot do - and that may only be what needs a library."""
    can = can or ssh_honeypot._can()
    out = {"version": f"SSH-2.0-{version}"}
    for what, names in REAL[version].items():
        missing = set() if what == "host_key" else set(names) - can[what]
        assert missing <= NEEDS_A_LIBRARY, (what, missing)
        out[what] = [a for a in names if a not in missing]
    return out


def kinds(keys: list) -> list:
    """The host keys' kinds in the order they are kept in, with the size of an RSA key."""
    return [(k.get_algorithm(), load_ssh_public_key(k.export_public_key()).key_size) if k.get_algorithm() == "ssh-rsa" else k.get_algorithm() for k in keys]


def test_the_recorded_lists_are_those_of_the_real_sshd():
    for version, lists in REAL.items():
        assert {what: list(names) for what, names in honeysys.sshd_offers(version).items()} == lists, version


def test_every_openssh_a_machine_can_run_has_its_lists():
    """Whatever patch level a machine runs, and the versions drawn without one: the lists of exactly its OpenSSH are recorded."""
    versions = {v for rel in honeysys.RELEASES for v in rel["ssh"]} | {honeysys.Identity(f"alg{n}").ssh_version for n in range(300)}
    assert {tuple(map(int, re.findall(r"\d+", v)[:2])) for v in versions} == set(honeysys.SSHD_OFFERS), versions
    # one that is not recorded: the lists of the last one before it, and of the oldest for anything older
    assert honeysys.sshd_offers("OpenSSH_9.9p1 Ubuntu-3ubuntu3") is honeysys.sshd_offers(NOBLE)
    assert honeysys.sshd_offers("OpenSSH_9.0p1 Ubuntu-1ubuntu8") is honeysys.sshd_offers(JAMMY)
    assert honeysys.sshd_offers("OpenSSH_7.6p1 Ubuntu-4ubuntu0.7") is honeysys.sshd_offers("") is honeysys.sshd_offers(FOCAL)


@pytest.mark.parametrize("version", list(REAL))
def test_the_listener_offers_the_lists_of_its_openssh(pot, machine, version):
    machine(version)

    async def go():
        st = await ssh_honeypot.reconfigure(pot.port, shell=False)
        assert st["listening"] and not st["error"], st
        return await offer(pot.port)
    assert run(go) == expected(version)


def test_without_the_libraries_the_other_algorithms_keep_their_order(pot, machine, monkeypatch):
    """Where asyncssh has found neither libnettle nor liboqs: sshd's lists without UMAC and sntrup761, and a login works."""
    can = {what: names - NEEDS_A_LIBRARY for what, names in ssh_honeypot._can().items()}
    monkeypatch.setattr(ssh_honeypot, "_can", lambda: can)
    machine(NOBLE)

    async def go():
        await ssh_honeypot.reconfigure(pot.port, shell=True, ai=False)
        got = await offer(pot.port)
        async with asyncssh.connect("127.0.0.1", pot.port, **KW) as c:
            assert (await c.run("id -u")).stdout == "0\n"
        return got
    got = run(go)
    assert got == expected(NOBLE, can)
    assert got["kex"][0] == "curve25519-sha256" and len(got["kex"]) == 9
    assert got["mac"] == ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha1-etm@openssh.com", "hmac-sha2-256",
                          "hmac-sha2-512", "hmac-sha1"]


def test_with_the_libraries_nothing_is_left_out(monkeypatch):
    can = {what: names | NEEDS_A_LIBRARY for what, names in ssh_honeypot._can().items()}
    monkeypatch.setattr(ssh_honeypot, "_can", lambda: can)
    for version, lists in REAL.items():
        o = ssh_honeypot._offer(ssh_honeypot._host_keys(), version)
        got = {"kex": o["kex_algs"], "host_key": [a.decode() for pair in o["server_host_keys"] for a in pair.host_key_algorithms],
               "cipher": o["encryption_algs"], "mac": o["mac_algs"], "compression": o["compression_algs"]}
        assert got == lists, version


def test_a_sensor_server_offers_the_lists_of_its_own_machine(pot, machine):
    """Who comes in through a sensor server meets that server's machine: its OpenSSH with its lists, and its own host keys."""
    machine({None: NOBLE, 7: FOCAL})

    async def go():
        await ssh_honeypot.reconfigure(pot.port, shell=False)
        a, b = socket.socketpair()
        reader, writer = await asyncio.open_connection(sock=a)
        passed_on = await asyncio.open_connection(sock=b)
        task = asyncio.ensure_future(ssh_honeypot.serve_forwarded(*passed_on, "198.51.100.5", 2222, 7))
        try:
            return await asyncio.wait_for(read_offer(reader, writer), 10), await offer(pot.port)
        finally:
            writer.close()
            await task
    sensor, own = run(go)
    assert sensor == expected(FOCAL) and own == expected(NOBLE) and sensor["host_key"] != own["host_key"]
    assert ssh_honeypot._host_keys(7)[0].export_public_key() != ssh_honeypot._host_keys()[0].export_public_key()


def test_after_the_invented_reboot_the_lists_are_those_of_the_openssh_that_greets(pot, machine):
    async def go():
        machine(FOCAL)
        await ssh_honeypot.reconfigure(pot.port, shell=False)
        before = await offer(pot.port)
        machine(NOBLE)
        ssh_honeypot._sync_version()
        return before, await offer(pot.port)
    assert run(go) == (expected(FOCAL), expected(NOBLE))


def test_only_the_algorithms_of_the_host_keys_there_are(pot, machine, monkeypatch, tmp_path):
    """An installation from before has no ECDSA host key, and an RSA key of 2048 bits. It keeps both as they are and offers what
    an sshd offers that has these two keys."""
    old = tmp_path / "honeypot"
    old.mkdir()
    for alg, name, extra in (("ssh-ed25519", "ssh_host_ed25519_key", {}), ("ssh-rsa", "ssh_host_rsa_key", {"key_size": 2048})):
        asyncssh.generate_private_key(alg, **extra).write_private_key(str(old / name))
    files = {p.name: p.read_bytes() for p in old.iterdir()}
    monkeypatch.setattr(ssh_honeypot, "get_settings", lambda: SimpleNamespace(data_dir=tmp_path))
    monkeypatch.setattr(ssh_honeypot, "_keys", {})

    async def go():
        got = []
        for version in (FOCAL, NOBLE):
            machine(version)
            await ssh_honeypot.reconfigure(pot.port, shell=False)
            got.append((await offer(pot.port))["host_key"])
            await ssh_honeypot.reconfigure(0)
        return got
    assert run(go) == [["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa", "ssh-ed25519"], ["rsa-sha2-512", "rsa-sha2-256", "ssh-ed25519"]]
    assert {p.name: p.read_bytes() for p in old.iterdir()} == files
    assert kinds(ssh_honeypot._host_keys()) == ["ssh-ed25519", ("ssh-rsa", 2048)]


def test_a_new_installation_gets_the_rsa_host_key_ssh_keygen_makes(monkeypatch, tmp_path):
    """3072 bits: what ssh-keygen has made since OpenSSH 8.0, so the RSA host key of every Ubuntu the honeypot can be."""
    monkeypatch.setattr(ssh_honeypot, "get_settings", lambda: SimpleNamespace(data_dir=tmp_path))
    monkeypatch.setattr(ssh_honeypot, "_keys", {})
    assert kinds(ssh_honeypot._host_keys()) == kinds(ssh_honeypot._host_keys(3)) == ["ssh-ed25519", ("ssh-rsa", 3072), "ecdsa-sha2-nistp256"]


def test_every_algorithm_on_offer_works(pot, machine):
    """A client that knows one algorithm only, for each one the honeypot offers: it gets as far as the answer to its password."""
    async def refused(**only):
        with pytest.raises(asyncssh.PermissionDenied):
            await asyncssh.connect("127.0.0.1", pot.port, **{**KW, **only})

    async def go():
        tried = 0
        for version in (FOCAL, NOBLE):  # the first offers every host key algorithm, the last sntrup761 where asyncssh can do it
            machine(version)
            await ssh_honeypot.reconfigure(pot.port, shell=False)
            lists = await offer(pot.port)
            for what, option in (("kex", "kex_algs"), ("host_key", "server_host_key_algs"), ("cipher", "encryption_algs")):
                for alg in lists[what]:
                    await refused(**{option: [alg]})
                    tried += 1
            for alg in lists["mac"]:
                await refused(mac_algs=[alg], encryption_algs=["aes128-ctr"])  # the ciphers before it bring a MAC of their own
                tried += 1
            await ssh_honeypot.reconfigure(0)
        return tried
    assert run(go) >= 2 * (9 + 4 + 6 + 6)


def test_a_login_with_what_an_old_client_picks(pot, machine):
    """The last of every list, the SHA-1 signature of the RSA key that only the oldest OpenSSH still offers, and compression."""
    machine(FOCAL)

    async def go():
        await ssh_honeypot.reconfigure(pot.port, shell=True, ai=False)
        only = dict(kex_algs=["diffie-hellman-group14-sha256"], server_host_key_algs=["ssh-rsa"], encryption_algs=["aes256-ctr"],
                    mac_algs=["hmac-sha1"], compression_algs=["zlib@openssh.com"])
        async with asyncssh.connect("127.0.0.1", pot.port, **{**KW, **only}) as c:
            assert (await c.run("id -u")).stdout == "0\n"
            return [c.get_extra_info(x) for x in ("send_cipher", "recv_cipher", "send_mac", "recv_mac", "send_compression", "recv_compression")]
    assert run(go) == ["aes256-ctr", "aes256-ctr", "hmac-sha1", "hmac-sha1", "zlib@openssh.com", "zlib@openssh.com"]


def gone():
    raise AttributeError("module 'asyncssh' has no attribute 'kex'")


@pytest.mark.parametrize("how", ["its lists cannot be asked", "it refuses a list"])
def test_another_asyncssh_does_not_stop_the_honeypot(pot, machine, monkeypatch, caplog, how):
    """Should a later asyncssh tell its lists differently or not take one, the honeypot listens with asyncssh's own lists and says so once."""
    if how == "its lists cannot be asked":
        monkeypatch.setattr(ssh_honeypot, "_can", gone)
    else:
        monkeypatch.setattr(ssh_honeypot, "_offer", lambda keys, version: dict(server_host_keys=keys, kex_algs=["curve25519-sha256", "one-of-tomorrow"]))
    machine(NOBLE)

    async def go():
        with caplog.at_level(logging.ERROR, logger="novashield.ssh_honeypot"):
            st = await ssh_honeypot.reconfigure(pot.port, shell=False)
            ssh_honeypot._openssh()
        assert st["listening"] and not st["error"], st
        return await offer(pot.port), await own_offer()
    got, own = run(go)
    assert got == {**own, "version": f"SSH-2.0-{NOBLE}"} and len(got["kex"]) > 9
    assert [r.getMessage() for r in caplog.records].count(f"SSH honeypot: the algorithm lists of {NOBLE} cannot be set, asyncssh offers its own") == 1


def test_lists_that_can_no_longer_be_set_leave_no_mixture(pot, machine, monkeypatch):
    """The lists were set when the honeypot started and cannot be after an invented reboot: from then on asyncssh's own lists, every
    one of them - not those of the OpenSSH before under the version of the new one."""
    async def go():
        machine(FOCAL)
        await ssh_honeypot.reconfigure(pot.port, shell=False)
        assert await offer(pot.port) == expected(FOCAL)
        monkeypatch.setattr(ssh_honeypot, "_can", gone)
        machine(NOBLE)
        ssh_honeypot._sync_version()
        return await offer(pot.port), await own_offer()
    got, own = run(go)
    assert got == {**own, "version": f"SSH-2.0-{NOBLE}"}
