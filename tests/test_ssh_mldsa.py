# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Post-quantum SSH keys (ssh-mldsa44-ed25519): key format, signatures, sessions and host key pinning."""
import asyncio
import base64
import hashlib
import subprocess

import asyncssh
import pytest
from asyncssh.packet import String

from novashield import gate
from novashield.connectors import ssh as ssh_mod
from novashield.connectors import ssh_mldsa

pytestmark = pytest.mark.skipif(not ssh_mldsa.available, reason="the installed cryptography has no ML-DSA support")

ALG = "ssh-mldsa44-ed25519"
PQ = "mldsa44-ed25519"

# Test vector made with OpenSSH 10.6p2: the key from the seeds 00..1f (ML-DSA-44) and 20..3f (Ed25519), its
# `ssh-keygen -lf` fingerprint, and the signature `ssh-keygen -Y sign -n novashield-test` made over VECTOR_MESSAGE.
VECTOR_FINGERPRINT = "SHA256:YHFaNBK5AlpwYu/6raJx5SflWNqTCQdkAcGWbp3frmA"
VECTOR_MESSAGE = b"NovaShield ssh-mldsa44-ed25519 test vector\n"
VECTOR_SIGNATURE = (
    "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"
)


def _vector_key():
    handler = asyncssh.public_key._public_key_alg_map[ALG.encode()]
    return handler(ssh_mldsa._CompositeKey.from_seeds(bytes(range(32)), bytes(range(32, 64))))


def _sshsig_blob(message: bytes) -> bytes:
    """What `ssh-keygen -Y sign` actually signs (PROTOCOL.sshsig)."""
    return (b"SSHSIG" + String(b"novashield-test") + String(b"") + String(b"sha512")
            + String(hashlib.sha512(message).digest()))


def test_key_generation_and_formats():
    priv, pub = ssh_mod.generate_keypair("novashield:pq", PQ)
    assert pub.startswith(ALG + " ") and pub.endswith(" novashield:pq")
    assert ssh_mod.key_type_of(pub) == ALG and ssh_mod.public_from_private(priv) == pub
    assert ssh_mod.fingerprint(pub).startswith("SHA256:")
    key = asyncssh.import_private_key(priv)
    assert len(key._key.public_value) == ssh_mldsa.PUBLIC_KEY_SIZE == 1344
    assert len(key._key.private_value) == ssh_mldsa.PRIVATE_KEY_SIZE == 64
    assert key.convert_to_public().export_public_key("openssh").decode().strip() == pub
    assert asyncssh.import_private_key(key.export_private_key("openssh")) == key
    with pytest.raises(asyncssh.KeyExportError):
        key.convert_to_public().export_private_key("openssh")
    # Ed25519 stays the default: it works on every server
    assert ssh_mod.generate_keypair()[1].startswith("ssh-ed25519 ")
    assert ssh_mod.key_types() == ["ed25519", PQ]
    with pytest.raises(ssh_mod.SSHError):
        ssh_mod.generate_keypair(key_type="rsa")
    assert ssh_mod.key_type_of("not a key") == ""


def test_signature_needs_both_algorithms():
    key = asyncssh.generate_private_key(ALG)
    pub = key.convert_to_public()
    sig = key.sign(b"message", ALG.encode())
    assert len(sig) == 4 + len(ALG) + 4 + ssh_mldsa.SIGNATURE_SIZE
    assert pub.verify(b"message", sig) and not pub.verify(b"other message", sig)
    assert key.sign(b"message", ALG.encode()) != sig  # ML-DSA signing is randomized
    mldsa_broken, ed_broken = bytearray(sig), bytearray(sig)
    mldsa_broken[40] ^= 1  # inside the ML-DSA-44 signature
    ed_broken[-1] ^= 1  # inside the Ed25519 signature
    assert not pub.verify(b"message", bytes(mldsa_broken)) and not pub.verify(b"message", bytes(ed_broken))
    assert not pub.verify(b"message", sig[:-1]) and not pub.verify(b"message", sig + b"\x00")
    assert not asyncssh.generate_private_key(ALG).convert_to_public().verify(b"message", sig)
    with pytest.raises(ValueError):
        pub.sign(b"message", ALG.encode())


def test_rejects_malformed_keys():
    key = asyncssh.generate_private_key(ALG)
    other = asyncssh.generate_private_key(ALG)
    with pytest.raises(asyncssh.KeyImportError):  # truncated public key
        asyncssh.import_public_key(ALG + " " + base64.b64encode(String(ALG.encode()) + String(b"\x00" * 100)).decode())
    with pytest.raises(asyncssh.KeyImportError):  # a private key that belongs to another public key
        type(key).make_private((other._key.public_value, key._key.private_value))
    with pytest.raises(asyncssh.KeyImportError):
        type(key).make_private((key._key.public_value, key._key.private_value[:-1]))


def test_matches_openssh_test_vector():
    key = _vector_key()
    assert key.get_fingerprint() == VECTOR_FINGERPRINT
    signed = _sshsig_blob(VECTOR_MESSAGE)
    assert key.convert_to_public().verify(signed, base64.b64decode(VECTOR_SIGNATURE))
    assert not key.convert_to_public().verify(_sshsig_blob(VECTOR_MESSAGE + b"x"), base64.b64decode(VECTOR_SIGNATURE))


def test_interoperates_with_installed_openssh(tmp_path):
    """Against the local OpenSSH, when it is new enough (10.6+): keys and signatures in both directions."""
    try:
        known = subprocess.run(["ssh", "-Q", "key"], capture_output=True, text=True, timeout=20).stdout.split()
    except (OSError, subprocess.SubprocessError):
        known = []
    if ALG not in known:
        pytest.skip("the installed OpenSSH has no ssh-mldsa44-ed25519")

    def keygen(*args, **kw):
        return subprocess.run(["ssh-keygen", *args], capture_output=True, timeout=60, **kw)

    # a key made by ssh-keygen
    assert keygen("-q", "-t", PQ, "-N", "", "-C", "made-by-openssh", "-f", str(tmp_path / "theirs")).returncode == 0
    theirs = (tmp_path / "theirs").read_text()
    assert ssh_mod.public_from_private(theirs) == (tmp_path / "theirs.pub").read_text().strip()
    listed = keygen("-lf", str(tmp_path / "theirs.pub")).stdout.decode().split()
    assert listed[1] == ssh_mod.fingerprint((tmp_path / "theirs.pub").read_text()) and listed[-1] == "(MLDSA44-ED25519)"
    # a key made by NovaShield
    priv, pub = ssh_mod.generate_keypair("made-by-novashield", PQ)
    ours = tmp_path / "ours"
    ours.write_text(priv)
    ours.chmod(0o600)
    assert keygen("-y", "-f", str(ours)).stdout.decode().split()[:2] == pub.split()[:2]
    # OpenSSH accepts a signature made by NovaShield
    key = asyncssh.import_private_key(priv)
    container = (b"SSHSIG" + (1).to_bytes(4, "big") + String(key.public_data) + String(b"novashield-test") + String(b"")
                 + String(b"sha512") + String(key.sign(_sshsig_blob(VECTOR_MESSAGE), ALG.encode())))
    armored = base64.encodebytes(container).decode()
    (tmp_path / "ours.sig").write_text(f"-----BEGIN SSH SIGNATURE-----\n{armored}-----END SSH SIGNATURE-----\n")
    (tmp_path / "allowed").write_text(f"tester {pub}\n")
    r = keygen("-Y", "verify", "-f", str(tmp_path / "allowed"), "-I", "tester", "-n", "novashield-test",
               "-s", str(tmp_path / "ours.sig"), input=VECTOR_MESSAGE)
    assert r.returncode == 0, r.stderr


def _handle(process) -> None:
    process.stdout.write(f"ran:{process.command}\n")
    process.exit(0)


async def _server(host_keys, client_pubs, pq_only: bool = False, **options):
    allowed = {asyncssh.import_public_key(p) for p in client_pubs}

    class Server(asyncssh.SSHServer):
        def begin_auth(self, username: str) -> bool:
            return True

        def public_key_auth_supported(self) -> bool:
            return True

        def validate_public_key(self, username: str, key) -> bool:
            # pq_only: like sshd with "PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519"
            return key in allowed and (not pq_only or key.algorithm == ALG.encode())

    return await asyncssh.listen("127.0.0.1", 0, server_factory=Server, server_host_keys=host_keys,
                                 process_factory=_handle, **options)


def _port(server) -> int:
    return server.sockets[0].getsockname()[1]


async def _close(*servers) -> None:
    for server in servers:
        server.close()
        await asyncio.wait_for(server.wait_closed(), 10)


async def _login(port: int, private_key: str, **target) -> str:
    """Connect like NovaShield does, run a command, return the host key that would be pinned."""
    async with await ssh_mod.connect(ssh_mod.Target("127.0.0.1", port, "novashield", private_key=private_key, **target)) as conn:
        assert (await conn.run("id -u")).stdout == "ran:id -u\n"
        return conn.host_key


def test_session_with_post_quantum_keys_only():
    """A server that accepts nothing but ML-DSA keys (and, where available, only the ML-KEM hybrid key exchange)."""
    priv, pub = ssh_mod.generate_keypair("novashield", PQ)
    ed_priv, ed_pub = ssh_mod.generate_keypair("novashield")
    host_key = asyncssh.generate_private_key(ALG)
    host_pub = host_key.export_public_key("openssh").decode().strip()
    options = {}
    if b"mlkem768x25519-sha256" in asyncssh.kex.get_kex_algs():
        options["kex_algs"] = ["mlkem768x25519-sha256"]

    async def run():
        server = await _server([host_key], [pub, ed_pub], pq_only=True, **options)
        port = _port(server)
        try:
            assert await ssh_mod.fetch_host_key("127.0.0.1", port) == host_pub
            # first contact: the admin verified the fingerprint, the key is then pinned
            assert await _login(port, priv, expected_fps=[ssh_mod.fingerprint(host_pub)]) == host_pub
            assert await _login(port, priv, pinned_host_key=host_pub) == host_pub
            # the classical key is refused by this server
            with pytest.raises(ssh_mod.SSHError, match="authentication failed"):
                await _login(port, ed_priv, pinned_host_key=host_pub)
            # another server answers with another ML-DSA key
            other = asyncssh.generate_private_key(ALG).export_public_key("openssh").decode().strip()
            with pytest.raises(ssh_mod.HostKeyMismatch):
                await _login(port, priv, pinned_host_key=other)
        finally:
            await _close(server)

    asyncio.run(run())


def test_host_key_preference_and_verified_fingerprints():
    """A server with an ML-DSA and an Ed25519 host key: ML-DSA is preferred, every verified key is accepted."""
    priv, pub = ssh_mod.generate_keypair("novashield")  # classical client key keeps working
    pq_host, ed_host = asyncssh.generate_private_key(ALG), asyncssh.generate_private_key("ssh-ed25519")
    pq_pub, ed_pub = (k.export_public_key("openssh").decode().strip() for k in (pq_host, ed_host))
    assert ssh_mod.PREFERRED_HOST_KEY_ALGS[:2] == [ALG, "ssh-ed25519"]

    async def run():
        both = await _server([ed_host, pq_host], [pub])
        classical = await _server([ed_host], [pub])
        port = _port(both)

        async def pinned_key(**kw) -> str:
            return await _login(kw.pop("port", port), priv, **kw)

        try:
            assert await pinned_key() == pq_pub  # trust on first use takes the post-quantum key
            assert await pinned_key(expected_fps=[ssh_mod.fingerprint(pq_pub)]) == pq_pub
            # the admin verified the Ed25519 key only: that one is used and pinned, no false alarm
            assert await pinned_key(expected_fps=[ssh_mod.fingerprint(ed_pub)]) == ed_pub
            assert await pinned_key(pinned_host_key=ed_pub) == ed_pub  # an existing Ed25519 pin stays valid
            assert await pinned_key(expected_fps=[ssh_mod.fingerprint(ed_pub), ssh_mod.fingerprint(pq_pub)]) == pq_pub
            with pytest.raises(ssh_mod.HostKeyMismatch) as err:
                await pinned_key(expected_fps=["SHA256:" + "A" * 43])
            assert err.value.presented_fp == ssh_mod.fingerprint(pq_pub)
            # a server without a post-quantum host key behaves as before
            assert await pinned_key(port=_port(classical)) == ed_pub
            assert await pinned_key(port=_port(classical), expected_fps=[ssh_mod.fingerprint(ed_pub)]) == ed_pub
        finally:
            await _close(both, classical)

    asyncio.run(run())


def test_gate_accepts_the_key_type():
    _, pub = ssh_mod.generate_keypair("novashield", PQ)
    assert gate.KEY_RE.match(pub)
    script = gate.installer("novashield", "protect", "192.0.2.5", pub)
    assert pub in script
    assert pub in gate.setup_command("https://ns.example:8443/api/gate/install.sh", "novashield", "monitor", "192.0.2.5", pub)
    with pytest.raises(gate.GateError):
        gate.installer(key=ALG + " AAAA'; rm -rf /")
    with pytest.raises(gate.GateError):
        gate.installer(key="ssh-mldsa65-ed25519 AAAA")


def test_registration_is_idempotent():
    before = asyncssh.public_key.get_public_key_algs().count(ALG.encode())
    assert ssh_mldsa.register() is True
    assert asyncssh.public_key.get_public_key_algs().count(ALG.encode()) == before == 1
