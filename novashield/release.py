# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Signed gate releases.

The gate files on a server (gate, collector, log stream, agent) can only be replaced by a release that is
signed with NovaShield's release key - a key that lives with the maintainers (a CI secret), never in a
NovaShield installation. The installed gate checks the signature itself before it installs anything, so a
compromised NovaShield panel can deliver an update, but never its own code.

* `manifest`        what a release contains: gate version, a sequence number (newer releases have larger
                    ones - the gate refuses to go back) and the SHA-256 of every file
* `manifest.sig`    Ed25519 signature of the manifest (base64)
* `release.pub`     the public key (PEM). A server pins it at its first gate installation.

Signing (a maintainer):        python -m novashield.release sign --key release.pem [--seq N]
Signing (CI):                  python -m novashield.release manifest --seq N, which openssl signs (.github/workflows/docker.yml)
Create a key:                  openssl genpkey -algorithm ed25519 -out release.pem
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import os
import sys
import textwrap
import time
from functools import lru_cache
from pathlib import Path

from . import gate

FORMAT = "novashield-gate-release 1"
FILES = gate.SOURCES  # gate, collect.sh, watch.sh, agent.sh


def release_dir() -> Path:
    return Path(os.environ.get("NOVASHIELD_RELEASE_DIR") or (gate.HERE / "release"))


def build_manifest(seq: int) -> str:
    lines = [FORMAT, f"version {gate.version()}", f"seq {int(seq)}"]
    lines += [f"file {name} {hashlib.sha256(gate.files()[name].encode()).hexdigest()}" for name in FILES]
    return "\n".join(lines) + "\n"


def key_id(pub_pem: str) -> str:
    """Short fingerprint of a release key (what servers report and admins compare)."""
    from cryptography.hazmat.primitives import serialization

    pub = serialization.load_pem_public_key(pub_pem.encode())
    raw = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(raw).hexdigest()[:16]


def parse_manifest(text: str) -> dict:
    out: dict = {"files": {}}
    lines = text.splitlines()
    if not lines or lines[0] != FORMAT:
        raise ValueError("not a NovaShield release manifest")
    for line in lines[1:]:
        parts = line.split()
        if parts[:1] == ["version"] and len(parts) == 2:
            out["version"] = parts[1]
        elif parts[:1] == ["seq"] and len(parts) == 2:
            out["seq"] = int(parts[1])
        elif parts[:1] == ["file"] and len(parts) == 3:
            out["files"][parts[1]] = parts[2]
    return out


def verify(manifest: str, sig_b64: str, pub_pem: str) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization

    try:
        pub = serialization.load_pem_public_key(pub_pem.encode())
        pub.verify(base64.b64decode(sig_b64), manifest.encode())  # Ed25519
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


@lru_cache(maxsize=1)
def _load_cached(stamp: tuple) -> dict | None:
    d = release_dir()
    try:
        manifest = (d / "manifest").read_text()
        sig = (d / "manifest.sig").read_text().strip()
        pub = (d / "release.pub").read_text()
    except OSError:
        return None
    try:
        info = parse_manifest(manifest)
    except ValueError:
        return None
    # only a release that matches the files this NovaShield ships - and whose signature is valid
    want = {name: hashlib.sha256(gate.files()[name].encode()).hexdigest() for name in FILES}
    if info.get("version") != gate.version() or info["files"] != want or not verify(manifest, sig, pub):
        return None
    return {"manifest": manifest, "sig": sig, "pub": pub, "seq": info["seq"], "key_id": key_id(pub)}


def load() -> dict | None:
    """The signed release of the gate files this NovaShield ships, or None (unsigned build, e.g. from source)."""
    d = release_dir()
    stamp = tuple((p.name, p.stat().st_mtime_ns) for p in sorted(d.glob("*")) if p.is_file()) if d.is_dir() else ()
    return _load_cached(stamp)


def bundle() -> str | None:
    """What `novashield-gate update` reads: the signed manifest, its signature and the files (base64)."""
    rel = load()
    if rel is None:
        return None
    out = ["NSB1 manifest", rel["manifest"].rstrip("\n"), f"NSB1 signature {rel['sig']}"]
    for name in FILES:
        out.append(f"NSB1 file {name}")
        out += textwrap.wrap(base64.b64encode(gate.files()[name].encode()).decode(), 64)
    out.append("NSB1 end")
    return "\n".join(out) + "\n"


def sign(key_pem: bytes, seq: int | None = None, out: Path | None = None) -> dict:
    from cryptography.hazmat.primitives import serialization

    key = serialization.load_pem_private_key(key_pem, password=None)
    manifest = build_manifest(seq if seq is not None else int(time.time()))
    sig = base64.b64encode(key.sign(manifest.encode())).decode()
    pub = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    d = out or release_dir()
    d.mkdir(parents=True, exist_ok=True)
    (d / "manifest").write_text(manifest)
    (d / "manifest.sig").write_text(sig + "\n")
    (d / "release.pub").write_text(pub)
    return {"seq": parse_manifest(manifest)["seq"], "key_id": key_id(pub), "version": gate.version()}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m novashield.release")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sign", help="sign the gate files of this source tree")
    s.add_argument("--key", help="Ed25519 private key (PEM file)")
    s.add_argument("--key-env", help="name of an environment variable holding the PEM key (CI secret)")
    s.add_argument("--seq", type=int, help="release sequence number (default: now) - must grow from release to release")
    s.add_argument("--out", type=Path, help="output folder (default: novashield/scanner/release)")
    m = sub.add_parser("manifest", help="print the manifest of this source tree, to be signed with openssl")
    m.add_argument("--seq", type=int, required=True, help="release sequence number")
    sub.add_parser("show", help="show the signed release of this tree")
    a = ap.parse_args(argv)
    if a.cmd == "manifest":
        sys.stdout.write(build_manifest(a.seq))
        return 0
    if a.cmd == "sign":
        pem = Path(a.key).read_bytes() if a.key else os.environ.get(a.key_env or "", "").encode()
        if not pem.strip():
            print("no key given (--key FILE or --key-env VAR)", file=sys.stderr)
            return 2
        info = sign(pem, a.seq, a.out)
        print(f"signed gate {info['version']} seq {info['seq']} with release key {info['key_id']}")
        return 0
    rel = load()
    print(f"signed: gate {gate.version()} seq {rel['seq']} key {rel['key_id']}" if rel else "unsigned")
    return 0 if rel else 1


if __name__ == "__main__":
    raise SystemExit(main())
