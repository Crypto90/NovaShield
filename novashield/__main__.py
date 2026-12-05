# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Entrypoint: ``python -m novashield`` (serves HTTPS with a self-signed certificate by default)."""
from __future__ import annotations

import warnings

warnings.filterwarnings("ignore", message=".*DSA is deprecated.*")

import datetime as dt
import ipaddress
import os
import socket
from pathlib import Path

import uvicorn


def ensure_certificate(data_dir: Path) -> tuple[Path, Path]:
    cert, key = data_dir / "tls.crt", data_dir / "tls.key"
    if cert.exists() and key.exists():
        return cert, key
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    pk = ec.generate_private_key(ec.SECP256R1())
    names = {"localhost", socket.gethostname()}
    names |= {n.strip() for n in os.environ.get("NOVASHIELD_TLS_HOSTNAMES", "").split(",") if n.strip()}
    san: list[x509.GeneralName] = []
    for n in sorted(names):
        try:
            san.append(x509.IPAddress(ipaddress.ip_address(n)))
        except ValueError:
            san.append(x509.DNSName(n))
    san += [x509.IPAddress(ipaddress.ip_address("127.0.0.1")), x509.IPAddress(ipaddress.ip_address("::1"))]
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "NovaShield"),
                         x509.NameAttribute(NameOID.ORGANIZATION_NAME, "NovaShield self-signed")])
    now = dt.datetime.now(dt.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(pk.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=5))
         .not_valid_after(now + dt.timedelta(days=825)).add_extension(x509.SubjectAlternativeName(san), critical=False)
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .sign(pk, hashes.SHA256()))
    key.touch(mode=0o600)
    key.write_bytes(pk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
    cert.write_bytes(c.public_bytes(serialization.Encoding.PEM))
    return cert, key


def main() -> None:
    from .config import get_settings

    settings = get_settings()
    host = os.environ.get("NOVASHIELD_HOST", "0.0.0.0")
    port = int(os.environ.get("NOVASHIELD_PORT", "8443"))
    tls = os.environ.get("NOVASHIELD_TLS", "auto").lower()
    kwargs: dict = {}
    if tls != "off":
        cert = os.environ.get("NOVASHIELD_TLS_CERT")
        key = os.environ.get("NOVASHIELD_TLS_KEY")
        if not (cert and key):
            c, k = ensure_certificate(settings.data_dir)
            cert, key = str(c), str(k)
        kwargs.update(ssl_certfile=cert, ssl_keyfile=key)
        os.environ.setdefault("NOVASHIELD_COOKIE_SECURE", "true")
        from . import config

        config.reset_settings()
    uvicorn.run("novashield.main:create_app", factory=True, host=host, port=port, proxy_headers=False,
                server_header=False, log_level="warning", **kwargs)


if __name__ == "__main__":
    main()
