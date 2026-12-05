# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
from __future__ import annotations

import asyncio
import hashlib
import ssl
from dataclasses import dataclass, field
from typing import Any

import httpx


class ApiError(Exception):
    pass


@dataclass
class ApiTarget:
    address: str
    port: int
    username: str = ""
    secret: str = ""
    scheme: str = "https"
    verify_tls: bool = True
    options: dict[str, Any] = field(default_factory=dict)
    transport: httpx.AsyncBaseTransport | None = None  # tests inject a mock transport
    tls_pin_pem: str = ""  # devices with their own certificate: exactly this certificate is accepted

    @property
    def base_url(self) -> str:
        host = f"[{self.address}]" if ":" in self.address and not self.address.startswith("[") else self.address
        default = 443 if self.scheme == "https" else 80
        return f"{self.scheme}://{host}" + ("" if self.port == default else f":{self.port}")

    @property
    def pinning(self) -> bool:
        """No public-CA check: the device's own certificate is pinned instead (trust on first use)."""
        return self.scheme == "https" and not self.verify_tls

    def client(self, **kw) -> httpx.AsyncClient:
        verify: Any = self.verify_tls
        if self.pinning:
            if not self.tls_pin_pem and self.transport is None:
                raise ApiError("the device's certificate is not pinned yet")
            verify = pinned_context(self.tls_pin_pem) if self.tls_pin_pem else False
        return httpx.AsyncClient(base_url=self.base_url, verify=verify, timeout=kw.pop("timeout", 20),
                                 transport=self.transport, headers={"User-Agent": "NovaShield"}, **kw)


def pinned_context(pem: str) -> ssl.SSLContext:
    """TLS that accepts exactly one certificate: the one the device presented when it was added."""
    ctx = ssl.create_default_context(cadata=pem)
    ctx.check_hostname = False  # LAN devices rarely carry their address in the certificate - the pin is the check
    ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN  # the device certificate itself is the trust anchor
    ctx.verify_flags |= 0x200000  # X509_V_FLAG_NO_CHECK_TIME: a pinned device certificate may be past its date
    return ctx


def cert_fingerprint(pem: str) -> str:
    return "SHA256:" + hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()


async def fetch_certificate(address: str, port: int) -> str:
    """The certificate a device presents (PEM) - for pinning on first contact."""
    host = address.strip("[]")
    try:
        return await asyncio.to_thread(ssl.get_server_certificate, (host, port), timeout=10)
    except (OSError, ssl.SSLError, ValueError) as exc:
        raise ApiError(f"could not read the device's TLS certificate: {exc}") from exc


def section_kv(title: str, items: dict[str, Any]) -> dict:
    return {"title": title, "type": "kv", "items": [[k, "" if v is None else str(v)] for k, v in items.items()]}


def section_table(title: str, columns: list[str], rows: list[list[Any]], actions: list[dict] | None = None,
                  note: str = "") -> dict:
    return {"title": title, "type": "table", "columns": columns, "rows": [[("" if c is None else c) for c in r] for r in rows],
            "actions": actions or [], "note": note}
