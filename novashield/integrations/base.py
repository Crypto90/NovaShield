# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
from __future__ import annotations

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

    @property
    def base_url(self) -> str:
        host = f"[{self.address}]" if ":" in self.address and not self.address.startswith("[") else self.address
        default = 443 if self.scheme == "https" else 80
        return f"{self.scheme}://{host}" + ("" if self.port == default else f":{self.port}")

    def client(self, **kw) -> httpx.AsyncClient:
        return httpx.AsyncClient(base_url=self.base_url, verify=self.verify_tls, timeout=kw.pop("timeout", 20),
                                 transport=self.transport, headers={"User-Agent": "NovaShield"}, **kw)


def section_kv(title: str, items: dict[str, Any]) -> dict:
    return {"title": title, "type": "kv", "items": [[k, "" if v is None else str(v)] for k, v in items.items()]}


def section_table(title: str, columns: list[str], rows: list[list[Any]], actions: list[dict] | None = None,
                  note: str = "") -> dict:
    return {"title": title, "type": "table", "columns": columns, "rows": [[("" if c is None else c) for c in r] for r in rows],
            "actions": actions or [], "note": note}
