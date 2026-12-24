# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What the internet sees: Shodan InternetDB (free, no API key, weekly-updated scan data).

Only public addresses are looked up. The answer is what internet-wide scanners (and therefore
attackers) already know about an address: open ports, detected products, hostnames, tags such as
"compromised" or "eol-product", and CVEs inferred from service banners.
"""
from __future__ import annotations

import asyncio
import ipaddress
import socket
import time
from typing import Any

import httpx

from ..netutil import MIB, Client

URL = "https://internetdb.shodan.io/{ip}"
TRANSPORT: httpx.AsyncBaseTransport | None = None  # tests inject a mock
_cache: dict[str, tuple[float, dict[str, Any]]] = {}
CACHE_SECONDS = 12 * 3600
RISKY_PORTS = {21: "FTP", 23: "Telnet", 135: "MS RPC", 139: "NetBIOS", 445: "SMB", 1433: "MSSQL", 1521: "Oracle DB",
               2375: "Docker API (unauthenticated)", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
               5984: "CouchDB", 6379: "Redis", 8086: "InfluxDB", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
               161: "SNMP", 1883: "MQTT", 5000: "UPnP / dev server", 9000: "Portainer/PHP-FPM", 10250: "Kubelet"}
BAD_TAGS = {"compromised", "malware", "c2", "botnet", "doublepulsar", "scanner"}
EOL_TAGS = {"eol-product", "eol-os"}


def public_ips(address: str) -> list[str]:
    """Resolve a host address to its public IPs (empty for private/LAN systems)."""
    try:
        ip = ipaddress.ip_address(address.strip("[]"))
        return [str(ip)] if ip.is_global else []
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(address, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    out = []
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            continue
        if ip.is_global and str(ip) not in out:
            out.append(str(ip))
    return out[:4]


async def lookup(ip: str, client: httpx.AsyncClient | None = None) -> dict[str, Any]:
    hit = _cache.get(ip)
    if hit and time.time() - hit[0] < CACHE_SECONDS:
        return hit[1]
    own = client is None
    client = client or Client(limit=2 * MIB, total=30, timeout=15, transport=TRANSPORT, headers={"User-Agent": "NovaShield"})
    try:
        r = await client.get(URL.format(ip=ip))
    finally:
        if own:
            await client.aclose()
    if r.status_code == 404:
        res = {"ip": ip, "known": False, "ports": [], "vulns": [], "tags": [], "hostnames": [], "cpes": []}
    else:
        r.raise_for_status()
        d = r.json()
        res = {"ip": ip, "known": True, "ports": sorted(int(p) for p in d.get("ports") or []),
               "vulns": sorted(d.get("vulns") or [])[:200], "tags": d.get("tags") or [],
               "hostnames": (d.get("hostnames") or [])[:20], "cpes": (d.get("cpes") or [])[:40]}
    res["checked"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    _cache[ip] = (time.time(), res)
    return res


async def exposure(addresses: list[str], limit: int = 6) -> list[dict[str, Any]]:
    """InternetDB results for every public IP behind the given addresses. Errors are reported, not raised."""
    loop = asyncio.get_running_loop()
    ips: list[str] = []
    for a in addresses:
        for ip in await loop.run_in_executor(None, public_ips, a):
            if ip not in ips:
                ips.append(ip)
    if not ips:
        return []
    out = []
    async with Client(limit=2 * MIB, total=30, timeout=15, transport=TRANSPORT, headers={"User-Agent": "NovaShield"}) as c:
        for ip in ips[:limit]:
            try:
                out.append(await lookup(ip, c))
            except Exception as exc:  # noqa: BLE001
                out.append({"ip": ip, "error": f"{type(exc).__name__}: {str(exc)[:120]}"})
    return out
