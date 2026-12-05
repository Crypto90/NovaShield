# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Canonical IP addresses and networks - the only way untrusted text becomes an address in NovaShield.

Python's ipaddress accepts IPv6 scope IDs ("fe80::1%eth0") with almost any characters, and str() returns
them unchanged. Values from logs, hosts, feeds, users or a language model end up in firewall data,
scripts and fleet-wide lists, so every one of them goes through these functions: scope IDs are refused
and the result is rebuilt from the address bytes. The output can only contain hex digits, ".", ":" and
an optional "/prefix".
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any, Union

IPNet = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
IPAddr = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
SAFE_RE = re.compile(r"^[0-9a-f:.]+(/\d{1,3})?$")


def ip_obj(value: Any) -> IPAddr | None:
    s = str(value if value is not None else "").strip().strip("[]")
    if not s or "%" in s or len(s) > 45:
        return None
    try:
        addr = ipaddress.ip_address(s)
    except ValueError:
        return None
    if getattr(addr, "scope_id", None):
        return None
    addr = ipaddress.ip_address(addr.packed)  # rebuilt from bytes: nothing of the input text survives
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr


def clean_ip(value: Any) -> str | None:
    """A single address in canonical form, or None (scope IDs, networks and garbage are refused)."""
    addr = ip_obj(value)
    if addr is None:
        return None
    out = addr.compressed
    return out if SAFE_RE.match(out) else None


def net_obj(value: Any, min_prefix4: int = 0, min_prefix6: int = 0) -> IPNet | None:
    s = str(value if value is not None else "").strip()
    if not s or "%" in s or len(s) > 49:
        return None
    try:
        net = ipaddress.ip_network(s, strict=False)
    except ValueError:
        return None
    if getattr(net.network_address, "scope_id", None):
        return None
    cls = ipaddress.IPv4Network if net.version == 4 else ipaddress.IPv6Network
    net = cls((int(net.network_address), net.prefixlen))  # rebuilt from numbers
    if net.prefixlen < (min_prefix4 if net.version == 4 else min_prefix6):
        return None
    return net


def clean_net(value: Any, min_prefix4: int = 0, min_prefix6: int = 0) -> str | None:
    """A network (or single address as /32, /128) in canonical form, or None."""
    net = net_obj(value, min_prefix4, min_prefix6)
    if net is None:
        return None
    out = net.compressed
    return out if SAFE_RE.match(out) else None


def single_host_net(value: Any) -> IPNet | None:
    """A single address as /32 or /128 - for values that must never widen to a network."""
    addr = ip_obj(value)
    if addr is None:
        return None
    return ipaddress.ip_network(addr)


# --------------------------------------------------------------------------- outbound requests

METADATA = (ipaddress.ip_network("169.254.0.0/16"), ipaddress.ip_network("fe80::/10"), ipaddress.ip_network("fd00:ec2::254/128"),
            ipaddress.ip_network("100.100.100.200/32"))  # cloud metadata services (AWS, GCP, Azure, Alibaba) and link-local


async def resolve(host: str) -> list[IPAddr]:
    import asyncio
    import socket

    addr = ip_obj(host)
    if addr is not None:
        return [addr]
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host.strip("[]"), None, type=socket.SOCK_STREAM)
    except OSError:
        return []
    out = []
    for info in infos:
        a = ip_obj(str(info[4][0]).split("%", 1)[0])
        if a is not None and a not in out:
            out.append(a)
    return out


def refused_target(addrs: list[IPAddr]) -> str | None:
    """Why NovaShield must not send a request there: cloud metadata, link-local, unspecified, multicast."""
    for a in addrs:
        if any(a.version == n.version and a in n for n in METADATA):
            return f"{a} is a link-local / cloud metadata address"
        if a.is_unspecified or a.is_multicast:
            return f"{a} is not a destination"
    return None


async def guard_request(request) -> None:
    """httpx event hook: checked for the first request and for every redirect (after DNS resolution)."""
    import httpx

    why = refused_target(await resolve(request.url.host or ""))
    if why:
        raise httpx.RequestError(f"NovaShield does not send requests to {request.url.host}: {why}", request=request)
