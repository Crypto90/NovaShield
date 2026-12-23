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

import asyncio
import ipaddress
import re
import time
import zlib
from http.cookiejar import CookieJar
from typing import Any, AsyncIterator, Callable, Union

import httpx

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
    import socket

    addr = ip_obj(host)
    if addr is not None:
        return [addr]
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host.strip("[]"), None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):  # UnicodeError: not a host name (a label over 63 characters)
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
    why = refused_target(await resolve(request.url.host or ""))
    if why:
        raise httpx.RequestError(f"NovaShield does not send requests to {request.url.host}: {why}", request=request)


MIB = 1024 * 1024
# the character sets of web pages: a text in one of them is read as such, any other as UTF-8
CHARSETS = re.compile(r"utf[-_]?(8|16([-_]?[bl]e)?)|(us[-_])?ascii|iso[-_]?8859[-_]\d{1,2}|latin[-_]?\d{1,2}|(windows|cp)[-_]?\d{3,4}|koi8[-_][ru]|"
                      r"shift[-_]?jis|euc[-_](jp|kr)|gb(2312|k|18030)|big5([-_]hkscs)?|iso-2022-(jp|kr)|windows-31j|ks_c_5601-1987|tis-620", re.I)


class AnswerTooLarge(httpx.RequestError):
    """The answer is larger than NovaShield reads from this kind of source."""


class TooMuchData(Exception):
    """All answers of one job together are more than NovaShield reads for it. No httpx error: the job ends here."""


def value_count(data: bytes) -> int:
    """How many single values JSON or XML has at most. Each becomes an object of its own, up to 100 bytes for "[],"."""
    return sum(data.count(c) for c in (b",", b":", b"[", b"{", b"<", b"="))


class _Bounded(httpx.AsyncByteStream):
    """The decoded body of an answer: ends (``cut``) or fails after ``limit`` bytes, fails at ``end`` (monotonic time).

    It is unpacked here and not by httpx, which unpacks every chunk completely before anybody can count it."""

    def __init__(self, response: httpx.Response, limit: int, cut: bool, end: float, spend: Callable[[bytes], None]) -> None:
        self.inner, self.request, self.limit, self.cut, self.end = response.stream, response.request, limit, cut, end
        self.spend = spend
        names = [e.strip().lower() for e in response.headers.get("content-encoding", "").split(",")]
        names = [e for e in names if e not in ("", "identity")]
        if len(names) > 1:
            raise httpx.DecodingError("the answer is compressed more than once", request=self.request)
        self.encoding = names[0] if names else ""
        self.unpack = zlib.decompressobj(zlib.MAX_WBITS | 16) if self.encoding == "gzip" else \
            zlib.decompressobj() if self.encoding == "deflate" else None  # anything else stays as it was sent

    def _decode(self, data: bytes, room: int, first: bool) -> bytes:
        if self.unpack is None:
            return data
        try:
            return self.unpack.decompress(data, room)
        except zlib.error as exc:
            if first and self.encoding == "deflate":  # some servers send deflate without the zlib header
                self.unpack = zlib.decompressobj(-zlib.MAX_WBITS)
                return self._decode(data, room, False)
            raise httpx.DecodingError(str(exc), request=self.request) from exc

    async def __aiter__(self) -> AsyncIterator[bytes]:
        sent = got = 0
        source = self.inner.__aiter__()
        while True:
            try:
                async with asyncio.timeout(max(0.0, self.end - time.monotonic())):
                    raw = await anext(source)
            except StopAsyncIteration:
                return
            except TimeoutError:
                raise httpx.ReadTimeout("the answer did not end in time", request=self.request) from None
            if self.unpack is not None and self.unpack.eof:  # what follows the packed data is no part of the answer
                return
            part = self._decode(raw, self.limit - sent + 1, got == 0)
            got, sent = got + len(raw), sent + len(part)
            self.spend(part)
            if sent > self.limit or got > self.limit:
                if not self.cut:
                    raise AnswerTooLarge(f"the answer of {self.request.url.host} is larger than {self.limit / MIB:.0f} MB", request=self.request)
                yield part[:len(part) - max(0, sent - self.limit)]
                return
            if part:
                yield part

    async def aclose(self) -> None:
        await self.inner.aclose()


class _Cookies(CookieJar):
    """The cookies of one client. An answer that would make them more than ``most`` sets none."""

    def __init__(self, most: int) -> None:
        super().__init__()
        self.most = most

    def extract_cookies(self, response: Any, request: Any) -> None:
        if self.most and len(self) + len(response.info().get_all("Set-Cookie", [])) <= self.most:
            super().extract_cookies(response, request)


class Client(httpx.AsyncClient):
    """httpx client for every answer NovaShield reads from a device, website, feed or data set.

    Whatever the other side sends, one answer is at most ``limit`` bytes after unpacking (longer: AnswerTooLarge, or
    with ``cut`` just the beginning), and a request with its redirects and its answer takes at most ``total`` seconds
    (``timeout`` limits only every single read). Both are httpx errors like any other failed request. Its text is read in
    the character set it names if that is one of web pages (CHARSETS), otherwise as UTF-8.

    ``budget``: bytes of all answers together, for a job that keeps them (and one value per 16 bytes, counted together
    as well: many small ones need far more memory than the text). More than that raises TooMuchData.

    ``cookies``: how many are kept for the following requests (0: none)."""

    def __init__(self, *, limit: int = 20 * MIB, total: float = 120, cut: bool = False, budget: int = 0, cookies: int = 50,
                 headers: dict[str, str] | None = None, event_hooks: dict[str, list] | None = None, **kw: Any) -> None:
        hooks = event_hooks or {}
        self._limit, self._total, self._cut, self._budget = budget or limit, total, cut, budget
        self._read = self._values = 0
        super().__init__(headers={"Accept-Encoding": "identity", **(headers or {})}, cookies=_Cookies(cookies),
                         event_hooks={**hooks, "response": [self._bound, *hooks.get("response", [])]}, **kw)

    async def _bound(self, response: httpx.Response) -> None:  # also for redirects and login requests: httpx reads those itself
        end = response.request.extensions.get("novashield_end") or time.monotonic() + self._total
        response.stream = _Bounded(response, self._limit, self._cut, end, self._spend)
        response.headers.pop("content-encoding", None)
        if response.charset_encoding and not CHARSETS.fullmatch(response.charset_encoding):
            response.encoding = "utf-8"

    def _spend(self, part: bytes) -> None:
        if self._budget:
            self._read += len(part)
            self._values += value_count(part)
            if self._read > self._budget or self._values > self._budget // 16:
                raise TooMuchData(f"the answers together have more than {self._budget // MIB} MB or {self._budget // 16:,} values - not evaluated")

    async def send(self, request: httpx.Request, **kw: Any) -> httpx.Response:
        request.extensions = {**request.extensions, "novashield_end": time.monotonic() + self._total}
        try:
            async with asyncio.timeout(self._total):
                return await super().send(request, **kw)
        except TimeoutError:
            raise httpx.ReadTimeout(f"no complete answer within {self._total:.0f} s", request=request) from None
