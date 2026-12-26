# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The HTTP server's limits: one client never takes all places.

* Connections are counted where they are accepted, before TLS: per address (an IPv6 /64 or /48 counts as one) and
  in total. A trusted proxy speaks for many clients and gets most of the places; a few are kept for this machine
  (container health check, local recovery), for signed-in addresses and proxies.
* When there is no place left, the new connection gets the one of a connection that only waits for its client: of
  those who hold most the one that has been waiting longest, of signed-in addresses last, and never of those who hold
  less than the new one's address.
* A connection has to deliver a complete request header, go on sending its request body and take its answer - each
  within a time limit. A request that is being worked on may take as long as it needs.
"""
from __future__ import annotations

import asyncio
import errno
import heapq
import logging
import os
import socket
import sys
import time
import weakref
from threading import RLock, Timer
from typing import Any

import h11
import uvicorn
from uvicorn.protocols.http.h11_impl import H11Protocol

from .auth import _trusted, address_groups, signed_in_addresses
from .netutil import ip_obj

log = logging.getLogger("novashield.web")


class Place:
    """One taken place. The connection it belongs to says since when it has been waiting for its client, or None while
    the server has something to do for it, and can be ended."""

    __slots__ = ("addr", "keys", "trusted", "_connection")

    def __init__(self, addr: str, keys: tuple[str | None, ...], trusted: bool, connection: "_Connection | None") -> None:
        self.addr, self.keys, self.trusted = addr, keys, trusted
        self._connection = weakref.ref(connection) if connection is not None else lambda: None

    def waiting_since(self) -> float | None:
        c = self._connection()
        return c.waiting_since() if c is not None else None

    def end(self) -> None:
        if (c := self._connection()) is not None:
            c.end()


class Places:
    """Who holds how many of the places (connections, or requests behind a proxy)."""

    FAIR = 8  # holding up to this many is what a browser needs: it does not count as "more" than others
    KEPT = 50  # a signed-in address (session, API token, agent) keeps up to this many while others wait

    def __init__(self, what: str = "connections", total: int = 600, per_client: int = 250, per_proxy: int = 500,
                 extra: int = 40) -> None:
        self.what, self.total, self.per_client, self.per_proxy, self.extra = what, total, per_client, per_proxy, extra
        self._held: dict[str | None, int] = {}  # address group -> places (None = all)
        self._places: dict[str, set[Place]] = {}  # address -> its places
        self._lock = RLock()
        self.refused: dict[str, Any] = {"count": 0, "last": 0.0, "client": ""}
        self._logged = 0.0

    def take(self, ip: str, connection: "_Connection | None" = None) -> Place | None:
        """A place for a client (give it back later), or None when there is none."""
        addr = ip_obj(str(ip).split("%", 1)[0])
        name = str(addr or ip)
        place = Place(name, (None, *address_groups(name)), _trusted(name), connection)
        share = self.per_proxy if place.trusted else self.per_client
        with self._lock:
            # the second group is an IPv6 /48: room for two full /64
            for scope, limit in (*((g, share * (i + 1)) for i, g in enumerate(place.keys[1:])), (None, self.total)):
                if self.held(scope) < limit or self._make_room(scope, limit, place):
                    continue
                if scope is None and self.held() < self.total + self.extra and (
                        addr is not None and addr.is_loopback or self._rank(place, signed_in_addresses())[0]):
                    continue
                self._note(place.keys[1], "refused a new one of %s")
                return None
            self._places.setdefault(name, set()).add(place)
            for k in place.keys:
                self._held[k] = self.held(k) + 1
            return place

    def _rank(self, p: Place, known: set[str]) -> tuple:
        """Whose turn it is to give way, the lowest first: those who hold much, signed-in addresses last."""
        n = len(self._places.get(p.addr, ()))
        return (n <= self.KEPT and (p.trusted or p.addr in known),
                *(-max(self.FAIR, x) for x in (self.held(p.keys[-1]), self.held(p.keys[1]), n)))

    def _make_room(self, scope: str | None, limit: int, new: Place) -> bool:
        """End connections of `scope` that only wait for their client, but never of those who hold less than the new one.
        Several at once: finding them takes a while."""
        known = signed_in_addresses()
        own = self._rank(new, known)
        waiting = []
        for places in [list(x) for x in self._places.values()]:
            if scope in places[0].keys and (rank := self._rank(places[0], known)) <= own:
                waiting += [(rank, since, id(p), p) for p in places if (since := p.waiting_since()) is not None]
        ending = heapq.nsmallest(max(1, limit // 50), waiting)
        for rank, _, _, p in ending:
            if rank == ending[0][0]:
                self._note(p.keys[1], "ended those of %s that waited longest for their client")
                self.give_back(p)
                p.end()
        return bool(ending)

    def _note(self, client: str, what: str) -> None:
        now = time.time()
        self.refused.update(count=self.refused["count"] + 1, last=now, client=client)
        if now - self._logged > 300:
            self._logged = now
            log.warning(f"too many %s: {what} (it has %d, all clients %d)", self.what, client, self.held(client), self.held())

    def give_back(self, place: Place | None) -> None:
        with self._lock:
            mine = self._places.get(place.addr, ()) if place is not None else ()
            if place not in mine:  # it was given back before
                return
            mine.discard(place)
            if not mine:
                del self._places[place.addr]
            for k in place.keys:
                if self.held(k) > 1:
                    self._held[k] -= 1
                else:
                    self._held.pop(k, None)

    def held(self, group: str | None = None) -> int:
        return self._held.get(group, 0)


connections = Places()
requests = Places("requests", total=sys.maxsize)  # of each client behind a trusted proxy (main.ClientLimit)


class _Connection(socket.socket):
    """An accepted connection: closing it (or losing it) gives its place back, once."""

    protocol: "Protocol | None" = None  # as soon as TLS is established

    def hold(self, places: Places, ip: str) -> bool:
        self.since = time.monotonic()  # the clock of the event loop
        place = places.take(ip, self)
        self._free = weakref.finalize(self, places.give_back, place)
        return place is not None

    def close(self) -> None:
        super().close()
        self.protocol = None
        self._free()

    def waiting_since(self) -> float | None:
        return self.since if self.protocol is None else self.protocol.waiting_since()

    def end(self) -> None:
        """The event loop notices it and closes the socket."""
        if self.protocol is not None:
            self.protocol.transport.abort()
            return
        try:
            self.shutdown(socket.SHUT_RDWR)
        except OSError:  # the client is gone already
            pass


class Listener(socket.socket):
    BURST = 50  # new connections at a time, then the event loop gets to its other work
    _burst = 0

    def accept(self) -> tuple[socket.socket, Any]:
        loop = asyncio.get_running_loop()
        if self._burst >= self.BURST:
            raise BlockingIOError
        conn, addr = super().accept()
        if not self._burst:
            loop.call_soon(self._next_burst)
        self._burst += 1
        c = _Connection(self.family, self.type, self.proto, fileno=conn.detach())
        if not c.hold(connections, addr[0]):
            c.close()
            raise ConnectionAbortedError  # the event loop goes on with the next one
        loop.call_later(Protocol.HEADER_S, _end_silent, weakref.ref(c))
        return c, addr

    def _next_burst(self) -> None:
        self._burst = 0


def _end_silent(ref: "weakref.ref[_Connection]") -> None:
    if (c := ref()) is not None and c.protocol is None and c.fileno() != -1:  # TLS was never established
        c.end()


def listen_on(host: str, port: int) -> list[Listener]:
    """Bound sockets for every address of `host` ("::" is IPv6 only, a name can be both), like asyncio does it."""
    out: list[Listener] = []
    for family, kind, proto, _, addr in dict.fromkeys(socket.getaddrinfo(host or None, port, type=socket.SOCK_STREAM,
                                                                         flags=socket.AI_PASSIVE)):
        try:
            s = Listener(family, kind, proto)
        except OSError:  # this address family is switched off
            continue
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            s.bind(addr)
        except OSError as exc:
            s.close()
            if exc.errno == errno.EADDRNOTAVAIL:
                continue
            for x in out:
                x.close()
            raise
        out.append(s)
    if not out:
        raise OSError(errno.EADDRNOTAVAIL, f"no address to listen on for {host!r}")
    return out


class _Http(h11.Connection):
    """HTTP/1.1 with a limit for the number of header lines: each one takes several times its size in memory."""

    MAX_BYTES, MAX_LINES = 32 * 1024, 200

    def next_event(self):
        event = super().next_event()
        if isinstance(event, h11.Request) and len(event.headers) > self.MAX_LINES:
            raise h11.RemoteProtocolError("too many header lines", error_status_hint=431)
        return event


class Protocol(H11Protocol):
    HEADER_S = 20.0  # for a complete request header
    BODY_S = 60.0  # without another piece of the request body
    ANSWER_S = 120.0  # without taking any more of the answer
    CHECK_S = 5.0
    BUFFER = 64 * 1024  # more of an answer waits until the client has taken it, more of a body until it is read

    _check_timer = None
    _since = _body_heard = 0.0  # _since: the connection was accepted or the last answer was finished
    _blocked_since: float | None = None  # the client does not read, or has not taken the end of its last answer
    _unsent = 0

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.conn = _Http(h11.SERVER, _Http.MAX_BYTES)

    def connection_made(self, transport) -> None:
        super().connection_made(transport)
        transport.set_write_buffer_limits(high=self.BUFFER)
        if hasattr(transport, "set_read_buffer_limits"):  # TLS: 256 KiB otherwise
            transport.set_read_buffer_limits(high=self.BUFFER)
        self._since = self._body_heard = self.loop.time()
        self._check_timer = self.loop.call_later(self.CHECK_S, self._check)
        conn = getattr(transport.get_extra_info("socket"), "_sock", None)
        if isinstance(conn, _Connection):
            self._since = conn.since  # accepted: the time for TLS counts for the first request header
            conn.protocol = self
            self.app_state = {**self.app_state, "connection": conn}  # main.ClientLimit finds it in the request's scope

    def connection_lost(self, exc) -> None:
        if self._check_timer is not None:
            self._check_timer.cancel()
        super().connection_lost(exc)
        self.app_state = {}

    def shutdown(self) -> None:
        if not self.transport.is_closing():  # (closed twice, a TLS connection does not answer _check any more)
            super().shutdown()

    def data_received(self, data: bytes) -> None:
        self._body_heard = self.loop.time()
        for i in range(0, len(data), _Http.MAX_BYTES // 2):  # so that its limit holds for what arrives at once as well
            if not self.transport.is_closing():
                super().data_received(data[i:i + _Http.MAX_BYTES // 2])

    def on_response_complete(self) -> None:
        self._since = self.loop.time()
        self.cycle.body = bytearray()  # the rest of a body nobody read
        super().on_response_complete()

    def pause_writing(self) -> None:
        super().pause_writing()
        self._blocked_since = self.loop.time()

    def resume_writing(self) -> None:
        super().resume_writing()
        self._blocked_since = None

    def _working(self) -> bool:
        return self.cycle is not None and not self.cycle.response_complete

    def _needs_body(self) -> bool:
        return self._working() and self.cycle.more_body and not self.flow.read_paused

    def waiting_since(self) -> float | None:
        """Since when it is the client's turn (its next request, more of the body, reading the answer), or None."""
        return self._since if not self._working() or self._needs_body() or self._blocked_since is not None else None

    def _check(self) -> None:
        now = self.loop.time()
        before, self._unsent = self._unsent, self.transport.get_write_buffer_size()
        if self._blocked_since is None:
            if self.transport.is_closing():
                self._blocked_since = now
        elif self._unsent < before:  # slow, but it goes on reading
            self._blocked_since = now
        if self._blocked_since is not None:
            late = now - self._blocked_since > self.ANSWER_S
        elif self._working():
            if not self._needs_body():  # nothing to wait for from the client
                self._body_heard = now
            late = now - self._body_heard > self.BODY_S
        else:  # between two requests uvicorn's own keep-alive timer runs
            late = self.timeout_keep_alive_task is None and now - self._since > self.HEADER_S
        if late:
            self.transport.abort()
        else:
            self._check_timer = self.loop.call_later(self.CHECK_S, self._check)


def _raise_file_limit(want: int = 8192) -> None:
    """Connections, database and log files are open files: use what the system allows (containers often start at 1024)."""
    try:
        import resource

        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft != resource.RLIM_INFINITY and soft < want:
            soft = want if hard == resource.RLIM_INFINITY else min(want, hard)
            resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
        if soft != resource.RLIM_INFINITY:
            connections.total = min(connections.total, soft // 2)
            connections.per_proxy = min(connections.per_proxy, connections.total * 4 // 5)
            connections.per_client = min(connections.per_client, connections.total * 2 // 5)
    except (ImportError, OSError, ValueError) as exc:
        log.warning("open file limit unchanged: %s", exc)


STOP_S = 3  # for open requests when NovaShield stops


def server(app: Any, **kwargs: Any) -> uvicorn.Server:
    """A uvicorn server with these limits (for sockets of listen_on). Proxy headers are read by auth.client_ip only. Docker ends the
    process 10 seconds after it asked for that: waiting messages (up to 5 seconds, main.lifespan) have to be sent by then."""
    return uvicorn.Server(uvicorn.Config(app, **{"loop": "asyncio", "http": Protocol, "ws": "none", "proxy_headers": False, "server_header": False,
                                                 "log_level": "warning", "timeout_graceful_shutdown": STOP_S, **kwargs}))


def serve(app: Any, host: str, port: int, **kwargs: Any) -> None:
    _raise_file_limit()
    srv = server(app, host=host, port=port, **kwargs)
    try:
        sockets = listen_on(host, port)
    except OSError as exc:
        logging.getLogger("uvicorn.error").error("cannot listen on %s port %s: %s", host, port, exc)
        sys.exit(3)  # uvicorn's code for a failed start

    async def run() -> None:
        await srv.serve(sockets=sockets)
        # Everything is sent and stored. The first process of a container is not ended by the signal: it would wait for its worker
        # threads, and one that asks a name server without an answer takes longer than Docker does
        last = Timer(1, os._exit, (0,))
        last.daemon = True
        last.start()
    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        pass
    if not srv.started:
        sys.exit(3)
