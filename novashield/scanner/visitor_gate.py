#!/usr/bin/env python3
# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""NovaShield visitor check: keeps scrapers that come from thousands of addresses away from a website.

Runs on the protected server (playbook "visitor_check"), needs nothing but Python 3.8. The firewall hands it the connections to
port 443 of addresses it does not know, before connection tracking and before the web server see them:

  * A checked site: the visitor gets a small page whose script solves a task (some 65,000 hashes, a fraction of a second). The
    address is then let through to the web server itself for a day, and a cookie lets the same browser in from its next address
    without a new task. A scraper without a real browser never gets further, however many addresses it has.
  * Any other site of the server: the connection is passed on as it is, still encrypted, with the visitor's address
    (Apache: PROXY protocol; nginx: the connection comes from that address, see Gate.as_visitor).

Nothing of a visitor is stored but the address in the firewall's list and, for a day, which addresses used the same cookie.

When this program does not run, the kernel finds nobody who takes the connections and gives them to the web server: a failure
opens the site, it does not close it.

  visitor-gate.py                          the service
  visitor-gate.py --test HOST ADDRESS ...  from the outside: is HOST checked, does a browser get in, are the other hosts passed on?
  visitor-gate.py --certificates HOST ...  {host: {"cert", "key"}} from the web server's configuration, for "sites" in the settings
"""
import asyncio
import base64
import collections
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import ssl
import struct
import subprocess
import sys
import time

CONF = "/etc/novashield/visitors.json"
RULES = "/etc/novashield/visitors.nft"
TABLE = "inet novashield_visitors"
CHECK_PATH = "/.novashield/visitor"
WEB4, WEB6 = "127.78.83.2", "::1"  # nginx: where a connection with the visitor's address goes to, so that the answers find back (see routes)
ROUTES = 7883  # the number of the routing table and of the rule for that
MARK = "X-NovaShield"  # names the answers of this program (never set by the web server)
COOKIE = "ns_visitor"
MAX_OPEN = 8000  # connections at the same time, and of one address (a mobile network or an office can share one)
MAX_OPEN_IP = 200
HELLO_S, REQUEST_S, IDLE_S, LINGER_S = 10, 15, 3600, 5
TASK_S = 300  # a task has to be solved within
BUSY, SHARE = 300, 60  # connections in a second that are answered in any case, and of each kind of client (see Gate.crowded)
AGAIN_S, SOLVE_S, MAX_SEEN = 120, 5, 100000  # how long an address is remembered, and expected to bring the solution; how many are
PATIENCE = 12  # connections of an address without a solution, then it comes last
COOKIE_ADDRESSES = 40  # one browser comes from a few addresses a day. More: somebody shares the cookie
MAX_HEAD = 32768
OPEN_PATHS = ("/robots.txt", "/.well-known/")
HEADER = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+:[^\r\n\0]*$")
PLAIN_PATH = re.compile(r"^/[A-Za-z0-9._~/-]*$")

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>One moment…</title><style nonce="@NONCE@">
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font:16px/1.5 system-ui,sans-serif;background:#f6f7f9;color:#1c2430}
main{max-width:28rem;padding:2rem;text-align:center}h1{font-size:1.3rem;margin:0 0 .5rem}p{margin:.5rem 0;color:#4b5563}
@media(prefers-color-scheme:dark){body{background:#10141b;color:#e6eaf0}p{color:#a7b0be}}</style></head>
<body><main><h1 id="h">One moment…</h1><p id="p">Your browser is being checked. This happens once and takes about a second.</p>
<noscript><p>This site is protected against automated mass access. Please allow JavaScript to visit it.</p>
<p>Diese Seite ist vor automatischen Massenabrufen geschützt. Bitte erlaube JavaScript, um sie zu besuchen.</p></noscript></main>
<script nonce="@NONCE@">(function(){"use strict";
var c="@TASK@",bits=@BITS@,de=/^de/i.test(navigator.language||""),h=document.getElementById("h"),p=document.getElementById("p");
function say(a,b){h.textContent=a;p.textContent=b}
if(de){document.documentElement.lang="de";document.title="Einen Moment…";say("Einen Moment…","Dein Browser wird geprüft. Das passiert einmal und dauert etwa eine Sekunde.")}
function stop(){say(de?"Die Prüfung hat nicht geklappt":"The check did not work",de?"Bitte erlaube Cookies für diese Seite und lade sie neu.":"Please allow cookies for this site and reload it.")}
if(navigator.webdriver){stop();return}
var tries=0;try{var s=(sessionStorage.getItem("ns_visitor")||"0:0").split(":");tries=Date.now()-s[1]<60000?+s[0]:0;
sessionStorage.setItem("ns_visitor",(tries+1)+":"+Date.now())}catch(e){}
if(tries>4){stop();return}
var K=[@K@],w=new Int32Array(64);
function block(H){var i,x,y,t,u,a=H[0],b=H[1],d=H[3],e=H[4],f=H[5],g=H[6],k=H[7],q=H[2];
for(i=16;i<64;i++){x=w[i-15];y=w[i-2];w[i]=(w[i-16]+w[i-7]+((x>>>7|x<<25)^(x>>>18|x<<14)^x>>>3)+((y>>>17|y<<15)^(y>>>19|y<<13)^y>>>10))|0}
for(i=0;i<64;i++){t=(k+((e>>>6|e<<26)^(e>>>11|e<<21)^(e>>>25|e<<7))+(e&f^~e&g)+K[i]+w[i])|0;
u=(((a>>>2|a<<30)^(a>>>13|a<<19)^(a>>>22|a<<10))+(a&b^a&q^b&q))|0;k=g;g=f;f=e;e=(d+t)|0;d=q;q=b;b=a;a=(t+u)|0}
return[(H[0]+a)|0,(H[1]+b)|0,(H[2]+q)|0,(H[3]+d)|0,(H[4]+e)|0,(H[5]+f)|0,(H[6]+g)|0,(H[7]+k)|0]}
function put(t){var i;for(i=0;i<16;i++)w[i]=0;for(i=0;i<t.length;i++)w[i>>2]|=t.charCodeAt(i)<<24-8*(i&3)}
put(c+":");var M=block([1779033703,-1150833019,1013904242,-1521486534,1359893119,-1694144372,528734635,1541459225]),n=0;
function work(){var end=Date.now()+40,i,t;do{for(i=0;i<500;i++,n++){t=n+"\\x80";put(t);w[15]=(63+t.length)*8;
if(block(M)[0]>>>32-bits===0){done(n);return}}}while(Date.now()<end);setTimeout(work,0)}
function done(n,k){k=k||0;fetch("@PATH@?c="+c+"&n="+n,{credentials:"same-origin",cache:"no-store"}).then(function(r){
if(r.status===204||tries<3)location.reload();else stop()},function(){if(k<8)setTimeout(function(){done(n,k+1)},600);else stop()})}
setTimeout(work,0)})()</script></body></html>
"""


def _round_constants():
    """SHA-256's: the first 32 bits of the fractions of the cube roots of the first 64 primes (whole numbers, nothing is rounded)."""
    primes = [p for p in range(2, 312) if all(p % q for q in range(2, p))][:64]
    out = []
    for p in primes:
        lo, hi = 0, 1 << 40
        while hi - lo > 1:
            mid = (lo + hi) // 2
            lo, hi = (mid, hi) if mid ** 3 <= p << 96 else (lo, mid)
        out.append(lo & 0xFFFFFFFF)
    return out


PAGE = PAGE.replace("@K@", ",".join(str(k - (1 << 32) if k >> 31 else k) for k in _round_constants())).replace("@PATH@", CHECK_PATH)


def log(text):
    print(text, flush=True)


def ip_key(ip):
    """What is let in: an IPv4 address, the /64 of an IPv6 address (a device changes the rest of it all day)."""
    a = ipaddress.ip_address(ip.partition("%")[0])
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return str(a) if a.version == 4 else str(ipaddress.ip_network((a, 64), strict=False).network_address)


# ------------------------------------------------------------------------------------------------------------------ TLS

def client_hello(data):
    """(is it complete, the host name it asks for or None, the kind of client). ValueError: this is not the start of a TLS connection.
    The kind is what the client's TLS library offers - the same for all addresses of one scraper, another one for most browsers."""
    pos, msg = 0, b""
    while pos + 5 <= len(data):
        if data[pos] != 22 or data[pos + 1] != 3:
            raise ValueError("not TLS")
        size = int.from_bytes(data[pos + 3:pos + 5], "big")
        part = data[pos + 5:pos + 5 + size]
        msg += part
        if len(part) < size:
            break
        pos += 5 + size
    if data and data[0] != 22 or msg and msg[0] != 1:
        raise ValueError("not TLS")
    if len(msg) < 4 or len(msg) < 4 + int.from_bytes(msg[1:4], "big"):
        if len(data) > MAX_HEAD:
            raise ValueError("too long")
        return False, None, 0
    b, i = msg[4:4 + int.from_bytes(msg[1:4], "big")], 34
    name, kinds = None, []
    try:
        i += 1 + b[i]  # session
        n = int.from_bytes(b[i:i + 2], "big")
        ciphers = struct.unpack(">%dH" % (n // 2), b[i + 2:i + 2 + n // 2 * 2])
        i += 2 + n
        i += 1 + b[i]  # compression
        end = i + 2 + int.from_bytes(b[i:i + 2], "big")
        i += 2
        while i + 4 <= min(end, len(b)):
            kind, size = struct.unpack(">HH", b[i:i + 4])
            if kind == 0 and size > 5:
                n = int.from_bytes(b[i + 7:i + 9], "big")
                name = b[i + 9:i + 9 + n].decode("ascii").lower().rstrip(".") or None
            elif kind not in (21, 41):  # (padding and the memory of an earlier visit come and go)
                kinds.append(kind)
            i += 4 + size
    except (IndexError, UnicodeDecodeError, struct.error):
        raise ValueError("broken") from None
    # browsers mix in values without a meaning (GREASE) and shuffle the order
    return True, name, hash((tuple(sorted(c for c in ciphers if c & 0x0F0F != 0x0A0A)), tuple(sorted(k for k in kinds if k & 0x0F0F != 0x0A0A))))


class Tls:
    """TLS over a pair of streams of which something may have been read already."""

    def __init__(self, reader, writer, ctx, first=b"", name=None):
        self.reader, self.writer, self.inc, self.out = reader, writer, ssl.MemoryBIO(), ssl.MemoryBIO()
        self.obj = ctx.wrap_bio(self.inc, self.out, server_side=name is None, server_hostname=name)
        self.inc.write(first)

    async def _do(self, call, *args):
        while True:
            try:
                got = call(*args)
                await self._flush()
                return got
            except ssl.SSLWantReadError:
                await self._flush()
                data = await self.reader.read(65536)
                if data:
                    self.inc.write(data)
                else:
                    self.inc.write_eof()

    async def _flush(self):
        data = self.out.read()
        if data:
            self.writer.write(data)
            await self.writer.drain()

    async def handshake(self):
        await self._do(self.obj.do_handshake)

    async def read(self, n=65536):
        try:
            return await self._do(self.obj.read, n)
        except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
            return b""

    async def write(self, data):
        if data:
            await self._do(self.obj.write, data)

    async def end(self):
        """Says that nothing more follows. (The other side's answer to that is not waited for.)"""
        try:
            self.obj.unwrap()
        except ssl.SSLError:
            pass
        await self._flush()


# ------------------------------------------------------------------------------------------------------------- firewall

class Firewall:
    """The list of the addresses that go to the web server. Several that pass at the same time are written together."""

    def __init__(self, trust_s):
        self.trust_s, self.queue = trust_s, collections.deque()
        self.wake = asyncio.Event()

    async def nft(self, *args, text=None):
        p = await asyncio.create_subprocess_exec("nft", *args, stdin=asyncio.subprocess.PIPE if text else asyncio.subprocess.DEVNULL,
                                                 stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        try:
            out, _ = await asyncio.wait_for(p.communicate(text.encode() if text else None), 20)
        except asyncio.TimeoutError:
            p.kill()
            return False, "nft does not answer"
        return p.returncode == 0, out.decode("utf-8", "replace")

    async def load(self):
        ok, out = await self.nft("-f", RULES)
        if not ok:
            log("the firewall rules could not be loaded: " + out.strip()[:500])
        return ok

    async def watch(self):
        """Another program can have emptied the firewall (a restart of nftables.service does)."""
        ok, out = await self.nft("list", "chain", *TABLE.split(), "divert")
        if not ok or "tproxy" not in out:
            log("the firewall rules are gone - loading them again")
            await self.load()

    async def trust(self, key):
        done = asyncio.get_running_loop().create_future()
        self.queue.append((key, done))
        self.wake.set()
        return await done

    async def run(self):
        while True:
            await self.wake.wait()
            self.wake.clear()
            batch = [self.queue.popleft() for _ in range(min(len(self.queue), 500))]
            if self.queue:
                self.wake.set()
            text = ""
            for name, keys in (("trusted4", {k for k, _ in batch if ":" not in k}), ("trusted6", {k for k, _ in batch if ":" in k})):
                if keys:
                    text += "add element %s %s { %s }\n" % (TABLE, name, ", ".join("%s timeout %ds" % (k, self.trust_s) for k in sorted(keys)))
            ok, out = await self.nft("-f", "-", text=text)
            if not ok:
                log("an address could not be let in: " + out.strip()[:300])
                ok = await self.load() and (await self.nft("-f", "-", text=text))[0]
            for _, done in batch:
                if not done.done():
                    done.set_result(ok)


# ------------------------------------------------------------------------------------------------------------- visitors

class Checks:
    """The tasks and the cookies. Both are signed: nothing has to be remembered about somebody who never comes back."""

    def __init__(self, secret, bits=16, cookie_days=30):
        self.secret, self.bits, self.cookie_s = secret, bits, cookie_days * 86400
        self.used, self.seen = {}, {}  # solved tasks (until they lapse); cookie -> {address: when}

    def _sign(self, *parts):
        return hmac.new(self.secret, "|".join(parts).encode(), hashlib.sha256).hexdigest()[:32]

    def task(self, now):
        head = "%010d.%s.%02d" % (now, secrets.token_hex(8), self.bits)
        return head + "." + self._sign("task", head)  # 63 characters: with the colon one whole block, hashed once for all tries

    def solved(self, task, n, now):
        head, _, sign = task.rpartition(".")
        if not hmac.compare_digest(sign, self._sign("task", head)) or not re.match(r"^\d{1,12}$", n):
            return False
        at, _, bits = head.split(".")
        if not -5 <= now - int(at) <= TASK_S or task in self.used:
            return False
        if int.from_bytes(hashlib.sha256((task + ":" + n).encode()).digest()[:4], "big") >> (32 - int(bits)):
            return False
        self.used[task] = now
        return True

    def cookie(self, agent, now):
        head = "%d.%s" % (now + self.cookie_s, secrets.token_hex(8))
        return head + "." + self._sign("visitor", head, agent)

    def known(self, cookie, agent, key, now):
        head, _, sign = cookie.rpartition(".")
        if not hmac.compare_digest(sign.encode(), self._sign("visitor", head, agent).encode()) or int(head.partition(".")[0]) < now:
            return False
        at = self.seen.setdefault(head, {})
        if key not in at and len(at) >= COOKIE_ADDRESSES:
            return False
        at[key] = now
        return True

    def tidy(self, now):
        self.used = {t: at for t, at in self.used.items() if now - at <= TASK_S + 5}
        self.seen = {c: left for c, at in self.seen.items() if (left := {k: t for k, t in at.items() if now - t < 86400})}


class Refused(Exception):
    """What cannot be answered: the connection ends."""


def parse_head(head):
    """(method, target, {lower-case name: value}, the header lines) of a request."""
    lines = head.decode("latin-1").split("\r\n")
    m = re.match(r"^([A-Z]{1,20}) (/[!-~]*) HTTP/1\.[01]$", lines[0])
    if not m or not all(HEADER.match(line) for line in lines[1:]):
        raise Refused("not a request")
    names = {}
    for line in lines[1:]:
        k, _, v = line.partition(":")
        names[k.lower()] = names[k.lower()] + "; " + v.strip() if k.lower() == "cookie" and "cookie" in names else v.strip()
    return m.group(1), m.group(2), names, lines[1:]


class Gate:
    def __init__(self, conf, secret, firewall):
        self.conf, self.firewall = conf, firewall
        self.checks = Checks(secret, int(conf.get("bits", 16)), int(conf.get("cookie_days", 30)))
        self.sites = conf["sites"]  # {host: {"cert": path, "key": path}}
        self.open_paths = OPEN_PATHS + tuple(conf.get("open_paths") or ())
        self.contexts, self.stamps, self.open, self.of_ip = {}, {}, 0, collections.Counter()
        self.count, self.second, self.answers, self.kinds = collections.Counter(), 0, 0, collections.Counter()
        self.seen, self.tasks = collections.OrderedDict(), set()  # addresses that were here lately (when, turned away, answered, how often); connections being answered
        self.inner = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # to the web server on this machine
        self.inner.check_hostname, self.inner.verify_mode = False, ssl.CERT_NONE

    def load_certificates(self):
        """At the start, and again when a certificate was renewed. One that cannot be read leaves the previous one in place."""
        for host, site in self.sites.items():
            try:
                stamp = tuple(os.stat(site[k]).st_mtime_ns for k in ("cert", "key"))
                if self.stamps.get(host) == stamp:
                    continue
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                ctx.num_tickets = 0
                ctx.set_alpn_protocols(["http/1.1"])
                ctx.load_cert_chain(site["cert"], site["key"])
                self.contexts[host], self.stamps[host] = ctx, stamp
            except (OSError, ssl.SSLError) as exc:
                log("certificate of %s: %s" % (host, exc))
        return set(self.sites) == set(self.contexts)

    def listen(self, sock):
        sock.listen(4096)
        sock.setblocking(False)
        asyncio.get_running_loop().add_reader(sock, self.accept, sock)

    def accept(self, sock):
        """New connections. Who is turned away in a wave is turned away right here, without setting the connection up first."""
        loop = asyncio.get_running_loop()
        for _ in range(100):  # (then those that are being answered have their turn)
            try:
                conn, address = sock.accept()
            except (BlockingIOError, InterruptedError, ConnectionAbortedError):
                return
            except OSError as exc:  # too many open files: when some are closed again
                log("no more connections at the moment: %s" % exc)
                loop.remove_reader(sock)
                loop.call_later(1, self.listen, sock)
                return
            if self.open >= MAX_OPEN or self.of_ip[address[0]] >= MAX_OPEN_IP:
                self.count["too_many"] += 1
                self.end(conn)
                continue
            conn.setblocking(False)
            try:  # they have said by now what they want (see listener)
                first = conn.recv(65536)
                hello = client_hello(first)
                if not first or hello[0] and self.away(hello, address[0]):
                    self.end(conn)
                    continue
            except BlockingIOError:
                first, hello = b"", (False, None, 0)
            except (OSError, ValueError) as exc:
                self.count["broken_" + type(exc).__name__] += 1
                self.end(conn)
                continue
            task = loop.create_task(self.connection(conn, address[0], first, hello))
            self.tasks.add(task)
            task.add_done_callback(self.tasks.discard)

    async def connection(self, conn, ip, first, hello):
        self.open += 1
        self.of_ip[ip] += 1
        writer = None
        try:
            loop = asyncio.get_running_loop()
            reader = asyncio.StreamReader()
            protocol = asyncio.StreamReaderProtocol(reader)
            transport, _ = await loop.connect_accepted_socket(lambda: protocol, conn)
            writer = asyncio.StreamWriter(transport, protocol, reader, loop)
            if not hello[0]:
                first, *hello = await asyncio.wait_for(self.hello(reader, first), HELLO_S)
                hello = (True, *hello)
                if self.away(hello, ip):
                    return
            if hello[1] in self.contexts:
                await asyncio.wait_for(self.visitor(reader, writer, first, hello[1], ip), IDLE_S)
            else:
                self.count["passed_on"] += 1
                await self.pass_on(reader, writer, first)
        except (Refused, ValueError, OSError, ssl.SSLError, asyncio.TimeoutError, asyncio.IncompleteReadError) as exc:
            self.count["broken_" + type(exc).__name__] += 1
        finally:
            self.open -= 1
            self.of_ip[ip] -= 1
            if not self.of_ip[ip]:
                del self.of_ip[ip]
            if writer:
                self.drop(writer)
            else:
                self.end(conn)

    def away(self, hello, ip):
        """Is this connection turned away? (Before the encryption, which is most of the work.)"""
        if hello[1] not in self.contexts or not self.crowded(hello[2], ip_key(ip), time.monotonic()):
            return False
        self.count["crowded_out"] += 1
        return True

    def crowded(self, kind, key, now):
        """A wave: more new connections than can be answered. A scraper may look exactly like a browser up to here. But it uses an address
        once or a few times, and a browser comes back until it gets in: by itself, or when the page is loaded again. So the first BUSY
        connections in a second are answered in any case, and up to three times as many the more reason there is to: a kind of client
        the wave does not consist of, an address that was turned away, one that was turned away more often than others, and above all
        one that got the task a moment ago and now brings the solution. An address that comes all the time and never solves it is last."""
        if int(now) != self.second:
            self.second, self.answers = int(now), 0
            self.kinds.clear()
        self.kinds[kind] += 1
        last, refused, answered, times = self.seen.pop(key, (now, 0, 0, 0))
        if now - last >= AGAIN_S:
            refused = answered = times = 0
        reason = min(refused, 3) + 1 if refused else 1 if self.kinds[kind] <= SHARE else 0
        if 0 < answered <= 3 and now - last < SOLVE_S:
            reason = 4
        if times >= PATIENCE:
            reason = -1
        away = self.answers >= BUSY + reason * BUSY // 2
        if away:
            refused += 1
        else:
            self.answers, refused, answered = self.answers + 1, 0, answered + 1
        self.seen[key] = (now, refused, answered, times + 1)
        if len(self.seen) > MAX_SEEN:
            self.seen.popitem(last=False)
        return away

    @staticmethod
    def end(conn):
        """Like drop, for a connection that was not set up yet."""
        try:
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        except OSError:
            pass
        conn.close()

    @staticmethod
    def drop(writer):
        """Ends a connection at once: a reset leaves nothing behind in the kernel that waits for a visitor who is gone."""
        sock = writer.get_extra_info("socket")
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        except (OSError, AttributeError):
            pass
        writer.transport.abort()

    @staticmethod
    async def hello(reader, data=b""):
        while True:
            more = await reader.read(65536)
            if not more:
                raise Refused("gone")
            data += more
            complete, name, kind = client_hello(data)
            if complete:
                return data, name, kind

    def source(self, ip):
        """The address towards Apache: every visitor has one of his own. A firewall that limits the connections of an address (connlimit)
        would otherwise count all visitors as one."""
        net = ipaddress.ip_network(self.conf["source"])
        if net.num_addresses == 1:
            return str(net[0])
        n = int.from_bytes(hashlib.sha256(ip_key(ip).encode()).digest()[:4], "big")
        return str(net[1 + n % (net.num_addresses - 2)])

    async def as_visitor(self, peer):
        """A connection from the visitor's address to the web server on this machine: it needs to know nothing about this program."""
        v6 = ":" in peer[0]
        s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.setblocking(False)
            transparent(s, v6)
            s.bind((peer[0], 0, 0, peer[3]) if v6 else (peer[0], 0))
            host, port = self.conf.get("upstream") or [WEB6 if v6 else WEB4, 443]
            await asyncio.wait_for(asyncio.get_running_loop().sock_connect(s, (host, port)), 10)
            return await asyncio.open_connection(sock=s)
        except BaseException:
            s.close()
            raise

    async def upstream(self, writer):
        """A connection to the web server that says whose it is. An IPv4 visitor's goes to the address the visitor wanted."""
        peer, own = writer.get_extra_info("peername"), writer.get_extra_info("sockname")
        if self.conf.get("server") == "nginx":
            return await self.as_visitor(peer)
        host, port = self.conf.get("upstream") or ["", 443]
        if not host:
            host = own[0] if ":" not in own[0] else "127.0.0.1"
        r, w = await asyncio.wait_for(asyncio.open_connection(host, port, local_addr=(self.source(peer[0]), 0)), 10)
        w.write(("PROXY TCP%d %s %s %d %d\r\n" % (6 if ":" in peer[0] else 4, peer[0].partition("%")[0], own[0].partition("%")[0],
                                                 peer[1], own[1])).encode())
        return r, w

    async def pass_on(self, reader, writer, first):
        r, w = await self.upstream(writer)
        try:
            w.write(first)
            await self.both(self.copy(reader, w), self.copy(r, writer))
        finally:
            w.transport.abort()

    @staticmethod
    async def both(*ways):
        """Until both directions have ended, or one has failed."""
        tasks = [asyncio.ensure_future(x) for x in ways]
        try:
            await asyncio.gather(*tasks)
        finally:
            for t in tasks:
                t.cancel()

    @staticmethod
    async def copy(reader, writer):
        while True:
            data = await asyncio.wait_for(reader.read(262144), IDLE_S)
            if not data:
                break
            writer.write(data)
            await writer.drain()
        try:
            if writer.can_write_eof():
                writer.write_eof()
                await writer.drain()
        except OSError:  # this side has gone already (nginx closes as soon as it has answered): there is nobody left to tell
            pass

    async def visitor(self, reader, writer, first, name, ip):
        async def request():
            tls = Tls(reader, writer, self.contexts[name], first)
            await tls.handshake()
            data = b""
            while b"\r\n\r\n" not in data:
                more = await tls.read()
                if not more or len(data) > MAX_HEAD:
                    raise Refused("no request")
                data += more
            return (tls, *data.split(b"\r\n\r\n", 1))
        tls, head, rest = await asyncio.wait_for(request(), REQUEST_S)
        method, target, names, lines = parse_head(head)
        path, _, query = target.partition("?")
        if re.sub(r":\d+$", "", names.get("host", "")).lower().rstrip(".") != name:
            return await self.answer(tls, reader, "421 Misdirected Request", "Wrong host\n")
        if self.is_open(path):
            self.count["open_path"] += 1
            return await self.forward(tls, writer, name, head.split(b"\r\n", 1)[0], lines, rest)
        agent, key, now = names.get("user-agent", ""), ip_key(ip), int(time.time())
        if path == CHECK_PATH:
            q = dict(x.partition("=")[::2] for x in query.split("&"))
            if not self.checks.solved(q.get("c", ""), q.get("n", ""), now) or not await self.firewall.trust(key):
                self.count["failed"] += 1
                return await self.answer(tls, reader, "403 Forbidden", "The check failed\n")
            self.count["passed"] += 1
            cookie = self.checks.cookie(agent, now)
            self.checks.known(cookie, agent, key, now)
            return await self.answer(tls, reader, "204 No Content", "", "Set-Cookie: %s=%s; Path=/; Max-Age=%d; Secure; HttpOnly; SameSite=Lax" %
                                     (COOKIE, cookie, self.checks.cookie_s))
        m = re.search(r"(?:^|;\s*)%s=(\d{1,12}\.[0-9a-f]{16}\.[0-9a-f]{32})(?:;|$)" % COOKIE, names.get("cookie", ""))
        if m and self.checks.known(m.group(1), agent, key, now) and await self.firewall.trust(key):
            self.count["returning"] += 1  # the same request again (307 keeps a form that was sent): it now reaches the web server
            return await self.answer(tls, reader, "307 Temporary Redirect", "", "Location: https://%s%s" % (names["host"], target))
        self.count["asked"] += 1
        if names.get("sec-fetch-dest", "document") not in ("document", "iframe", "frame"):  # a picture on another site: no page is shown
            return await self.answer(tls, reader, "503 Service Unavailable", "Open the site itself first\n", "Retry-After: 60")
        nonce = base64.b64encode(secrets.token_bytes(12)).decode()
        page = PAGE.replace("@NONCE@", nonce).replace("@TASK@", self.checks.task(now)).replace("@BITS@", str(self.checks.bits))
        await self.answer(tls, reader, "503 Service Unavailable", page if method != "HEAD" else "", "Retry-After: 60",
                          "Content-Security-Policy: default-src 'none'; script-src 'nonce-%s'; style-src 'nonce-%s'; connect-src 'self'; "
                          "base-uri 'none'; form-action 'none'" % (nonce, nonce), html=True)

    def is_open(self, path):
        """Paths without a check. The web server must understand the path as it is read here: nothing encoded, no way up."""
        return bool(PLAIN_PATH.match(path)) and "//" not in path and not {".", ".."} & set(path.split("/")) and \
            any(path.startswith(p) if p.endswith("/") else path == p for p in self.open_paths)

    async def forward(self, tls, writer, name, first, lines, rest):
        """One request to the web server and its answer (it closes the connection: a second request in it is never read)."""
        r, w = await self.upstream(writer)
        try:
            inner = Tls(r, w, self.inner, name=name)
            await asyncio.wait_for(inner.handshake(), REQUEST_S)
            keep = [x for x in lines if x.partition(":")[0].lower() not in ("connection", "keep-alive", "proxy-connection", "upgrade", "http2-settings")]
            await inner.write(first + b"\r\n" + "\r\n".join([*keep, "Connection: close"]).encode("latin-1") + b"\r\n\r\n" + rest)

            async def up():
                while data := await asyncio.wait_for(tls.read(), IDLE_S):
                    await inner.write(data)

            async def down():
                while data := await asyncio.wait_for(inner.read(), IDLE_S):
                    await tls.write(data)
                await tls.end()
            sending = asyncio.ensure_future(up())
            try:
                await down()
            finally:
                sending.cancel()
        finally:
            w.transport.abort()

    @staticmethod
    async def answer(tls, reader, status, body, *headers, html=False):
        data = body.encode()
        head = ["HTTP/1.1 " + status, MARK + ": visitor-check", "Cache-Control: no-store", "Connection: close", *headers]
        if not status.startswith("204"):
            head += ["Content-Type: text/%s; charset=utf-8" % ("html" if html else "plain"), "Content-Length: %d" % len(data)]
        await asyncio.wait_for(tls.write(("\r\n".join(head) + "\r\n\r\n").encode("latin-1") + data), REQUEST_S)
        await tls.end()
        end = time.monotonic() + LINGER_S  # until the visitor has it: a reset would throw away what is still on its way
        while (left := end - time.monotonic()) > 0:
            try:
                if not await asyncio.wait_for(reader.read(65536), left):
                    break
            except asyncio.TimeoutError:
                break


# -------------------------------------------------------------------------------------------------------------- service

def transparent(s, v6):
    """The socket may use addresses that are not this machine's (IP_TRANSPARENT, IPV6_TRANSPARENT)."""
    s.setsockopt(socket.IPPROTO_IPV6 if v6 else socket.IPPROTO_IP, 75 if v6 else 19, 1)


async def routes():
    """The web server's answers to a visitor's address come back to this program: what is sent from WEB4 and WEB6 stays on this machine.
    Again and again, because systemd-networkd removes what it does not know. False: the rule is not there."""
    there = True
    for family, source in (("-4", WEB4), ("-6", WEB6)):
        for args, text in ((["-force", "-batch", "-"], "route replace local default dev lo table %d\nrule add from %s iif lo lookup %d pref %d\n" %
                            (ROUTES, source, ROUTES, ROUTES)), (["rule", "show"], "")):
            try:
                p = await asyncio.create_subprocess_exec("ip", family, *args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                out = (await asyncio.wait_for(p.communicate(text.encode()), 20))[0].decode()
            except (OSError, asyncio.TimeoutError) as exc:
                log("ip: %r" % exc)
                out = ""
        there = there and (family == "-6" or source in out)
    return there


def listener(address, port, foreign):
    v6 = ":" in address
    s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if v6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    if hasattr(socket, "TCP_DEFER_ACCEPT"):  # a connection is shown when the visitor has said something: then it can be judged at once
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_DEFER_ACCEPT, HELLO_S)
    if foreign:  # takes connections to any address
        transparent(s, v6)
    s.bind((address, port))
    return s


def tell_systemd(text):
    path = os.environ.get("NOTIFY_SOCKET")
    if path:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            try:
                s.sendto(text.encode(), "\0" + path[1:] if path[0] == "@" else path)
            except OSError:
                pass


def load_secret(path):
    try:
        with open(path, "rb") as f:
            data = f.read()
        if len(data) >= 32:
            return data
    except FileNotFoundError:
        pass
    data = secrets.token_bytes(32)
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
        f.write(data)
    return data


async def serve(conf):
    state, run = os.environ.get("STATE_DIRECTORY", "/var/lib/novashield-visitors"), os.environ.get("RUNTIME_DIRECTORY", "")
    firewall = Firewall(int(conf.get("trust_s", 86400)))
    gate = Gate(conf, load_secret(os.path.join(state, "secret")), firewall)
    nginx = conf.get("server") == "nginx"
    if not gate.load_certificates():
        return 1
    if nginx and not await routes():
        log("the way back from the web server could not be set up (ip rule)")
        return 1
    servers = []
    for address in ("127.0.0.1", "::1"):
        try:
            servers.append(listener(address, conf["port"], True))
        except OSError as exc:
            log("%s: %s" % (address, exc))
            if address == "127.0.0.1":
                return 1
    for s in servers:
        gate.listen(s)
    if not await firewall.load():
        return 1
    worker, stop = asyncio.ensure_future(firewall.run()), asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(sig, stop.set)
    log("checks the visitors of " + ", ".join(sorted(gate.sites)))
    tell_systemd("READY=1")
    n, before, began = 0, collections.Counter(), int(time.time())
    while not stop.is_set() and not worker.done():
        try:
            await asyncio.wait_for(stop.wait(), 10)
        except asyncio.TimeoutError:
            pass
        n += 1
        tell_systemd("WATCHDOG=1")
        gate.checks.tidy(int(time.time()))
        if nginx:
            await routes()
        if run:
            tmp = os.path.join(run, "status.new")
            with open(tmp, "w") as f:
                json.dump({"since": began, "at": int(time.time()), "open": gate.open, **gate.count}, f)
            os.replace(tmp, os.path.join(run, "status.json"))
        if n % 6 == 0:
            gate.load_certificates()
            await firewall.watch()
        if n % 360 == 0:
            new, before = gate.count - before, collections.Counter(gate.count)
            log("last hour: %d page(s) of the check shown, %d visitor(s) passed, %d came back" % (new["asked"], new["passed"], new["returning"]))
    for s in servers:
        asyncio.get_running_loop().remove_reader(s)
        s.close()
    if worker.done():
        log("stopped: %r" % worker.exception())
        return 1
    return 0


# --------------------------------------------------------------------------------------------------------- installation

def certificates(hosts, roots=("/etc/apache2", "/etc/httpd"), nginx=None):
    """The certificate and key that the web server has for each host (missing: none that is valid for it). Files that name the host come
    first. `nginx`: what "nginx -T" prints, then it is about nginx."""
    files, line = {}, r'^[ \t]*SSLCertificate(Key)?File[ \t]+"?([^"\s]+)'
    if nginx is not None:
        parts = re.split(r"^# configuration file (.*):$", nginx, flags=re.M)
        files = {path: re.sub(r"(^|\s)#.*", "", text) for path, text in zip(parts[1::2], parts[2::2])}
        line = r"""(?:^|[\s;{}])ssl_certificate(_key)?\s+["']?([^"';\s]+)"""
        roots = ()
    for root in roots:
        for folder, _, names in os.walk(root):
            if os.path.basename(folder) not in ("sites-available", "conf-available", "mods-available"):  # (what is switched on is linked)
                for name in names:
                    path = os.path.join(folder, name)
                    try:
                        with open(path, encoding="utf-8", errors="replace") as f:
                            files[path] = f.read(1 << 20)
                    except OSError:
                        pass
    out = {}
    for host in hosts:
        for path in sorted(files, key=lambda x: (host not in files[x].lower(), x)):
            cert = key = None
            for is_key, value in re.findall(line, files[path], re.M | re.I):
                if nginx is not None:
                    value = os.path.join("/etc/nginx", value)
                if is_key:
                    key = value
                else:
                    cert, key = value, key if nginx is not None else value  # (Apache: without a line of its own the key is in the same file)
                if host not in out and cert and key and _valid(host, cert, key):
                    out[host] = {"cert": cert, "key": key}
    return out


def _valid(host, cert, key):
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key)
        said = [subprocess.run(["openssl", "x509", "-noout", *check, "-in", cert], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20)
                for check in (["-checkend", "0"], ["-checkhost", host])]  # (together only the first one is looked at)
    except (OSError, ssl.SSLError, subprocess.TimeoutExpired):
        return False
    return said[0].returncode == 0 and b"does match certificate" in said[1].stdout


# ----------------------------------------------------------------------------------------------------------------- test

def solve(task):
    bits = int(task.split(".")[2])
    n = 0
    while int.from_bytes(hashlib.sha256(("%s:%d" % (task, n)).encode()).digest()[:4], "big") >> (32 - bits):
        n += 1
    return n


def ask(host, address, port, target="/", cookie=""):
    """(status, headers, body) of one request, with a name for the browser that no rule refuses. The certificate is not checked."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    with socket.create_connection((address, port), 10) as raw, ctx.wrap_socket(raw, server_hostname=host) as s:
        s.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: NovaShield-Monitor/1.0\r\nAccept: */*\r\nConnection: close\r\n%s\r\n" %
                   (target, host, "Cookie: %s\r\n" % cookie if cookie else "")).encode())
        data = b""
        while len(data) < 1 << 20:
            try:
                more = s.recv(65536)
            except (ConnectionResetError, ssl.SSLError):
                break
            if not more:
                break
            data += more
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    if not re.match(r"^HTTP/1\.\d \d{3}", lines[0]):
        raise OSError("no answer")
    return int(lines[0].split()[1]), {k.lower(): v.strip() for k, _, v in (x.partition(":") for x in lines[1:])}, body.decode("utf-8", "replace")


def test(host, address, others, port=443):
    """What a stranger sees. Raises AssertionError or OSError with what is wrong."""
    for other in others:
        status, headers, _ = ask(other, address, port)
        assert MARK.lower() not in headers, "%s is checked, too" % other
        log("%s: passed on (HTTP %d)" % (other, status))
    status, headers, page = ask(host, address, port)
    assert headers.get(MARK.lower()) == "visitor-check", "%s is not checked (HTTP %d)" % (host, status)
    task = re.search(r'c="([0-9a-f.]+)"', page)
    assert task, "the page of the check has no task"
    status, headers, _ = ask(host, address, port, "%s?c=%s&n=%d" % (CHECK_PATH, task.group(1), solve(task.group(1))))
    assert status == 204, "the solved task was refused (HTTP %d)" % status
    status, headers, _ = ask(host, address, port, cookie=headers["set-cookie"].partition(";")[0])
    assert MARK.lower() not in headers, "a visitor who passed still gets the check (HTTP %d)" % status
    log("%s: a stranger is checked, and gets in after it (HTTP %d)" % (host, status))


def main(argv):
    if argv[:1] == ["--certificates"]:
        nginx = sys.stdin.read() if argv[1:2] == ["--nginx"] else None  # nginx -T | visitor-gate.py --certificates --nginx HOST ...
        print(json.dumps(certificates(argv[1 if nginx is None else 2:], nginx=nginx)))
        return 0
    if argv[:1] == ["--test"]:
        try:
            test(argv[1], argv[2], argv[3:])
            return 0
        except (AssertionError, OSError) as exc:
            log("test failed: %s" % (exc or type(exc).__name__))
            return 1
    with open(argv[0] if argv else CONF) as f:
        conf = json.load(f)
    return asyncio.run(serve(conf))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
