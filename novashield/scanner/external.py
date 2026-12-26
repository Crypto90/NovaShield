# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Network-side checks run from the NovaShield instance: open ports, TLS, HTTP headers, leaked files."""
from __future__ import annotations

import asyncio
import re
import socket
import time
import warnings
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Awaitable, Iterable

import httpx

from .. import selfaddr, traps
from ..netutil import Client, ip_obj

SCAN_PORTS = sorted({
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587, 873, 993, 995, 1433, 1521, 2049, 2375,
    2376, 2379, 2380, 3000, 3306, 3389, 4369, 5000, 5432, 5601, 5672, 5900, 5984, 6379, 6443, 7001, 8000, 8080,
    8086, 8443, 8500, 8888, 9000, 9042, 9090, 9100, 9200, 9300, 9443, 10250, 11211, 15672, 27017, 27018, 28017,
    50070,
})
UA = "NovaShield-Scanner/0.1 (+security self-assessment)"
SCAN_S, PORTS_S = 240, 90  # the whole external scan, and its port scan: whatever does not answer by then is left out
PROBE_BYTES = 65536  # of every page or file that is read
# blocking TLS and SMB checks have threads of their own: the default pool also resolves names and reads the live logs
TLS_POOL = ThreadPoolExecutor(8, thread_name_prefix="tls-check")


async def tcp_open(host: str, port: int, timeout: float = 2.5) -> bool:
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return False
    selfaddr.record(writer.get_extra_info("sockname"))  # NovaShield's own source address - never an attacker
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), 1)
    except Exception:  # noqa: BLE001
        pass
    return True


async def _until(end: float, jobs: Iterable[Awaitable[Any]]) -> tuple[list[Any], int]:
    """Results of the jobs that are done by ``end`` (monotonic time), in order, and how many were given up."""
    tasks = [asyncio.ensure_future(j) for j in jobs]
    if not tasks:
        return [], 0
    try:
        done, late = await asyncio.wait(tasks, timeout=max(0.0, end - time.monotonic()))
    finally:
        for t in tasks:
            t.cancel()
    return [t.result() for t in tasks if t in done], len(late)


async def scan_ports(host: str, ports: list[int], end: float, concurrency: int = 64) -> tuple[list[int], int]:
    """(open ports, number of ports not reached in time)."""
    sem = asyncio.Semaphore(concurrency)

    async def one(p: int) -> int | None:
        async with sem:
            return p if await tcp_open(host, p) else None

    res, late = await _until(end, (one(p) for p in sorted(set(ports))))
    return [p for p in res if p is not None], late


def _cert_name(parts: Any) -> str:
    try:
        return ", ".join(f"{k}={v}" for rdn in parts for (k, v) in rdn)
    except Exception:  # noqa: BLE001
        return ""


# TLS on ports other than HTTPS: implicit TLS, or STARTTLS after a short plaintext dialog
TLS_PORTS: dict[int, str | None] = {465: None, 636: None, 853: None, 993: None, 995: None, 5986: None, 6443: None,
                                    8443: None, 9443: None, 25: "smtp", 587: "smtp", 143: "imap", 110: "pop3"}


def _left(end: float) -> float:
    """Seconds until ``end`` (monotonic time) for the next socket call; raises TimeoutError when it has passed."""
    left = end - time.monotonic()
    if left <= 0:
        raise TimeoutError("timed out")
    return left


def _readline(sock: socket.socket, end: float, limit: int = 4096) -> bytes:
    buf = b""
    while not buf.endswith(b"\n") and len(buf) < limit:
        sock.settimeout(_left(end))
        ch = sock.recv(1)
        if not ch:
            break
        buf += ch
    return buf


def _reply(sock: socket.socket, end: float, max_lines: int = 100) -> bytes:
    """One SMTP reply: every line up to the one without "-" after the code."""
    lines = []
    for _ in range(max_lines):
        lines.append(_readline(sock, end))
        if lines[-1][3:4] != b"-":
            return b"".join(lines)
    raise ssl.SSLError("the server's reply does not end")


def _starttls(sock: socket.socket, proto: str, end: float) -> None:
    """Plaintext preamble that switches a mail connection to TLS. Raises if the server does not offer it by ``end``."""
    if proto == "smtp":
        _reply(sock, end)
        sock.sendall(b"EHLO novashield.check\r\n")
        if b"STARTTLS" not in _reply(sock, end).upper():
            raise ssl.SSLError("server does not offer STARTTLS")
        sock.sendall(b"STARTTLS\r\n")
        if not _readline(sock, end).startswith(b"220"):
            raise ssl.SSLError("STARTTLS refused")
    elif proto == "imap":
        _readline(sock, end)
        sock.sendall(b"a1 STARTTLS\r\n")
        if b"OK" not in _readline(sock, end).upper():
            raise ssl.SSLError("STARTTLS refused")
    elif proto == "pop3":
        _readline(sock, end)
        sock.sendall(b"STLS\r\n")
        if not _readline(sock, end).startswith(b"+OK"):
            raise ssl.SSLError("STLS refused")


def _cert_details(der: bytes) -> dict[str, Any]:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

    c = x509.load_der_x509_certificate(der)
    key = c.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        ktype, bits = "RSA", key.key_size
    elif isinstance(key, ec.EllipticCurvePublicKey):
        ktype, bits = f"EC {key.curve.name}", key.key_size
    elif isinstance(key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        ktype, bits = type(key).__name__.replace("PublicKey", ""), 256
    elif isinstance(key, dsa.DSAPublicKey):
        ktype, bits = "DSA", key.key_size
    else:
        ktype, bits = type(key).__name__, 0
    try:
        sans = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    sig = c.signature_hash_algorithm.name if c.signature_hash_algorithm else ""
    return {"not_after": c.not_valid_after_utc.strftime("%b %d %H:%M:%S %Y GMT"), "subject": c.subject.rfc4514_string(),
            "issuer": c.issuer.rfc4514_string(), "key": ktype, "key_bits": bits, "sig_hash": sig, "sans": sans[:20],
            "self_signed": c.issuer == c.subject}


def _connect(host: str, port: int, timeout: float, end: float, starttls: str | None) -> socket.socket:
    """A connection ready for the TLS handshake, which gets the time that is left (at most twice ``timeout``)."""
    sock = socket.create_connection((host, port), timeout=min(timeout, _left(end)))
    try:
        end = min(end, time.monotonic() + 2 * timeout)  # mail servers may let a client wait for the greeting
        if starttls:
            _starttls(sock, starttls, end)
        sock.settimeout(_left(end))  # Python applies it to the whole handshake
        return sock
    except BaseException:
        sock.close()
        raise


def _tls_handshake(host: str, port: int, sni: str | None, verify: bool, timeout: float, end: float,
                   starttls: str | None = None) -> dict[str, Any]:
    ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()  # noqa: S323
    if verify and not sni:
        ctx.check_hostname = False  # only an IP to talk to: verify the chain, the name cannot be checked
    with _connect(host, port, timeout, end, starttls) as sock:
        with ctx.wrap_socket(sock, server_hostname=sni if sni else None) as ss:
            info: dict[str, Any] = {"protocol": ss.version(), "cipher": (ss.cipher() or [""])[0]}
            der = ss.getpeercert(binary_form=True)
            if der:
                info.update(_cert_details(der))
            return info


def _legacy_versions(host: str, port: int, sni: str | None, timeout: float, end: float, starttls: str | None = None) -> list[str]:
    accepted = []
    for name, ver in (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            ctx = ssl._create_unverified_context()  # noqa: S323
            ctx.set_ciphers("ALL:@SECLEVEL=0")
            with warnings.catch_warnings():  # probing deprecated versions on purpose
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = ver
                ctx.maximum_version = ver
            with _connect(host, port, timeout, end, starttls) as sock:
                with ctx.wrap_socket(sock, server_hostname=sni) as ss:
                    if ss.version() in ("TLSv1", "TLSv1.1"):
                        accepted.append(name)
        except (OSError, ssl.SSLError, ValueError):
            continue
    return accepted


def tls_info(host: str, port: int, sni: str | None, timeout: float = 8, starttls: str | None = None) -> dict[str, Any]:
    """Certificate and TLS versions of a port. Up to four connections, together at most five times ``timeout``."""
    end = time.monotonic() + 5 * timeout
    out: dict[str, Any] = {"host": sni or host, "port": port, "hostname_checked": bool(sni)}
    if starttls:
        out["starttls"] = starttls
    try:
        out.update(_tls_handshake(host, port, sni, True, timeout, end, starttls))
        out["valid"] = True
    except ssl.SSLCertVerificationError as exc:
        out["valid"] = False
        out["verify_error"] = exc.verify_message or str(exc)
        try:
            out.update(_tls_handshake(host, port, sni, False, timeout, end, starttls))
        except Exception as exc2:  # noqa: BLE001
            out["error"] = str(exc2)
    except Exception as exc:  # noqa: BLE001
        out["valid"] = False
        out["error"] = str(exc) or type(exc).__name__
        return out
    if out.get("not_after"):
        try:
            exp = datetime.strptime(out["not_after"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            out["days_left"] = (exp - datetime.now(timezone.utc)).days
        except ValueError:
            pass
    out["legacy_tls"] = _legacy_versions(host, port, sni, timeout, end, starttls)
    return out


def _parse_cookies(headers: httpx.Headers) -> list[dict[str, Any]]:
    out = []
    for raw in headers.get_list("set-cookie")[:50]:
        name = raw.split("=", 1)[0].strip()
        attrs = raw.lower()
        out.append({"name": name, "secure": "; secure" in attrs, "httponly": "httponly" in attrs,
                    "samesite": "samesite" in attrs})
    return out


def _request(url: str, ip: str | None) -> dict[str, Any]:
    """Arguments of a GET request. With ``ip`` it goes to exactly that address, whatever the name in the URL resolves to now."""
    u = httpx.URL(url)
    if not ip:
        return {"method": "GET", "url": u, "follow_redirects": False}
    return {"method": "GET", "url": u.copy_with(host=ip), "headers": {"Host": u.netloc.decode("ascii")},
            "extensions": {"sni_hostname": u.raw_host.decode("ascii")}, "follow_redirects": False}


def user_agent(tag: str) -> str:
    """The scanner's user agent with the tag of one scan (selfaddr.scan_window)."""
    return f"{UA[:-1]}; {tag})" if tag else UA


# a website: host (an IPv6 address stands in brackets) and port
SITE = re.compile(r"(?:https?://)?(?:\[([^\]]+)\]|([^:/?#]+))(?::(\d{1,5}))?(?:[/?#]|$)")


def _site(target: str) -> str:
    """An address or a website as it can stand in a URL."""
    a = target.strip().strip("[]")
    return f"[{a}]" if "://" not in a and (a.count(":") > 1 or "%" in a) and "/" not in a and "]" not in a else target.strip()


def _name(host: str) -> str | None:
    """The host when it is a name: a certificate can be checked for it."""
    return host if host and ":" not in host and ip_obj(host) is None else None


def _root(url: str) -> str:
    """Where the files of a website are looked for: its address without a query and without the slash at the end."""
    return str(httpx.URL(url).copy_with(query=None, fragment=None)).rstrip("/")


async def http_info(client: httpx.AsyncClient, url: str, ip: str | None = None) -> dict[str, Any]:
    try:
        async with client.stream(**_request(url, ip)) as r:  # status and headers only, the page is not read
            return {"url": url, "status": r.status_code, "headers": dict(r.headers), "cookies": _parse_cookies(r.headers)}
    except Exception as exc:  # noqa: BLE001
        return {"url": url, "error": str(exc) or type(exc).__name__}


# Paths bots probe all day. Each has a validator so "soft 404" pages are not false positives. The patterns take the same time
# for every content of a file: nothing in them can run over several lines or start again at every character of a long one.
SENSITIVE_PATHS: list[tuple[str, Any]] = [
    ("/.env", re.compile(rb"^[ \t]*[A-Z][A-Z0-9_]{2,}[ \t]*=", re.M)),
    ("/.git/HEAD", re.compile(rb"^ref: refs/")),
    ("/.git/config", re.compile(rb"\[core\]")),
    ("/.svn/entries", re.compile(rb"^\d+\s*$|dir\n", re.M)),
    ("/.DS_Store", re.compile(rb"^\x00\x00\x00\x01Bud1")),
    ("/.aws/credentials", re.compile(rb"aws_access_key_id", re.I)),
    ("/.ssh/id_rsa", re.compile(rb"PRIVATE KEY")),
    ("/.htpasswd", re.compile(rb"^[^:\s<]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|\$6\$)", re.M)),
    ("/.npmrc", re.compile(rb"_authToken")),
    ("/wp-config.php.bak", re.compile(rb"DB_PASSWORD")),
    ("/wp-config.php~", re.compile(rb"DB_PASSWORD")),
    ("/wp-config.php.save", re.compile(rb"DB_PASSWORD")),
    ("/wp-config.old", re.compile(rb"DB_PASSWORD")),
    ("/config.php.bak", re.compile(rb"<\?php")),
    ("/backup.sql", re.compile(rb"CREATE TABLE|INSERT INTO", re.I)),
    ("/dump.sql", re.compile(rb"CREATE TABLE|INSERT INTO", re.I)),
    ("/database.sql", re.compile(rb"CREATE TABLE|INSERT INTO", re.I)),
    ("/db.sql", re.compile(rb"CREATE TABLE|INSERT INTO", re.I)),
    ("/backup.zip", re.compile(rb"^PK\x03\x04")),
    ("/backup.tar.gz", re.compile(rb"^\x1f\x8b")),
    ("/site.zip", re.compile(rb"^PK\x03\x04")),
    ("/phpinfo.php", re.compile(rb"<title>PHP \d|phpinfo\(\)")),
    ("/info.php", re.compile(rb"<title>PHP \d|phpinfo\(\)")),
    ("/server-status", re.compile(rb"Apache Server Status")),
    ("/docker-compose.yml", re.compile(rb"^services:\s*$", re.M)),
    ("/actuator/env", re.compile(rb"propertySources|activeProfiles")),
    ("/.vscode/sftp.json", re.compile(rb"\"password\"|\"host\"")),
    ("/storage/logs/laravel.log", re.compile(rb"\[\d{4}-\d{2}-\d{2} [^\]\n]{0,40}\] \w{1,40}\.(ERROR|INFO)")),
]


FILES = tuple(path for path, _ in SENSITIVE_PATHS)  # what a scan asks a website for besides its start page


async def probe_sensitive(client: httpx.AsyncClient, base: str, ip: str | None = None) -> list[dict[str, Any]]:
    found = []
    root = _root(base)
    sem = asyncio.Semaphore(6)

    async def one(path: str, validator: re.Pattern) -> None:
        async with sem:
            try:
                async with client.stream(**_request(root + path, ip)) as r:
                    if r.status_code != 200:
                        return
                    body = await r.aread()  # the client reads at most PROBE_BYTES
                    ctype = r.headers.get("content-type", "")
                    if validator.search(body) and not (b"<html" in body[:500].lower() and "html" in ctype and path not in ("/phpinfo.php", "/info.php", "/server-status")):
                        if traps.is_bait_body(body):
                            return  # NovaShield's own fake file
                        found.append({"url": root + path, "status": r.status_code, "size": len(body)})
            except Exception:  # noqa: BLE001
                return

    await asyncio.gather(*(one(p, v) for p, v in SENSITIVE_PATHS))
    return found


def _smb1_negotiate() -> bytes:
    dialects = b"\x02NT LM 0.12\x00"  # SMB1 only - an SMB2/3-only server refuses or closes
    header = (b"\xffSMB" + b"\x72" + b"\x00" * 4 + b"\x18" + b"\x01\xc0" + b"\x00" * 2 + b"\x00" * 8 + b"\x00" * 2
              + b"\xff\xff" + b"\xfe\xff" + b"\x00\x00" + b"\x00\x00")
    body = b"\x00" + len(dialects).to_bytes(2, "little") + dialects
    msg = header + body
    return b"\x00" + len(msg).to_bytes(3, "big") + msg


def smb1_enabled(host: str, port: int = 445, timeout: float = 5) -> bool | None:
    """True if the server accepts the SMB1 dialect (insecure by design: no encryption, EternalBlue/WannaCry class).
    False if it refuses SMB1, None if it could not be determined."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            end = time.monotonic() + timeout
            sock.sendall(_smb1_negotiate())
            data = b""
            while len(data) < 39:
                sock.settimeout(_left(end))
                chunk = sock.recv(512)
                if not chunk:
                    break
                data += chunk
    except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
        return False  # Windows with SMB1 disabled resets the connection
    except OSError:
        return None  # unreachable, refused or timed out: unknown
    if len(data) < 8:
        return False if data == b"" else None  # closed without an answer = SMB1 refused
    if data[4:8] == b"\xfeSMB":
        return False
    if data[4:8] != b"\xffSMB" or data[8] != 0x72 or len(data) < 39:
        return None
    status = int.from_bytes(data[9:13], "little")
    dialect = int.from_bytes(data[37:39], "little")
    return status == 0 and data[36] >= 1 and dialect != 0xFFFF


async def _reachable(name: str, ips: list[str]) -> tuple[str, str]:
    """(name, the first of its addresses that answers on a web port)."""
    for ip in ips[:4]:
        if await tcp_open(ip, 443) or await tcp_open(ip, 80):
            return name, ip
    return name, ips[0]


async def external_scan(address: str, extra_ports: list[int], expected_ports: list[int], web_targets: list[str],
                        probe_files: bool = True, pins: dict[str, list[str]] | None = None, ua: str = UA) -> dict[str, Any]:
    """web_targets: hostnames/URLs to check over HTTP(S) in addition to the address. ``pins``: addresses for host names
    among them - these are checked only there. Takes at most SCAN_S; "incomplete" says what was left out then."""
    loop = asyncio.get_running_loop()
    end = time.monotonic() + SCAN_S
    address = address.strip("[]")
    open_ports, late = await scan_ports(address, SCAN_PORTS + list(extra_ports) + list(expected_ports), time.monotonic() + PORTS_S)
    result: dict[str, Any] = {"address": address, "open_ports": open_ports, "expected_ports": expected_ports,
                              "tls": [], "http": [], "sensitive_files": [], "sensitive_probed": 0}
    missing = [f"{late} ports"] if late else []
    if 445 in open_ports:
        result["smb1"] = next(iter((await _until(end, [loop.run_in_executor(TLS_POOL, smb1_enabled, address, 445, 6)]))[0]), None)
    pins = pins or {}
    pinned = {n: ips[0] for n, ips in pins.items()}
    pinned.update((await _until(end, (_reachable(n, ips) for n, ips in pins.items() if len(ips) > 1)))[0])
    bases: dict[str, str | None] = {}  # URL -> the address it is checked at, if it is fixed
    for t in map(_site, web_targets):
        if not t:
            continue
        if t.startswith(("http://", "https://")):
            bases[t.rstrip("/")] = None
        else:
            bases[f"https://{t}"] = bases[f"http://{t}"] = pinned.get(t)
    if not web_targets:
        if 443 in open_ports:
            bases[f"https://{_site(address)}"] = None
        if 80 in open_ports:
            bases[f"http://{_site(address)}"] = None
    bases = dict(list(bases.items())[:24])
    async with Client(limit=PROBE_BYTES, cut=True, total=15, cookies=0, verify=False, timeout=10, headers={"User-Agent": ua},  # noqa: S501
                      event_hooks={"request": [selfaddr.record_request], "response": [selfaddr.record_response]}) as client:
        result["http"], late = await _until(end, (http_info(client, b, ip) for b, ip in bases.items()))
        missing += [f"{late} websites"] if late else []
        tls_targets = []
        for b, ip in bases.items():
            if b.startswith("https://") and (m := SITE.match(b)):  # (http_info says what is wrong with any other URL)
                host = m[1] or m[2]
                tls_targets.append((address if host == address else ip or host, int(m[3] or 443), _name(host)))
        tls_targets = list(dict.fromkeys(tls_targets))[:12]
        covered = {p for _, p, _ in tls_targets}
        sites = [m[1] or m[2] for t in web_targets if (m := SITE.match(_site(t)))]
        sni_name = _name(address) or next(filter(None, map(_name, sites)), None)
        jobs = [(h, p, s, None) for h, p, s in tls_targets]
        jobs += [(address, p, sni_name, TLS_PORTS[p]) for p in open_ports if p in TLS_PORTS and p not in covered][:8]
        checked, late = await _until(end, (loop.run_in_executor(TLS_POOL, tls_info, h, p, s, 8, st) for h, p, s, st in jobs))
        missing += [f"{late} TLS checks"] if late else []
        result["tls"] = [t for t in checked if not (t.get("starttls") and t.get("error") and not t.get("not_after"))]
        if probe_files:
            reachable = [h["url"] for h in result["http"] if not h.get("error") and h.get("status", 500) < 500]
            https_first = [u for u in reachable if u.startswith("https://")] or reachable
            seen_hosts: set[str] = set()
            targets = []
            for u in https_first:
                hostpart = u.split("://", 1)[1].split("/")[0]
                if hostpart not in seen_hosts:
                    seen_hosts.add(hostpart)
                    targets.append(u)
            leaks, late = await _until(end, (probe_sensitive(client, u, bases[u]) for u in targets[:10]))
            missing += [f"the search for public files on {late} websites"] if late else []
            result["sensitive_files"] = [leak for found in leaks for leak in found]
            result["sensitive_probed"] = len(SENSITIVE_PATHS) * len(leaks)
    if missing:
        result["incomplete"] = f"ended without {', '.join(missing)}: no answer in time"
    return result
