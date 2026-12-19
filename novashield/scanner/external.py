# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Network-side checks run from the NovaShield instance: open ports, TLS, HTTP headers, leaked files."""
from __future__ import annotations

import asyncio
import re
import socket
import warnings
import ssl
from datetime import datetime, timezone
from typing import Any

import httpx

from .. import selfaddr, traps

SCAN_PORTS = sorted({
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587, 873, 993, 995, 1433, 1521, 2049, 2375,
    2376, 2379, 2380, 3000, 3306, 3389, 4369, 5000, 5432, 5601, 5672, 5900, 5984, 6379, 6443, 7001, 8000, 8080,
    8086, 8443, 8500, 8888, 9000, 9042, 9090, 9100, 9200, 9300, 9443, 10250, 11211, 15672, 27017, 27018, 28017,
    50070,
})
UA = "NovaShield-Scanner/0.1 (+security self-assessment)"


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


async def scan_ports(host: str, ports: list[int], concurrency: int = 64) -> list[int]:
    sem = asyncio.Semaphore(concurrency)

    async def one(p: int) -> int | None:
        async with sem:
            return p if await tcp_open(host, p) else None

    res = await asyncio.gather(*(one(p) for p in sorted(set(ports))))
    return [p for p in res if p is not None]


def _cert_name(parts: Any) -> str:
    try:
        return ", ".join(f"{k}={v}" for rdn in parts for (k, v) in rdn)
    except Exception:  # noqa: BLE001
        return ""


# TLS on ports other than HTTPS: implicit TLS, or STARTTLS after a short plaintext dialog
TLS_PORTS: dict[int, str | None] = {465: None, 636: None, 853: None, 993: None, 995: None, 5986: None, 6443: None,
                                    8443: None, 9443: None, 25: "smtp", 587: "smtp", 143: "imap", 110: "pop3"}


def _readline(sock: socket.socket, limit: int = 4096) -> bytes:
    buf = b""
    while not buf.endswith(b"\n") and len(buf) < limit:
        ch = sock.recv(1)
        if not ch:
            break
        buf += ch
    return buf


def _starttls(sock: socket.socket, proto: str) -> None:
    """Plaintext preamble that switches a mail connection to TLS. Raises if the server does not offer it."""
    if proto == "smtp":
        line = _readline(sock)
        while line[3:4] == b"-":
            line = _readline(sock)
        sock.sendall(b"EHLO novashield.check\r\n")
        caps = b""
        while True:
            line = _readline(sock)
            caps += line
            if not line or line[3:4] != b"-":
                break
        if b"STARTTLS" not in caps.upper():
            raise ssl.SSLError("server does not offer STARTTLS")
        sock.sendall(b"STARTTLS\r\n")
        if not _readline(sock).startswith(b"220"):
            raise ssl.SSLError("STARTTLS refused")
    elif proto == "imap":
        _readline(sock)
        sock.sendall(b"a1 STARTTLS\r\n")
        if b"OK" not in _readline(sock).upper():
            raise ssl.SSLError("STARTTLS refused")
    elif proto == "pop3":
        _readline(sock)
        sock.sendall(b"STLS\r\n")
        if not _readline(sock).startswith(b"+OK"):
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


def _tls_handshake(host: str, port: int, sni: str | None, verify: bool, timeout: float,
                   starttls: str | None = None) -> dict[str, Any]:
    ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()  # noqa: S323
    if verify and not sni:
        ctx.check_hostname = False  # only an IP to talk to: verify the chain, the name cannot be checked
    with socket.create_connection((host, port), timeout=timeout) as sock:
        if starttls:
            _starttls(sock, starttls)
        with ctx.wrap_socket(sock, server_hostname=sni if sni else None) as ss:
            info: dict[str, Any] = {"protocol": ss.version(), "cipher": (ss.cipher() or [""])[0]}
            der = ss.getpeercert(binary_form=True)
            if der:
                info.update(_cert_details(der))
            return info


def _legacy_versions(host: str, port: int, sni: str | None, timeout: float, starttls: str | None = None) -> list[str]:
    accepted = []
    for name, ver in (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            ctx = ssl._create_unverified_context()  # noqa: S323
            ctx.set_ciphers("ALL:@SECLEVEL=0")
            with warnings.catch_warnings():  # probing deprecated versions on purpose
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = ver
                ctx.maximum_version = ver
            with socket.create_connection((host, port), timeout=timeout) as sock:
                if starttls:
                    _starttls(sock, starttls)
                with ctx.wrap_socket(sock, server_hostname=sni) as ss:
                    if ss.version() in ("TLSv1", "TLSv1.1"):
                        accepted.append(name)
        except (OSError, ssl.SSLError, ValueError):
            continue
    return accepted


def tls_info(host: str, port: int, sni: str | None, timeout: float = 8, starttls: str | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"host": sni or host, "port": port, "hostname_checked": bool(sni)}
    if starttls:
        out["starttls"] = starttls
    try:
        out.update(_tls_handshake(host, port, sni, True, timeout, starttls))
        out["valid"] = True
    except ssl.SSLCertVerificationError as exc:
        out["valid"] = False
        out["verify_error"] = exc.verify_message or str(exc)
        try:
            out.update(_tls_handshake(host, port, sni, False, timeout, starttls))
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
    out["legacy_tls"] = _legacy_versions(host, port, sni, timeout, starttls)
    return out


def _parse_cookies(headers: httpx.Headers) -> list[dict[str, Any]]:
    out = []
    for raw in headers.get_list("set-cookie"):
        name = raw.split("=", 1)[0].strip()
        attrs = raw.lower()
        out.append({"name": name, "secure": "; secure" in attrs, "httponly": "httponly" in attrs,
                    "samesite": "samesite" in attrs})
    return out


async def http_info(client: httpx.AsyncClient, url: str) -> dict[str, Any]:
    try:
        r = await client.get(url, follow_redirects=False)
        return {"url": url, "status": r.status_code, "headers": dict(r.headers), "cookies": _parse_cookies(r.headers)}
    except Exception as exc:  # noqa: BLE001
        return {"url": url, "error": str(exc) or type(exc).__name__}


# Paths bots probe all day. Each has a validator so "soft 404" pages are not false positives.
SENSITIVE_PATHS: list[tuple[str, Any]] = [
    ("/.env", re.compile(rb"^\s*[A-Z][A-Z0-9_]{2,}\s*=", re.M)),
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
    ("/storage/logs/laravel.log", re.compile(rb"\[\d{4}-\d{2}-\d{2} .*\] \w+\.(ERROR|INFO)")),
]


async def probe_sensitive(client: httpx.AsyncClient, base: str) -> list[dict[str, Any]]:
    found = []
    sem = asyncio.Semaphore(6)

    async def one(path: str, validator: re.Pattern) -> None:
        async with sem:
            try:
                async with client.stream("GET", base.rstrip("/") + path, follow_redirects=False) as r:
                    if r.status_code != 200:
                        return
                    body = b""
                    async for chunk in r.aiter_bytes():
                        body += chunk
                        if len(body) > 65536:
                            break
                    ctype = r.headers.get("content-type", "")
                    if validator.search(body[:65536]) and not (b"<html" in body[:500].lower() and "html" in ctype and path not in ("/phpinfo.php", "/info.php", "/server-status")):
                        if traps.is_bait_body(body):
                            return  # NovaShield's own fake file
                        found.append({"url": base.rstrip("/") + path, "status": r.status_code, "size": len(body)})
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
            sock.settimeout(timeout)
            sock.sendall(_smb1_negotiate())
            data = b""
            while len(data) < 39:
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


async def external_scan(address: str, extra_ports: list[int], expected_ports: list[int],
                        web_targets: list[str], probe_files: bool = True) -> dict[str, Any]:
    """web_targets: hostnames/URLs to check over HTTP(S) in addition to the address."""
    loop = asyncio.get_running_loop()
    open_ports = await scan_ports(address, SCAN_PORTS + list(extra_ports) + list(expected_ports))
    result: dict[str, Any] = {"address": address, "open_ports": open_ports, "expected_ports": expected_ports,
                              "tls": [], "http": [], "sensitive_files": [], "sensitive_probed": 0}
    if 445 in open_ports:
        result["smb1"] = await loop.run_in_executor(None, smb1_enabled, address, 445, 6)
    bases: list[str] = []
    for t in web_targets:
        t = t.strip()
        if not t:
            continue
        if t.startswith(("http://", "https://")):
            bases.append(t.rstrip("/"))
        else:
            bases += [f"https://{t}", f"http://{t}"]
    if not web_targets:
        if 443 in open_ports:
            bases.append(f"https://{address}")
        if 80 in open_ports:
            bases.append(f"http://{address}")
    bases = list(dict.fromkeys(bases))[:24]
    async with httpx.AsyncClient(verify=False, timeout=10, headers={"User-Agent": UA},  # noqa: S501
                                 event_hooks={"response": [selfaddr.record_response]}) as client:
        result["http"] = list(await asyncio.gather(*(http_info(client, b) for b in bases)))
        tls_targets = []
        for b in bases:
            if b.startswith("https://"):
                hostport = b[8:].split("/")[0]
                host, _, port = hostport.partition(":")
                sni = host if not re.match(r"^[\d.:\[\]]+$", host) else None
                tls_targets.append((address if host == address else host, int(port or 443), sni))
        tls_targets = list(dict.fromkeys(tls_targets))[:12]
        covered = {p for _, p, _ in tls_targets}
        names = [t.split("://", 1)[-1].split("/")[0].split(":")[0] for t in web_targets]
        sni_name = next((n for n in names if n and not re.match(r"^[\d.:\[\]]+$", n)), None)
        if not re.match(r"^[\d.:\[\]]+$", address):
            sni_name = address
        jobs = [(h, p, s, None) for h, p, s in tls_targets]
        jobs += [(address, p, sni_name, TLS_PORTS[p]) for p in open_ports if p in TLS_PORTS and p not in covered][:8]
        result["tls"] = [t for t in await asyncio.gather(*(loop.run_in_executor(None, tls_info, h, p, s, 8, st) for h, p, s, st in jobs))
                         if not (t.get("starttls") and t.get("error") and not t.get("not_after"))]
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
            for leaks in await asyncio.gather(*(probe_sensitive(client, u) for u in targets[:10])):
                result["sensitive_files"].extend(leaks)
            result["sensitive_probed"] = len(SENSITIVE_PATHS) * len(targets[:10])
    return result
