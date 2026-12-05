# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Network-side checks run from the NovaShield instance: open ports, TLS, HTTP headers, leaked files."""
from __future__ import annotations

import asyncio
import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Any

import httpx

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


def _tls_handshake(host: str, port: int, sni: str | None, verify: bool, timeout: float) -> dict[str, Any]:
    ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()  # noqa: S323
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=sni if sni else None) as ss:
            cert = ss.getpeercert(binary_form=not verify)
            info: dict[str, Any] = {"protocol": ss.version(), "cipher": (ss.cipher() or [""])[0]}
            if verify:
                info.update(not_after=cert.get("notAfter"), subject=_cert_name(cert.get("subject", ())),
                            issuer=_cert_name(cert.get("issuer", ())))
            else:
                from cryptography import x509

                c = x509.load_der_x509_certificate(cert)
                info.update(not_after=c.not_valid_after_utc.strftime("%b %d %H:%M:%S %Y GMT"),
                            subject=c.subject.rfc4514_string(), issuer=c.issuer.rfc4514_string())
            return info


def _legacy_versions(host: str, port: int, sni: str | None, timeout: float) -> list[str]:
    accepted = []
    for name, ver in (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            ctx = ssl._create_unverified_context()  # noqa: S323
            ctx.set_ciphers("ALL:@SECLEVEL=0")
            ctx.minimum_version = ver
            ctx.maximum_version = ver
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=sni) as ss:
                    if ss.version() in ("TLSv1", "TLSv1.1"):
                        accepted.append(name)
        except (OSError, ssl.SSLError, ValueError):
            continue
    return accepted


def tls_info(host: str, port: int, sni: str | None, timeout: float = 8) -> dict[str, Any]:
    out: dict[str, Any] = {"host": sni or host, "port": port}
    try:
        out.update(_tls_handshake(host, port, sni, True, timeout))
        out["valid"] = True
    except ssl.SSLCertVerificationError as exc:
        out["valid"] = False
        out["verify_error"] = exc.verify_message or str(exc)
        try:
            out.update(_tls_handshake(host, port, sni, False, timeout))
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
    out["legacy_tls"] = _legacy_versions(host, port, sni, timeout)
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
                        found.append({"url": base.rstrip("/") + path, "status": r.status_code, "size": len(body)})
            except Exception:  # noqa: BLE001
                return

    await asyncio.gather(*(one(p, v) for p, v in SENSITIVE_PATHS))
    return found


async def external_scan(address: str, extra_ports: list[int], expected_ports: list[int],
                        web_targets: list[str], probe_files: bool = True) -> dict[str, Any]:
    """web_targets: hostnames/URLs to check over HTTP(S) in addition to the address."""
    loop = asyncio.get_running_loop()
    open_ports = await scan_ports(address, SCAN_PORTS + list(extra_ports) + list(expected_ports))
    result: dict[str, Any] = {"address": address, "open_ports": open_ports, "expected_ports": expected_ports,
                              "tls": [], "http": [], "sensitive_files": [], "sensitive_probed": 0}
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
    async with httpx.AsyncClient(verify=False, timeout=10, headers={"User-Agent": UA}) as client:  # noqa: S501
        result["http"] = list(await asyncio.gather(*(http_info(client, b) for b in bases)))
        tls_targets = []
        for b in bases:
            if b.startswith("https://"):
                hostport = b[8:].split("/")[0]
                host, _, port = hostport.partition(":")
                sni = host if not re.match(r"^[\d.:\[\]]+$", host) else None
                tls_targets.append((address if host == address else host, int(port or 443), sni))
        tls_targets = list(dict.fromkeys(tls_targets))[:12]
        result["tls"] = list(await asyncio.gather(*(loop.run_in_executor(None, tls_info, h, p, s) for h, p, s in tls_targets)))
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
