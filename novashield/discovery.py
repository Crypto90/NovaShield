# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Local network discovery: find every device, fingerprint it, alert on newcomers.

Works best when NovaShield runs with host networking (docker compose "home"
profile): a TCP probe to every address makes the kernel resolve ARP, so even
devices with all ports closed show up with their MAC address.
"""
from __future__ import annotations

import asyncio
import csv
import io
import ipaddress
import logging
import re
import socket
import struct
from pathlib import Path
from typing import Any

import httpx

from .config import get_settings
from .db import session_scope
from .models import DiscoveredDevice, Host, utcnow
from .notify import notify

log = logging.getLogger("novashield.discovery")

PROBE_PORTS = [22, 80, 443, 445, 3389, 8080, 62078, 554, 9100, 5000, 8443, 1883, 53, 548, 139]
DETAIL_PORTS = sorted({21, 22, 23, 25, 53, 80, 81, 111, 139, 443, 445, 515, 548, 554, 631, 1883, 2375, 3000, 3306,
                       3389, 5000, 5001, 5353, 5432, 5900, 6379, 7000, 8000, 8006, 8080, 8081, 8096, 8123, 8443,
                       8291, 8883, 9000, 9090, 9100, 9443, 32400, 49000, 49152, 49443, 62078})
OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
_oui: dict[str, str] | None = None
_running = False
TITLE_BYTES, TITLE_S = 20_000, 6  # of a device's start page: enough for the title, whatever it sends
NETWORK_S = 1800  # one network; a /20 with every address in use takes about 20 minutes


def is_running() -> bool:
    return _running


# --------------------------------------------------------------------------- networks


def local_networks() -> list[str]:
    """Directly connected private IPv4 subnets (from the kernel routing table)."""
    nets = []
    try:
        with open("/proc/net/route") as f:
            next(f)
            for line in f:
                parts = line.split()
                iface, dest, flags, mask = parts[0], parts[1], int(parts[3], 16), parts[7]
                if iface == "lo" or iface.startswith(("docker", "br-", "veth", "virbr", "cni", "flannel", "cali", "tailscale", "wg", "zt")):
                    continue
                if dest == "00000000" or flags & 0x2:  # default route / gateway route
                    continue
                d = socket.inet_ntoa(struct.pack("<L", int(dest, 16)))
                m = socket.inet_ntoa(struct.pack("<L", int(mask, 16)))
                net = ipaddress.ip_network(f"{d}/{m}", strict=False)
                if net.is_private and net.prefixlen >= 16:
                    if net.prefixlen < 22:
                        net = ipaddress.ip_network(f"{d}/22", strict=False)  # cap auto scans at 1024 addresses
                    nets.append(str(net))
    except (OSError, ValueError, StopIteration):
        pass
    return sorted(set(nets))


def arp_table() -> dict[str, str]:
    out = {}
    try:
        with open("/proc/net/arp") as f:
            next(f)
            for line in f:
                p = line.split()
                if len(p) >= 4 and p[2] == "0x2" and p[3] != "00:00:00:00:00:00":
                    out[p[0]] = p[3].lower()
    except (OSError, StopIteration):
        pass
    return out


# --------------------------------------------------------------------------- vendor lookup


async def load_oui() -> dict[str, str]:
    global _oui
    if _oui is not None:
        return _oui
    path = Path(get_settings().data_dir) / "oui.csv"
    if not path.exists():
        try:
            from .netutil import Client

            async with Client(total=300, timeout=60, headers={"User-Agent": "NovaShield", "Accept-Encoding": "gzip"}) as c:
                r = await c.get(OUI_URL)
                r.raise_for_status()
                path.write_bytes(r.content)
        except Exception as exc:  # noqa: BLE001
            log.info("MAC vendor database not available: %s", exc)
            _oui = {}
            return _oui
    table = {}
    try:
        for row in csv.reader(io.StringIO(path.read_text(errors="replace"))):
            if len(row) >= 3 and re.match(r"^[0-9A-F]{6}$", row[1]):
                table[row[1]] = row[2].strip()
    except OSError:
        pass
    _oui = table
    return table


def vendor_for(mac: str, oui: dict[str, str]) -> str:
    if not mac:
        return ""
    first = int(mac.split(":")[0], 16)
    if first & 0x02:
        return "Randomized (private) MAC"
    return oui.get(mac.replace(":", "").upper()[:6], "")


# --------------------------------------------------------------------------- probing


async def _tcp(ip: str, port: int, timeout: float) -> tuple[bool, str]:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return False, ""
    banner = ""
    if port in (21, 22, 23, 25):
        try:
            banner = (await asyncio.wait_for(reader.read(200), 1.5)).decode(errors="replace").strip().splitlines()[0][:150]
        except Exception:  # noqa: BLE001
            banner = ""
    writer.close()
    return True, banner


async def _http_title(client: httpx.AsyncClient, ip: str, port: int) -> str:
    scheme = "https" if port in (443, 5001, 8443, 9443, 8006) else "http"
    try:
        r = await client.get(f"{scheme}://{ip}:{port}/")
        m = re.search(rb"<title[^<>]*>([^<]{1,120})", r.content, re.I)
        title = m.group(1).decode(errors="replace").strip() if m else ""
        server = r.headers.get("server", "")
        return " | ".join(x for x in (title, server) if x)[:160]
    except Exception:  # noqa: BLE001
        return ""


def guess(ports: set[int], services: dict[str, str]) -> tuple[str, str]:
    text = " ".join(services.values()).lower()
    ssh = services.get("22", "").lower()
    if 8006 in ports or "proxmox" in text:
        return "Proxmox VE hypervisor", "linux"
    if any(k in text for k in ("synology", "diskstation", "dsm")):
        return "Synology NAS", "linux" if 22 in ports else "endpoint"
    if "qnap" in text or "truenas" in text or "unraid" in text:
        return "NAS", "linux" if 22 in ports else "endpoint"
    if "fritz!box" in text or "fritzbox" in text or 49443 in ports or 49000 in ports:
        return "AVM FRITZ!Box router", "fritzbox"
    if "opnsense" in text:
        return "OPNsense firewall", "opnsense"
    if "routeros" in text or "mikrotik" in text or 8291 in ports:
        return "MikroTik router", "mikrotik"
    if any(k in text for k in ("openwrt", "luci", "pfsense", "unifi", "edgeos", "tp-link", "asuswrt", "speedport", "router")):
        return "Router / firewall", "endpoint"
    if "home assistant" in text or 8123 in ports:
        return "Home Assistant", "linux" if 22 in ports else "endpoint"
    if "portainer" in text:
        return "Portainer (Docker management)", "portainer"
    if 2375 in ports:
        return "Docker host (API exposed!)", "linux" if 22 in ports else "endpoint"
    if 554 in ports or "hikvision" in text or "dahua" in text or "camera" in text or "nvr" in text:
        return "IP camera / NVR", "endpoint"
    if ports & {9100, 631, 515} or "printer" in text:
        return "Printer", "endpoint"
    if 62078 in ports:
        return "Apple iPhone / iPad", "endpoint"
    if ports & {548, 7000} and 22 not in ports:
        return "Apple Mac / AirPlay device", "endpoint"
    if ports & {3389} or (ports & {445, 139} and 22 not in ports) or "windows" in ssh:
        return "Windows PC / server", "windows" if 22 in ports else "endpoint"
    if ports & {1883, 8883}:
        return "IoT hub (MQTT)", "endpoint"
    if 32400 in ports or 8096 in ports:
        return "Media server", "linux" if 22 in ports else "endpoint"
    if 22 in ports:
        os_hint = next((d for d in ("ubuntu", "debian", "raspbian", "fedora", "centos", "alpine", "freebsd") if d in ssh), "")
        return (f"Linux server ({os_hint})" if os_hint else "SSH server (Linux/Unix)"), "linux"
    if ports & {80, 443, 8080, 8443}:
        return "Web-managed device", "endpoint"
    if ports:
        return "Network device", "endpoint"
    return "Device (no open ports)", "endpoint"


async def scan_network(cidr: str, concurrency: int = 256) -> list[dict[str, Any]]:
    net = ipaddress.ip_network(cidr, strict=False)
    if net.num_addresses > 4096:
        raise ValueError("network too large (max /20)")
    ips = [str(i) for i in net.hosts()]
    sem = asyncio.Semaphore(concurrency)
    open_map: dict[str, set[int]] = {}
    banners: dict[str, dict[str, str]] = {}

    async def probe(ip: str, port: int, timeout: float) -> None:
        async with sem:
            ok, banner = await _tcp(ip, port, timeout)
        if ok:
            open_map.setdefault(ip, set()).add(port)
            if banner:
                banners.setdefault(ip, {})[str(port)] = banner

    await asyncio.gather(*(probe(ip, p, 0.8) for ip in ips for p in PROBE_PORTS))
    await asyncio.sleep(0.5)
    arp = arp_table()
    alive = sorted(set(open_map) | {ip for ip in arp if ipaddress.ip_address(ip) in net},
                   key=lambda s: ipaddress.ip_address(s))
    await asyncio.gather(*(probe(ip, p, 1.2) for ip in alive for p in DETAIL_PORTS if p not in open_map.get(ip, set())))
    oui = await load_oui()
    loop = asyncio.get_running_loop()

    async def rdns(ip: str) -> str:
        try:
            return (await asyncio.wait_for(loop.run_in_executor(None, socket.gethostbyaddr, ip), 2))[0]
        except Exception:  # noqa: BLE001
            return ""

    from .netutil import Client

    async with Client(limit=TITLE_BYTES, cut=True, total=TITLE_S, cookies=0, verify=False, timeout=3, follow_redirects=True,  # noqa: S501
                      headers={"User-Agent": "NovaShield-Discovery"}) as client:
        async def detail(ip: str) -> dict[str, Any]:
            ports = open_map.get(ip, set())
            svc = dict(banners.get(ip, {}))
            web = [p for p in (80, 443, 5000, 5001, 8006, 8080, 8123, 8443, 9000, 9443) if p in ports][:3]
            titles = await asyncio.gather(*(_http_title(client, ip, p) for p in web))
            for p, t in zip(web, titles):
                if t:
                    svc[str(p)] = t
            name = await rdns(ip)
            g, kind = guess(ports, svc)
            mac = arp.get(ip, "")
            return {"ip": ip, "mac": mac, "vendor": vendor_for(mac, oui), "hostname": name, "open_ports": sorted(ports),
                    "services": svc, "guess": g, "suggested_kind": kind, "network": str(net)}

        return list(await asyncio.gather(*(detail(ip) for ip in alive)))


async def run_discovery(networks: list[str] | None = None, notify_new: bool = True) -> dict[str, Any]:
    global _running
    if _running:
        return {"status": "already running"}
    if get_settings().demo_mode:
        return {"status": "demo mode - network scans disabled"}
    _running = True
    try:
        nets = networks or local_networks()
        found: list[dict[str, Any]] = []
        errors = []
        for n in nets:
            try:
                found += await asyncio.wait_for(scan_network(n), NETWORK_S)
            except asyncio.TimeoutError:
                errors.append(f"{n}: not finished after {NETWORK_S // 60} minutes - scan smaller networks")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{n}: {exc}")
        now = utcnow()
        new = []
        with session_scope() as db:
            managed = {h.address: h.id for h in db.query(Host).all()}
            seen_ips = {d["ip"] for d in found}
            for d in found:
                row = db.query(DiscoveredDevice).filter(DiscoveredDevice.ip == d["ip"]).first()
                is_new = row is None
                if row is None:
                    row = DiscoveredDevice(ip=d["ip"], first_seen=now)
                    db.add(row)
                elif row.mac and d["mac"] and row.mac != d["mac"] and row.status != "ignored":
                    is_new = True  # a different device took over this address
                for k in ("mac", "vendor", "hostname", "open_ports", "services", "guess", "suggested_kind", "network"):
                    val = d[k]
                    if val or k in ("open_ports", "services"):
                        setattr(row, k, val)
                row.last_seen, row.online = now, True
                if d["ip"] in managed:
                    row.status, row.host_id = "managed", managed[d["ip"]]
                if is_new and row.status not in ("managed", "ignored"):
                    new.append(d)
            for row in db.query(DiscoveredDevice).filter(DiscoveredDevice.network.in_(nets)).all():
                if row.ip not in seen_ips:
                    row.online = False
        if notify_new and new:
            notify("new_device", "medium", f"{len(new)} new device(s) on your network",
                   "\n".join(f"- {d['ip']} {d['hostname'] or ''} {d['vendor'] or ''} ({d['guess']}) ports: {d['open_ports']}" for d in new[:15]),
                   dedup_key=f"newdev:{','.join(d['ip'] for d in new)}", link_path="/#/discovery")
        return {"networks": nets, "devices": len(found), "new": len(new), "errors": errors}
    finally:
        _running = False


async def upsert_router_devices(devices: list[dict[str, Any]], source: str = "router") -> int:
    """Merge the router's device list (names, MACs, online state) into the discovery inventory."""
    if not devices:
        return 0
    oui = await load_oui()
    now = utcnow()
    new = []
    from .settings_store import all_settings

    with session_scope() as db:
        notify_new = all_settings(db).get("discovery_notify_new", True)
        managed = {h.address: h.id for h in db.query(Host).all()}
        for d in devices:
            ip = d.get("ip") or ""
            if not ip:
                continue
            row = db.query(DiscoveredDevice).filter(DiscoveredDevice.ip == ip).first()
            if row is None:
                row = DiscoveredDevice(ip=ip, first_seen=now, network=f"via {source}", guess=d.get("guess") or "Device (from router)",
                                       suggested_kind=d.get("kind") or "endpoint")
                db.add(row)
                if d.get("active"):
                    new.append(d)
            row.mac = d.get("mac") or row.mac
            row.vendor = vendor_for(row.mac, oui) or row.vendor
            row.hostname = d.get("name") or row.hostname
            row.online = bool(d.get("active"))
            if d.get("active"):
                row.last_seen = now
            if ip in managed:
                row.status, row.host_id = "managed", managed[ip]
    if new and notify_new:
        notify("new_device", "medium", f"{len(new)} new device(s) on your network",
               "\n".join(f"- {d.get('ip')} {d.get('name') or ''} ({d.get('mac')})" for d in new[:15]),
               dedup_key=f"newdev:{','.join(d.get('ip', '') for d in new)}", link_path="/#/discovery")
    return len(new)
