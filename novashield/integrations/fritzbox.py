# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""AVM FRITZ!Box via TR-064 (SOAP). Create a dedicated FRITZ!Box user with 'FRITZ!Box settings' permission
(System > FRITZ!Box Users) and enable 'Allow access for applications' (Home Network > Network > Network settings)."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any
from xml.sax.saxutils import escape

import httpx

from .base import MAX_ITEMS, ApiError, ApiTarget, parse_xml, section_kv, section_table

LABEL = "AVM FRITZ!Box (router)"
DEFAULTS = {"port": 49443, "scheme": "https", "verify_tls": False, "address": "fritz.box"}
FIELDS = {"username": "FRITZ!Box user (with 'FRITZ!Box settings' permission)", "secret": "Password",
          "help": "NovaShield only reads - but the FRITZ!Box cannot grant read-only access: the 'FRITZ!Box settings' right it "
                  "needs also allows changes, so whoever takes over NovaShield could change the box. TR-064 must be enabled: Home Network > Network > Network settings > 'Allow access for "
                  "applications'. Use a separate user for NovaShield without 'Access from the internet' - and never make the "
                  "FRITZ!Box or NovaShield reachable from the internet (no port sharing, no exposed host / DMZ for them)."}
RISKY_FORWARD_PORTS = {22: "SSH", 23: "Telnet", 21: "FTP", 445: "SMB", 139: "NetBIOS", 3389: "RDP", 5900: "VNC",
                       3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB", 8080: "HTTP admin",
                       2375: "Docker API", 9000: "Portainer", 9443: "Portainer", 8006: "Proxmox", 8123: "Home Assistant"}


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


class TR064:
    def __init__(self, api: ApiTarget):
        self.api = api
        self.services: dict[str, tuple[str, str]] = {}  # short name "DeviceInfo:1" -> (serviceType, controlURL)
        self.auth = httpx.DigestAuth(api.username, api.secret) if api.username or api.secret else None

    async def load(self, client: httpx.AsyncClient) -> None:
        r = await client.get("/tr64desc.xml")
        if r.status_code != 200:
            raise ApiError(f"TR-064 not reachable (HTTP {r.status_code}) - is 'access for applications' enabled?")
        root = parse_xml(r.content)
        for svc in root.iter():
            if _local(svc.tag) != "service":
                continue
            st = cu = ""
            for child in svc:
                if _local(child.tag) == "serviceType":
                    st = (child.text or "").strip()
                elif _local(child.tag) == "controlURL":
                    cu = (child.text or "").strip()
            if st and cu:
                short = st.split(":service:")[-1]
                self.services.setdefault(short, (st, cu))

    def has(self, short: str) -> bool:
        return short in self.services

    async def call(self, client: httpx.AsyncClient, short: str, action: str, **args: Any) -> dict[str, str]:
        if short not in self.services:
            raise ApiError(f"service {short} not available")
        st, cu = self.services[short]
        body = "".join(f"<{k}>{escape(str(v))}</{k}>" for k, v in args.items())
        envelope = ('<?xml version="1.0" encoding="utf-8"?>'
                    '<s:Envelope s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/" xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">'
                    f'<s:Body><u:{action} xmlns:u="{st}">{body}</u:{action}></s:Body></s:Envelope>')
        r = await client.post(cu, content=envelope.encode(), auth=self.auth,
                              headers={"Content-Type": 'text/xml; charset="utf-8"', "SOAPACTION": f'"{st}#{action}"'})
        if r.status_code == 401:
            raise ApiError("FRITZ!Box rejected the login (user/password or missing permission)")
        if r.status_code >= 400:
            raise ApiError(f"{short}#{action} failed (HTTP {r.status_code})")
        out: dict[str, str] = {}
        for el in parse_xml(r.content).iter():
            if _local(el.tag) == f"{action}Response":
                for child in el:
                    out[_local(child.tag)] = (child.text or "").strip()
        return out


async def _safe(fn, default=None):
    try:
        return await fn
    except (ApiError, httpx.HTTPError, ET.ParseError):
        return default


async def collect(api: ApiTarget) -> dict:
    tr = TR064(api)
    errors: dict[str, str] = {}  # what the box refused or did not answer, and why
    missing: list[str] = []  # what this model does not offer
    async with api.client(timeout=25) as c:
        await tr.load(c)
        info = await tr.call(c, "DeviceInfo:1", "GetInfo")

        async def ask(what: str, service: str, action: str, key: str, **args: Any) -> dict[str, str]:
            """An answer the checks go by: without the value ``key`` it is none, and {} here."""
            if not tr.has(service):
                missing.append(what)
                return {}
            try:
                answer = await tr.call(c, service, action, **args)
                if key in answer:
                    return answer
                errors[what] = f"{service}#{action} did not say {key}"
            except (ApiError, httpx.HTTPError, ET.ParseError) as exc:
                errors[what] = str(exc) or type(exc).__name__
            return {}
        ui = await ask("update state", "UserInterface:1", "GetInfo", "NewUpgradeAvailable")
        # many models list both services: the box says which one is its internet connection, without that answer both are read
        wans = [s for s in ("WANPPPConnection:1", "WANIPConnection:1") if tr.has(s)]
        used = (await _safe(tr.call(c, "Layer3Forwarding:1", "GetDefaultConnectionService")) or {}).get("NewDefaultConnectionService", "")
        wans = [s for s in wans if s.split(":")[0] in used] or wans
        if not wans:
            missing.append("port forwardings")
        wan_ip, mappings = "", []
        for wan in wans:
            ip = (await _safe(tr.call(c, wan, "GetExternalIPAddress")) or {}).get("NewExternalIPAddress", "")
            wan_ip = wan_ip or (ip if ip != "0.0.0.0" else "")
            count = await ask("port forwardings", wan, "GetPortMappingNumberOfEntries", "NewPortMappingNumberOfEntries")
            for i in range(min(int(count.get("NewPortMappingNumberOfEntries") or 0), 200)):
                m = await ask("port forwardings", wan, "GetGenericPortMappingEntry", "NewExternalPort", NewPortMappingIndex=i)
                if m:
                    entry = {"external_port": int(m.get("NewExternalPort") or 0), "protocol": m.get("NewProtocol", ""),
                             "internal_client": m.get("NewInternalClient", ""), "internal_port": int(m.get("NewInternalPort") or 0),
                             "enabled": m.get("NewEnabled") == "1", "description": m.get("NewPortMappingDescription", ""),
                             "lease": int(m.get("NewLeaseDuration") or 0)}
                    if len(wans) == 1 or entry not in mappings:
                        mappings.append(entry)
        remote = await ask("remote access", "X_AVM-DE_RemoteAccess:1", "GetInfo", "NewEnabled")
        myfritz = await ask("MyFRITZ!", "X_AVM-DE_MyFritz:1", "GetInfo", "NewEnabled")
        upnp = await ask("UPnP", "X_AVM-DE_UPnP:1", "GetInfo", "NewEnable")
        wlans = []
        for i in range(1, 5):
            svc = f"WLANConfiguration:{i}"
            if not tr.has(svc):
                continue
            w = await ask(f"Wi-Fi {i}", svc, "GetInfo", "NewEnable")
            if not w:
                continue
            wps = await _safe(tr.call(c, svc, "X_AVM-DE_GetWPSInfo"), {})
            wlans.append({"index": i, "enabled": w.get("NewEnable") == "1", "ssid": w.get("NewSSID", ""),
                          "beacon": w.get("NewBeaconType", ""), "standard": w.get("NewStandard", ""),
                          "wps": (wps or {}).get("NewX_AVM-DE_WPSMode") or (wps or {}).get("NewX_AVM-DE_WPSStatus", "")})
        hosts = []
        if tr.has("Hosts:1"):
            path = (await _safe(tr.call(c, "Hosts:1", "X_AVM-DE_GetHostListPath"), {}) or {}).get("NewX_AVM-DE_HostListPath")
            if path:
                try:
                    r = await c.get(path, auth=tr.auth)
                    for item in parse_xml(r.content).iter():
                        if len(hosts) >= MAX_ITEMS:
                            api.cut = True
                            break
                        if _local(item.tag) == "Item":
                            d = {_local(x.tag): (x.text or "").strip() for x in item}
                            hosts.append({"ip": d.get("IPAddress", ""), "mac": d.get("MACAddress", "").lower(), "name": d.get("HostName", ""),
                                          "active": d.get("Active") == "1", "interface": d.get("InterfaceType", "")})
                except (httpx.HTTPError, ET.ParseError):
                    hosts = []
            if not hosts:
                n = int((await _safe(tr.call(c, "Hosts:1", "GetHostNumberOfEntries"), {}) or {}).get("NewHostNumberOfEntries", 0) or 0)
                for i in range(min(n, 250)):
                    h = await _safe(tr.call(c, "Hosts:1", "GetGenericHostEntry", NewIndex=i))
                    if h:
                        hosts.append({"ip": h.get("NewIPAddress", ""), "mac": h.get("NewMACAddress", "").lower(), "name": h.get("NewHostName", ""),
                                      "active": h.get("NewActive") == "1", "interface": h.get("NewInterfaceType", "")})
    model, fw = info.get("NewModelName", "FRITZ!Box"), info.get("NewSoftwareVersion", "")
    upgrade = (ui or {}).get("NewUpgradeAvailable") == "1"
    facts = {
        "os": {"id": "fritzos", "pretty": f"{model} · FRITZ!OS {fw}", "version_id": fw},
        "meta": {"hostname": model, "uptime": info.get("NewUpTime", "0")},
        "fritzbox": {"model": model, "firmware": fw, "upgrade_available": upgrade, "upgrade_version": (ui or {}).get("NewX_AVM-DE_Version", ""),
                     "wan_ip": wan_ip, "port_mappings": mappings, "remote_access": {"enabled": (remote or {}).get("NewEnabled") == "1",
                     "port": (remote or {}).get("NewPort", ""), "letsencrypt": (remote or {}).get("NewLetsEncryptEnabled") == "1"},
                     "myfritz": {"enabled": (myfritz or {}).get("NewEnabled") == "1", "name": (myfritz or {}).get("NewDynDNSName", "")},
                     "upnp": {"enabled": (upnp or {}).get("NewEnable") == "1"}, "wlans": wlans, "hosts": hosts, "errors": errors, "missing": missing},
    }

    def shown(what: str, text: str) -> str:
        return "unknown" if what in errors else "not offered by this model" if what in missing else text
    facts["inventory"] = {"sections": [
        section_kv("Router", {"Model": model, "FRITZ!OS": fw, "Update available": shown("update state", f"yes ({facts['fritzbox']['upgrade_version']})" if upgrade else "no"),
                              "Internet IP": wan_ip or "unknown", "Remote access (internet)": shown("remote access", "on" if facts["fritzbox"]["remote_access"]["enabled"] else "off"),
                              "MyFRITZ!": shown("MyFRITZ!", "on" if facts["fritzbox"]["myfritz"]["enabled"] else "off"),
                              "UPnP port sharing": shown("UPnP", "on" if facts["fritzbox"]["upnp"]["enabled"] else "off")}),
        section_table("Port forwardings (open to the internet)", ["External port", "Protocol", "Internal client", "Internal port", "Description", "Enabled"],
                      [[m["external_port"], m["protocol"], m["internal_client"], m["internal_port"], m["description"], "yes" if m["enabled"] else "no"] for m in mappings],
                      note=("The FRITZ!Box did not say which ones it has. " if "port forwardings" in errors else "") +
                      "Forwardings created by devices (UPnP) and apps; on newer FRITZ!OS manually created port sharings may only show in the FRITZ!Box UI."),
        section_table("Wi-Fi networks", ["#", "SSID", "Enabled", "Security", "Standard", "WPS"],
                      [[w["index"], w["ssid"], "yes" if w["enabled"] else "no", w["beacon"], w["standard"], w["wps"]] for w in wlans]),
        section_table("Devices", ["Name", "IP", "MAC", "Active", "Connection"],
                      [[h["name"], h["ip"], h["mac"], "yes" if h["active"] else "no", h["interface"]] for h in sorted(hosts, key=lambda h: (not h["active"], h["name"].lower()))]),
    ]}
    return api.keep(facts)
