# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
import asyncio
import json
import re
from datetime import date

import httpx
import pytest

from novashield import integrations
from novashield.integrations.base import ApiError, ApiTarget
from novashield.scanner import checks
from novashield.scanner import windows as win
from novashield.scanner.parse import parse_proxmox

TR64DESC = """<?xml version="1.0"?><root xmlns="urn:dslforum-org:device-1-0"><device><serviceList>
<service><serviceType>urn:dslforum-org:service:DeviceInfo:1</serviceType><controlURL>/upnp/control/deviceinfo</controlURL></service>
<service><serviceType>urn:dslforum-org:service:UserInterface:1</serviceType><controlURL>/upnp/control/userif</controlURL></service>
<service><serviceType>urn:dslforum-org:service:WANIPConnection:1</serviceType><controlURL>/upnp/control/wanipconnection1</controlURL></service>
<service><serviceType>urn:dslforum-org:service:X_AVM-DE_RemoteAccess:1</serviceType><controlURL>/upnp/control/x_remote</controlURL></service>
<service><serviceType>urn:dslforum-org:service:X_AVM-DE_UPnP:1</serviceType><controlURL>/upnp/control/x_upnp</controlURL></service>
<service><serviceType>urn:dslforum-org:service:WLANConfiguration:1</serviceType><controlURL>/upnp/control/wlanconfig1</controlURL></service>
<service><serviceType>urn:dslforum-org:service:WLANConfiguration:3</serviceType><controlURL>/upnp/control/wlanconfig3</controlURL></service>
<service><serviceType>urn:dslforum-org:service:Hosts:1</serviceType><controlURL>/upnp/control/hosts</controlURL></service>
</serviceList></device></root>"""
SOAP = {
    "GetInfo@deviceinfo": {"NewModelName": "FRITZ!Box 7590 AX", "NewSoftwareVersion": "7.57", "NewUpTime": "123456"},
    "GetInfo@userif": {"NewUpgradeAvailable": "1", "NewX_AVM-DE_Version": "8.02"},
    "GetExternalIPAddress@wanipconnection1": {"NewExternalIPAddress": "198.51.100.77"},
    "GetPortMappingNumberOfEntries@wanipconnection1": {"NewPortMappingNumberOfEntries": "2"},
    "GetInfo@x_remote": {"NewEnabled": "1", "NewPort": "44321"},
    "GetInfo@x_upnp": {"NewEnable": "1"},
    "GetInfo@wlanconfig1": {"NewEnable": "1", "NewSSID": "Home", "NewBeaconType": "11iandWPA3", "NewStandard": "ax"},
    "GetInfo@wlanconfig3": {"NewEnable": "1", "NewSSID": "Guests", "NewBeaconType": "None", "NewStandard": "n"},
    "X_AVM-DE_GetWPSInfo@wlanconfig1": {"NewX_AVM-DE_WPSMode": "pbc"},
    "GetHostNumberOfEntries@hosts": {"NewHostNumberOfEntries": "1"},
    "GetGenericHostEntry@hosts": {"NewIPAddress": "192.168.178.20", "NewMACAddress": "D8:3A:DD:12:34:56", "NewHostName": "homelab-pi", "NewActive": "1"},
}
MAPPINGS = [{"NewExternalPort": "443", "NewProtocol": "TCP", "NewInternalClient": "192.168.178.177", "NewInternalPort": "443", "NewEnabled": "1",
             "NewPortMappingDescription": "nginx"},
            {"NewExternalPort": "3389", "NewProtocol": "TCP", "NewInternalClient": "192.168.178.50", "NewInternalPort": "3389", "NewEnabled": "1",
             "NewPortMappingDescription": "rdp"}]


def soap_response(action: str, values: dict) -> bytes:
    inner = "".join(f"<{k}>{v}</{k}>" for k, v in values.items())
    return (f'<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
            f'<u:{action}Response xmlns:u="urn:x">{inner}</u:{action}Response></s:Body></s:Envelope>').encode()


def fritz_handler(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/tr64desc.xml":
        return httpx.Response(200, content=TR64DESC.encode())
    action = request.headers["SOAPACTION"].strip('"').split("#")[1]
    ctl = request.url.path.rsplit("/", 1)[1]
    if action == "GetGenericPortMappingEntry":
        idx = int(re.search(rb"<NewPortMappingIndex>(\d+)<", request.content).group(1))
        return httpx.Response(200, content=soap_response(action, MAPPINGS[idx]))
    key = f"{action}@{ctl}"
    if key not in SOAP:
        return httpx.Response(500, content=b"")
    return httpx.Response(200, content=soap_response(action, SOAP[key]))


def run_kind(kind: str, handler, options: dict | None = None) -> tuple[dict, dict]:
    api = ApiTarget(address="dev.example", port=443, username="u", secret="s", transport=httpx.MockTransport(handler), options=options or {})
    facts = asyncio.run(integrations.collect(kind, api))
    ctx = checks.Context(kind=kind, facts=facts, today=date(2026, 12, 5))
    return facts, {(r.check_id, r.title): r for r in checks.run_checks(ctx)}


def by_id(res: dict, cid: str):
    return [r for (c, _), r in res.items() if c == cid]


def test_fritzbox():
    facts, res = run_kind("fritzbox", fritz_handler)
    f = facts["fritzbox"]
    assert f["model"] == "FRITZ!Box 7590 AX" and f["wan_ip"] == "198.51.100.77" and len(f["port_mappings"]) == 2
    assert f["hosts"][0]["name"] == "homelab-pi"
    assert by_id(res, "FRB-001")[0].status == "fail"
    assert by_id(res, "FRB-002")[0].status == "warn"
    assert by_id(res, "FRB-004")[0].status == "fail"
    pf = by_id(res, "FRB-005")[0]
    assert pf.severity == "high" and "RDP" in pf.evidence
    wifi = {r.title: r for r in by_id(res, "FRB-006")}
    assert wifi["Wi-Fi security (Home)"].status == "pass" and wifi["Wi-Fi security (Guests)"].status == "fail"
    assert by_id(res, "FRB-007")[0].status == "warn"
    assert [s["title"] for s in facts["inventory"]["sections"]][:2] == ["Router", "Port forwardings (open to the internet)"]


def portainer_handler(request: httpx.Request) -> httpx.Response:
    p = request.url.path
    if request.url.host == "api.github.com":
        return httpx.Response(200, json={"tag_name": "2.24.0"})
    assert request.headers.get("X-API-Key") == "s"
    data = {
        "/api/status": {"Version": "2.21.4"},
        "/api/users/me": {"Id": 1, "Username": "admin", "Role": 1},
        "/api/endpoints": [{"Id": 1, "Name": "local", "Type": 1, "Status": 1, "URL": "unix:///var/run/docker.sock",
                            "Snapshots": [{"DockerVersion": "27.3.1", "RunningContainerCount": 2, "StoppedContainerCount": 1}]},
                           {"Id": 2, "Name": "nas", "Type": 2, "Status": 2, "URL": "tcp://192.168.178.10:9001"}],
        "/api/stacks": [{"Id": 5, "Name": "novashield", "EndpointId": 1, "Type": 2, "Status": 1, "GitConfig": {"ReferenceName": "refs/heads/main"}}],
        "/api/endpoints/1/docker/containers/json": [
            {"Id": "abc123def456", "Names": ["/portainer"], "Image": "portainer/portainer-ce:2.21.4", "ImageID": "sha256:p", "State": "running",
             "Status": "Up 3 days", "Ports": [{"IP": "0.0.0.0", "PrivatePort": 9443, "PublicPort": 9443, "Type": "tcp"}],
             "Mounts": [{"Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock", "RW": True}], "Created": 1700000000},
            {"Id": "fff000aaa111", "Names": ["/kuma"], "Image": "louislam/uptime-kuma:1", "ImageID": "sha256:k", "State": "restarting",
             "Status": "Restarting (1) 5 seconds ago", "Ports": [], "Mounts": [], "Created": 1700000000},
            {"Id": "eee000bbb222", "Names": ["/watchtower"], "Image": "containrrr/watchtower:latest", "ImageID": "sha256:w", "State": "exited",
             "Status": "Exited (0)", "Ports": [], "Mounts": [], "Created": 1700000000}],
        "/api/endpoints/1/docker/containers/abc123def456/changes": [{"Kind": 0, "Path": "/usr"}, {"Kind": 1, "Path": "/usr/bin/xmrig"},
                                                                    {"Kind": 1, "Path": "/tmp/sess_1"}],
        "/api/endpoints/1/docker/images/json": [{"Id": "sha256:p", "Created": 1600000000, "RepoTags": ["portainer/portainer-ce:2.21.4"]}],
        "/api/endpoints/1/docker/containers/abc123def456/json": {"RestartCount": 0, "HostConfig": {"Privileged": False, "NetworkMode": "bridge",
                                                                 "RestartPolicy": {"Name": "always"}}, "State": {"ExitCode": 0}, "Config": {"User": ""}},
    }
    if p in data:
        return httpx.Response(200, json=data[p])
    return httpx.Response(404, json={})


def test_portainer():
    facts, res = run_kind("portainer", portainer_handler)
    assert facts["portainer"]["latest_release"] == "2.24.0"
    assert by_id(res, "PTN-001")[0].status == "fail"  # 'nas' environment down
    assert by_id(res, "PTN-002")[0].status == "fail"  # restarting container
    assert by_id(res, "PTN-003")[0].status == "fail"  # outdated Portainer
    assert by_id(res, "CTR-004")[0].status == "fail" and by_id(res, "CTR-005")[0].status == "fail"  # docker.sock + public admin UI
    stacks = next(s for s in facts["inventory"]["sections"] if s["title"] == "Stacks")
    assert stacks["rows"][0][6] == 5 and stacks["actions"][0]["action"] == "redeploy_stack"
    assert by_id(res, "CTR-015")[0].status == "fail" and "xmrig" in by_id(res, "CTR-015")[0].evidence  # runtime drift
    assert by_id(res, "CTR-016")[0].status == "warn" and "watchtower" in by_id(res, "CTR-016")[0].evidence
    assert by_id(res, "PTN-004")[0].status == "warn"  # admin token although NovaShield only reads


def test_portainer_redeploy_action():
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path, dict(request.url.params)))
        if request.url.path == "/api/stacks/5" and request.method == "GET":
            return httpx.Response(200, json={"Id": 5, "Name": "web", "Env": [{"name": "A", "value": "1"}], "GitConfig": {"ReferenceName": "refs/heads/main"}})
        return httpx.Response(200, json={})

    api = ApiTarget(address="p.example", port=443, secret="s", transport=httpx.MockTransport(handler))
    msg = asyncio.run(integrations.action("portainer", api, "redeploy_stack", {"stack_id": 5, "env_id": 1}))
    assert "redeployed" in msg and ("PUT", "/api/stacks/5/git/redeploy", {"endpointId": "1"}) in calls


def test_portainer_redeploy_refused_while_containers_show_drift():
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        p = request.url.path
        if p == "/api/stacks/5":
            return httpx.Response(200, json={"Id": 5, "Name": "web", "Env": [], "GitConfig": {"ReferenceName": "refs/heads/main"}})
        if p == "/api/endpoints/1/docker/containers/json":
            assert request.url.params["all"] == "1"  # stopped containers count too
            if "com.docker.compose.project=web" in request.url.params["filters"]:
                return httpx.Response(200, json=[{"Id": "abc123", "Names": ["/web-app-1"]}])
            if "com.docker.stack.namespace=web" in request.url.params["filters"]:  # swarm stacks
                return httpx.Response(200, json=[{"Id": "def456", "Names": ["/web_app.1"]}])
            return httpx.Response(200, json=[])
        if p == "/api/endpoints/1/docker/containers/abc123/changes":
            return httpx.Response(200, json=[{"Kind": 0, "Path": "/etc/passwd"}, {"Kind": 1, "Path": "/dev/shm/.k"}])
        if p == "/api/endpoints/1/docker/containers/def456/changes":
            return httpx.Response(500, json={})  # cannot be checked: counts as modified
        return httpx.Response(200, json={})

    api = ApiTarget(address="p.example", port=443, secret="s", transport=httpx.MockTransport(handler))
    with pytest.raises(ApiError, match="destroy the evidence") as e:
        asyncio.run(integrations.action("portainer", api, "redeploy_stack", {"stack_id": 5, "env_id": 1}))
    assert "could not check web_app.1" in str(e.value)
    assert not any(m == "PUT" for m, _ in calls)
    msg = asyncio.run(integrations.action("portainer", api, "redeploy_stack", {"stack_id": 5, "env_id": 1, "force": True}))
    assert "redeployed" in msg and ("PUT", "/api/stacks/5/git/redeploy") in calls


def test_mikrotik():
    def handler(request: httpx.Request) -> httpx.Response:
        p = request.url.path
        data = {
            "/rest/system/resource": {"version": "7.14.3 (stable)", "board-name": "hAP ax3", "uptime": "3w", "cpu-load": "3"},
            "/rest/system/package/update/check-for-updates": [{"status": "New version is available", "installed-version": "7.14.3", "latest-version": "7.16.1"}],
            "/rest/ip/service": [{"name": "telnet", "port": "23", "disabled": "false"}, {"name": "winbox", "port": "8291", "disabled": "false", "address": ""},
                                 {"name": "www-ssl", "port": "443", "disabled": "false", "address": "192.168.88.0/24"}],
            "/rest/user": [{"name": "admin", "group": "full"}, {"name": "u", "group": "full"}], "/rest/ip/dns": {"allow-remote-requests": "true"},
            "/rest/user/group": [{"name": "full", "policy": "local,telnet,ssh,reboot,read,write,policy,test,winbox,password,web,sniff,sensitive,api,rest-api"},
                                 {"name": "read", "policy": "local,telnet,ssh,read,test,winbox,web,api,rest-api,!write,!policy,!sensitive"}],
            "/rest/ip/firewall/filter": [{"chain": "input", "action": "accept", "disabled": "false"}],
            "/rest/ip/upnp": {"enabled": "false"}, "/rest/ip/socks": {"enabled": "true"}, "/rest/ip/proxy": {"enabled": "false"},
            "/rest/snmp": {"enabled": "true"}, "/rest/snmp/community": [{"name": "public", "disabled": "false"}],
        }
        return httpx.Response(200, json=data.get(p, {}))

    facts, res = run_kind("mikrotik", handler)
    assert facts["mikrotik"]["latest"] == "7.16.1"
    for cid in ("MKT-001", "MKT-002", "MKT-004", "MKT-005", "MKT-006", "MKT-007", "MKT-010"):
        assert by_id(res, cid)[0].status == "fail", cid
    assert by_id(res, "MKT-003")[0].evidence == "winbox"
    assert by_id(res, "MKT-011")[0].status == "warn" and facts["mikrotik"]["account_group"] == "full"


def test_opnsense():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/core/firmware/status":
            return httpx.Response(200, json={"status": "update", "updates": "4", "status_msg": "There are 4 updates available",
                                             "product": {"product_version": "24.7.9"}})
        if request.url.path == "/api/core/service/search":
            return httpx.Response(200, json={"rows": [{"name": "unbound", "running": 1}, {"name": "wireguard", "running": 0}]})
        return httpx.Response(200, json={})

    facts, res = run_kind("opnsense", handler, {"firmware_wait": 0})
    assert facts["opnsense"]["version"] == "24.7.9"
    assert by_id(res, "OPN-001")[0].status == "fail" and by_id(res, "OPN-003")[0].evidence == "wireguard"


WIN = {"os": {"caption": "Microsoft Windows 10 Pro", "version": "10.0.19045", "build": "19045", "ubr": 5131, "displayVersion": "22H2",
              "edition": "Professional", "lastBoot": "2026-11-30T08:00:00Z"},
       "hostname": "GAMING-PC", "isAdmin": True, "defender": {"enabled": True, "realtime": False, "sigAgeDays": 9},
       "av": [], "firewall": [{"name": "Domain", "enabled": True}, {"name": "Private", "enabled": True}, {"name": "Public", "enabled": False}],
       "rdp": {"enabled": True, "nla": False, "port": 3389}, "smb": {"v1": True}, "uac": {"enabled": True},
       "bitlocker": [{"mount": "C:", "status": "Off", "pct": 0}], "systemDrive": "C:", "admins": ["GAMING-PC\\nico"],
       "guestEnabled": False, "builtinAdmin": {"enabled": False, "name": "Administrator"}, "pwNeverExpires": [],
       "lastHotfix": {"id": "KB5040427", "installed": "2025-07-10T00:00:00Z"},
       "pending": [{"title": "2026-11 Cumulative Update", "severity": "Critical", "kb": "5050000", "security": True}],
       "rebootPending": True, "autoUpdate": {}, "listening": [{"addr": "0.0.0.0", "port": 3389, "process": "svchost"}],
       "health": {"cpu": 12, "memTotalMB": 16000, "memFreeMB": 800, "nproc": 8, "disks": [{"name": "C:", "size": 500000000000, "free": 10000000000}]},
       "stoppedAuto": ["Spooler"], "failedLogons": [{"ip": "203.0.113.9", "count": 120}], "now": 1796472000}


def test_windows():
    assert win.eol("Microsoft Windows 10 Pro", "22H2", "Professional") == date(2025, 10, 14)
    assert win.eol("Microsoft Windows Server 2022 Standard", "", "ServerStandard") == date(2031, 10, 14)
    assert "EncodedCommand" in win.command(5)
    facts = win.to_facts(json.loads(json.dumps(WIN)))
    assert facts["health"]["mem_pct"] == 95.0 and facts["disks"][0]["pct"] == 98
    res = {r.check_id: r for r in checks.run_checks(checks.Context(kind="windows", facts=facts, today=date(2026, 12, 5)))}
    for cid in ("WIN-001", "WIN-003", "WIN-004", "WIN-005", "WIN-007", "WIN-010", "WIN-011", "WIN-012", "WIN-013", "HLT-001", "HLT-003", "HLT-006"):
        assert res[cid].status == "fail", cid
    assert res["WIN-013"].severity == "critical" and res["WIN-010"].severity == "critical"
    assert res["WIN-015"].status == "warn"


def test_proxmox_checks():
    p = parse_proxmox(["version=pve-manager/8.2.4/faa83925c9641325 (running kernel: 6.8.8-2-pve)",
                       "enterprise_repo=deb https://enterprise.proxmox.com/debian/pve bookworm pve-enterprise",
                       "subscription=notfound", "backup_jobs=0", "tfa_root=0", "fw_cluster=0", "vm=100|homeassistant|running", "ct=101|pihole|running"])
    facts = {"proxmox": p, "sshd": {"config": {}}}
    from novashield.scanner import checks_integrations

    res = {r.check_id: r for r in checks_integrations.proxmox(checks.Context(kind="linux", facts=facts))}
    assert res["PVE-001"].status == "fail" and res["PVE-002"].status == "fail" and res["PVE-003"].status == "fail"
    assert "homeassistant" in res["PVE-005"].evidence
