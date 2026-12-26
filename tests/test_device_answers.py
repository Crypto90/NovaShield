# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What a device refuses or does not answer is not reported as fine."""
import asyncio
import re
from datetime import date

import httpx
import pytest

from novashield import integrations
from novashield.integrations.base import ApiTarget
from novashield.scanner import checks

TODAY = date(2026, 12, 22)


def run(kind, handler, options=None, today=TODAY, address="dev.example"):
    api = ApiTarget(address=address, port=443, username="u", secret="s", transport=httpx.MockTransport(handler), options=options or {})
    facts = asyncio.run(integrations.collect(kind, api))
    return facts, {r.check_id: r for r in checks.run_checks(checks.Context(kind=kind, facts=facts, today=today))}


def states(res, *ids):
    return [res[i].status for i in ids]


# --------------------------------------------------------------------------- OPNsense

NEVER = "Firmware status requires to check for update first to provide more information."


def opnsense(status, services=None, product=None, calls=None):
    """`status`: the answer about the firmware, in the form of OPNsense's FirmwareController."""
    def handler(req):
        if calls is not None:
            calls.append((req.method, req.url.path))
        if req.url.path == "/api/core/firmware/status":
            return httpx.Response(200, json={**status, "product": {"product_version": "26.7.3", "product_latest": "26.7.3", **(product or {})}})
        if req.url.path == "/api/core/service/search" and services is not None:
            return httpx.Response(200, json={"rows": services})
        return httpx.Response(403, json={"status": 403, "message": "Forbidden"})
    return handler


FINE = {"status": "none", "status_msg": "There are no updates available on the selected mirror.", "connection": "ok", "repository": "ok"}


def test_opnsense_is_up_to_date_only_after_it_has_looked():
    _, res = run("opnsense", opnsense({"status": "none", "status_msg": NEVER}))
    assert res["OPN-001"].status == "na" and NEVER in res["OPN-001"].detail and "Firmware update check" in res["OPN-001"].remediation
    broken = "An error occurred while connecting to the selected mirror."
    _, res = run("opnsense", opnsense({"status": "error", "status_msg": broken, "last_check": "Tue Dec 22 09:15:03 CET 2026", "connection": "error"}))
    assert res["OPN-001"].status == "na" and broken in res["OPN-001"].detail
    facts, res = run("opnsense", opnsense({**FINE, "last_check": "Mon Dec 14 09:15:03 CET 2026"}))
    assert res["OPN-001"].status == "pass" and "2026-12-14" in res["OPN-001"].detail
    assert ["Last looked for updates", "Mon Dec 14 09:15:03 CET 2026"] in facts["inventory"]["sections"][0]["items"]
    _, res = run("opnsense", opnsense({**FINE, "last_check": "Sun Nov  1 09:15:03 UTC 2026"}))
    assert res["OPN-001"].status == "na" and "2026-11-01" in res["OPN-001"].detail
    for text in ("unknown", "", "Tue Foo 22 09:15:03 CET 2026", None):
        _, res = run("opnsense", opnsense({**FINE, "last_check": text}))
        assert res["OPN-001"].status == "na", text


def test_opnsense_knows_newer_releases_without_a_check():
    _, res = run("opnsense", opnsense({"status": "none", "status_msg": NEVER}, product={"product_version": "26.7.3_2", "product_latest": "26.7.11"}))
    assert res["OPN-001"].status == "fail" and "26.7.11 is available" in res["OPN-001"].detail
    _, res = run("opnsense", opnsense({"status": "none", "status_msg": NEVER}, product={"product_version": "26.7_5", "product_latest": "26.7.1"}))
    assert res["OPN-001"].status == "fail"
    _, res = run("opnsense", opnsense({**FINE, "last_check": "Mon Dec 21 09:15:03 CET 2026"}, product={"product_version": "26.7.3_2"}))
    assert res["OPN-001"].status == "pass"  # a hotfix of the newest release


def test_opnsense_a_reboot_belongs_to_the_pending_update():
    _, res = run("opnsense", opnsense({"status": "update", "status_reboot": "1", "status_msg": "There is 1 update available. This update requires a reboot.",
                                       "all_packages": {"base": {"name": "base"}}}))
    assert res["OPN-001"].status == "fail" and "restarts the firewall" in res["OPN-001"].remediation and "OPN-002" not in res


def test_opnsense_services_that_could_not_be_read():
    _, res = run("opnsense", opnsense({**FINE, "last_check": "Mon Dec 21 09:15:03 CET 2026"}))
    assert res["OPN-003"].status == "na" and "403" in res["OPN-003"].detail
    for rows, status in (([], "na"), ([{"name": "unbound", "running": 1}], "pass"), ([{"name": "unbound", "running": 0}], "warn")):
        assert run("opnsense", opnsense(FINE, services=rows))[1]["OPN-003"].status == status


def test_opnsense_looks_for_updates_only_when_asked_and_waits_for_the_result():
    calls = []
    run("opnsense", opnsense(FINE, calls=calls))
    assert {m for m, _ in calls} == {"GET"}
    calls.clear()
    run("opnsense", opnsense(FINE, calls=calls), options={"refresh_updates": True})
    assert calls[:2] == [("POST", "/api/core/firmware/status"), ("GET", "/api/core/firmware/status")]


# --------------------------------------------------------------------------- FRITZ!Box

BOX = {"DeviceInfo:1#GetInfo": {"NewModelName": "FRITZ!Box 6690 Cable", "NewSoftwareVersion": "8.02"},
       "UserInterface:1#GetInfo": {"NewUpgradeAvailable": "0"}, "X_AVM-DE_RemoteAccess:1#GetInfo": {"NewEnabled": "0"},
       "X_AVM-DE_UPnP:1#GetInfo": {"NewEnable": "0"}, "Layer3Forwarding:1#GetDefaultConnectionService": {"NewDefaultConnectionService": "1.WANIPConnection.1"},
       "WANPPPConnection:1#GetExternalIPAddress": {"NewExternalIPAddress": "0.0.0.0"}, "WANPPPConnection:1#GetPortMappingNumberOfEntries": {"NewPortMappingNumberOfEntries": "0"},
       "WANIPConnection:1#GetExternalIPAddress": {"NewExternalIPAddress": "198.51.100.77"},
       "WANIPConnection:1#GetPortMappingNumberOfEntries": {"NewPortMappingNumberOfEntries": "1"},
       "WANIPConnection:1#GetGenericPortMappingEntry": {"NewExternalPort": "3389", "NewProtocol": "TCP", "NewInternalClient": "192.168.178.20",
                                                       "NewInternalPort": "3389", "NewEnabled": "1", "NewPortMappingDescription": "rdp"}}


def fritz(answers, offered=None):
    """`offered`: the services in the box's description (default: those with an answer)."""
    services = offered or {k.split("#")[0] for k in answers}

    def handler(req):
        if req.url.path == "/tr64desc.xml":
            return httpx.Response(200, text="<root>" + "".join(f"<service><serviceType>urn:dslforum-org:service:{s}</serviceType><controlURL>/{s}</controlURL></service>"
                                                               for s in sorted(services)) + "</root>")
        key = req.headers["SOAPACTION"].strip('"').split(":service:")[1]
        if key not in answers:
            return httpx.Response(500, text="<fault><errorCode>606</errorCode><errorDescription>Action Not Authorized</errorDescription></fault>")
        action = key.split("#")[1]
        return httpx.Response(200, text=f"<x><{action}Response>" + "".join(f"<{k}>{v}</{k}>" for k, v in answers[key].items()) + f"</{action}Response></x>")
    return handler


ALL = {k.split("#")[0] for k in BOX}
FRB = ("FRB-001", "FRB-002", "FRB-004", "FRB-005")


def test_fritzbox_reads_the_forwardings_of_its_internet_connection():
    facts, res = run("fritzbox", fritz(BOX))
    f = facts["fritzbox"]
    assert f["wan_ip"] == "198.51.100.77" and [m["external_port"] for m in f["port_mappings"]] == [3389]
    assert res["FRB-005"].status == "fail" and "FRB-008" not in res and not f["errors"]
    pppoe = {**BOX, "Layer3Forwarding:1#GetDefaultConnectionService": {"NewDefaultConnectionService": "1.WANPPPConnection.1"},
             "WANPPPConnection:1#GetExternalIPAddress": {"NewExternalIPAddress": "203.0.113.5"}}
    facts, res = run("fritzbox", fritz(pppoe))
    assert facts["fritzbox"]["wan_ip"] == "203.0.113.5" and res["FRB-005"].status == "pass"
    # the box does not say which one it uses: both are read, the same forwarding counts once
    both = {k: v for k, v in BOX.items() if "Layer3" not in k}
    both.update({k.replace("WANIP", "WANPPP"): v for k, v in both.items() if k.startswith("WANIP") and "GetExternal" not in k})
    facts, res = run("fritzbox", fritz(both))
    assert facts["fritzbox"]["wan_ip"] == "198.51.100.77" and len(facts["fritzbox"]["port_mappings"]) == 1 and res["FRB-005"].status == "fail"


def test_fritzbox_without_the_right_to_read():
    facts, res = run("fritzbox", fritz({k: v for k, v in BOX.items() if k.startswith("DeviceInfo")}, ALL))
    assert states(res, *FRB) == ["na"] * 4 and "HTTP 500" in res["FRB-005"].detail
    assert res["FRB-008"].status == "warn" and "port forwardings" in res["FRB-008"].evidence and "FRITZ!Box settings" in res["FRB-008"].remediation
    kv = dict(facts["inventory"]["sections"][0]["items"])
    assert kv["Update available"] == kv["Remote access (internet)"] == kv["UPnP port sharing"] == "unknown"
    # the number of forwardings is known, one of them is not
    facts, res = run("fritzbox", fritz({k: v for k, v in BOX.items() if "GetGeneric" not in k}))
    assert res["FRB-005"].status == "na" and res["FRB-001"].status == "pass"


def test_fritzbox_model_without_a_service():
    facts, res = run("fritzbox", fritz({k: v for k, v in BOX.items() if k.startswith(("DeviceInfo", "UserInterface"))}))
    assert states(res, *FRB) == ["pass", "na", "na", "na"] and "does not offer" in res["FRB-005"].detail
    assert "FRB-008" not in res  # nothing was refused
    assert states(run("fritzbox", fritz({**BOX, "WANIPConnection:1#GetPortMappingNumberOfEntries": {"NewPortMappingNumberOfEntries": "0"}}))[1], *FRB) == ["pass"] * 4


# --------------------------------------------------------------------------- MikroTik

ROUTER = {"/rest/system/resource": {"version": "7.14.3 (stable)", "board-name": "hAP"},
          "/rest/system/package/update/check-for-updates": [{"status": "finding out latest version..."},
                                                            {"status": "System is already up to date", "installed-version": "7.14.3", "latest-version": "7.14.3"}],
          "/rest/ip/service": [{"name": "www-ssl", "port": "443", "disabled": "false", "address": "192.168.88.0/24"}],
          "/rest/user": [{"name": "u", "group": "ro"}], "/rest/user/group": [{"name": "ro", "policy": "read,api,rest-api,!write"}],
          "/rest/ip/dns": {"allow-remote-requests": "false"}, "/rest/ip/firewall/filter": [{"chain": "input", "action": "drop", "disabled": "false"}],
          "/rest/ip/upnp": {"enabled": "false"}, "/rest/ip/socks": {"enabled": "false"}, "/rest/ip/proxy": {"enabled": "false"},
          "/rest/snmp": {"enabled": "false"}, "/rest/snmp/community": [{"name": "public", "disabled": "true"}]}
MKT = [f"MKT-{n:03}" for n in (1, 2, 3, 5, 6, 7, 8, 9, 10)]


def mikrotik(answers, code=500):
    def handler(req):
        if req.url.path in answers:
            return httpx.Response(200, json=answers[req.url.path])
        return httpx.Response(code, json={"detail": "not enough permissions (9)", "error": code, "message": "Internal Server Error"})
    return handler


def test_mikrotik_without_the_right_to_read():
    _, res = run("mikrotik", mikrotik(ROUTER))
    assert states(res, *MKT) == ["pass"] * 9 and "MKT-012" not in res
    _, res = run("mikrotik", mikrotik({k: v for k, v in ROUTER.items() if k == "/rest/system/resource"}))
    assert states(res, *MKT) == ["na"] * 9 and "not enough permissions (9)" in res["MKT-005"].detail
    assert res["MKT-012"].status == "warn" and "firewall" in res["MKT-012"].evidence


@pytest.mark.parametrize("answer", [None, [{"status": "ERROR: connection timed out"}], []])
def test_mikrotik_that_does_not_name_the_newest_version(answer):
    path = "/rest/system/package/update/check-for-updates"
    answers = {k: v for k, v in ROUTER.items() if k != path}
    _, res = run("mikrotik", mikrotik(answers if answer is None else {**answers, path: answer}))
    assert states(res, *MKT) == ["na"] + ["pass"] * 8


# --------------------------------------------------------------------------- Portainer

BOX_JSON = {"/api/status": {"Version": "2.33.0"}, "/api/users/me": {"Id": 1, "Role": 2}, "/api/stacks": [],
            "/api/endpoints": [{"Id": i, "Name": n, "Type": 1, "Status": 1, "Snapshots": [{"RunningContainerCount": 1}]} for i, n in ((1, "local"), (2, "nas"))],
            **{f"/api/endpoints/{i}/docker/containers/json": [{"Id": f"abc{i}", "Names": ["/web"], "Image": "nginx:1.29", "ImageID": "sha256:a", "State": "running", "Status": "Up"}]
               for i in (1, 2)},
            **{f"/api/endpoints/{i}/docker/images/json": [{"Id": "sha256:a", "Created": 1796000000}] for i in (1, 2)},
            **{f"/api/endpoints/{i}/docker/containers/abc{i}/json": {"HostConfig": {}, "State": {"ExitCode": 0}, "Config": {"User": "app"}} for i in (1, 2)},
            **{f"/api/endpoints/{i}/docker/containers/abc{i}/changes": [] for i in (1, 2)}}
CTR = ("PTN-002", "CTR-002", "CTR-004", "CTR-005", "CTR-007", "CTR-009", "CTR-010", "CTR-015")


def portainer(but=r"^$", **more):
    data = {k: v for k, v in {**BOX_JSON, **more}.items() if not re.search(but, k)}

    def handler(req):
        answer = data.get(req.url.path, 403)
        return httpx.Response(answer, json={}) if isinstance(answer, int) else httpx.Response(200, json=answer)
    return handler


def test_portainer_environment_that_shows_no_containers():
    _, res = run("portainer", portainer())
    assert states(res, *CTR) == ["pass"] * 8 and "PTN-005" not in res
    facts, res = run("portainer", portainer("/2/docker/containers/json"))
    assert states(res, *CTR) == ["na"] * 8 and res["PTN-001"].status == "pass"
    assert len(facts["containers"]["containers"]) == 1 and "nas: " in res["PTN-005"].evidence and "local" not in res["PTN-005"].evidence
    assert dict(facts["inventory"]["sections"][0]["items"])["Containers"] == "1, not all could be read"
    # what the other environment shows still counts
    bad = {**BOX_JSON["/api/endpoints/1/docker/containers/abc1/json"], "HostConfig": {"Privileged": True}}
    _, res = run("portainer", portainer("/2/docker/containers/json", **{"/api/endpoints/1/docker/containers/abc1/json": bad}))
    assert res["CTR-002"].status == "fail"


def test_portainer_without_images_details_or_environments():
    facts, res = run("portainer", portainer("images/json"))
    assert len(facts["containers"]["containers"]) == 2  # the containers are known all the same
    assert states(res, *CTR) == ["pass"] * 6 + ["na", "pass"]
    _, res = run("portainer", portainer("/abc2/json"))
    assert states(res, *CTR) == ["na", "na", "pass", "pass", "na", "pass", "pass", "pass"]
    # it ended after the list was made
    gone = {"/api/endpoints/2/docker/containers/abc2/json": 404}
    facts, res = run("portainer", portainer(**gone))
    assert states(res, *CTR) == ["pass"] * 8 and "PTN-005" not in res and [c["name"] for c in facts["containers"]["containers"]] == ["local/web"]
    # one that runs on another node of a swarm is not found either
    listed = {**BOX_JSON["/api/endpoints/2/docker/containers/json"][0], "Portainer": {"Agent": {"NodeName": "node2"}}}
    facts, res = run("portainer", portainer(**gone, **{"/api/endpoints/2/docker/containers/json": [listed]}))
    assert states(res, "PTN-002", "CTR-002", "CTR-007") == ["na"] * 3 and "PTN-005" in res and len(facts["containers"]["containers"]) == 2
    _, res = run("portainer", portainer(**{"/api/endpoints": []}))
    assert states(res, "PTN-001", "PTN-002", "CTR-002", "CTR-010") == ["na"] * 4 and "no environment" in res["PTN-005"].evidence


# --------------------------------------------------------------------------- AWS


def test_aws_calls_that_are_denied():
    empty = {"DescribeInstances": "reservationSet", "DescribeSecurityGroups": "securityGroupInfo", "DescribeVolumes": "volumeSet", "DescribeSnapshots": "snapshotSet",
             "DescribeImages": "imagesSet", "DescribeAddresses": "addressesSet", "DescribeEnvironments": "Environments"}

    def aws(denied):
        def handler(req):
            action = re.search(rb"Action=(\w+)", req.content).group(1).decode()
            if action in denied:
                return httpx.Response(403, text="<R><Errors><Error><Code>UnauthorizedOperation</Code><Message>no</Message></Error></Errors></R>")
            return httpx.Response(200, text=f"<R><{empty[action]}></{empty[action]}></R>")
        return handler
    ids = ("AWS-003", "AWS-004", "AWS-005")
    assert states(run("aws", aws(()), address="eu-central-1")[1], *ids) == ["pass"] * 3
    _, res = run("aws", aws(("DescribeVolumes", "DescribeSnapshots", "DescribeImages")), address="eu-central-1")
    assert states(res, *ids, "AWS-007") == ["na"] * 3 + ["warn"] and "UnauthorizedOperation" in res["AWS-005"].detail


# --------------------------------------------------------------------------- Synology


@pytest.mark.parametrize("online,status", [({"advisories": 0, "unreadable": 212}, "na"), ({"advisories": 0, "unreadable": 0}, "na"), ({"advisories": 90, "unreadable": 122}, "na"),
                                           ({"advisories": 208, "unreadable": 4}, "pass"), ({"advisories": 212, "unreadable": 0}, "pass")])
def test_synology_advisories_that_could_not_be_read(online, status):
    def result(vulns):
        facts = {"sshd": {}, "os": {"id": "synology-dsm", "version_id": "7.2.2", "pretty": "DSM 7.2.2"}, "synology": {"model": "DS420+", "online": online}}
        ctx = checks.Context(kind="linux", facts=facts, osv_status="ok", vulns=vulns, today=TODAY)
        return next(r for r in checks.run_checks(ctx) if r.check_id == "VUL-001")
    assert result([]).status == status
    found = {"vuln_id": "Synology-SA-26:21", "severity": "high", "package": "DSM", "installed_version": "7.2.2", "fixed_version": "7.2.2-72806-11"}
    assert result([found]).status == "fail"
