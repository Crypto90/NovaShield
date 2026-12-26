# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Amazon Web Services: EC2 and Elastic Beanstalk in one region, read-only.

Requests are signed with AWS Signature Version 4 (no SDK needed). Recommended: a dedicated IAM user
with the managed policies AmazonEC2ReadOnlyAccess and AWSElasticBeanstalkReadOnly. The optional fix
buttons additionally need ec2:ModifyInstanceMetadataOptions and elasticbeanstalk:RestartAppServer.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, unquote, urlencode, urlsplit

import httpx

from ..netutil import MIB, Client
from .base import ApiError, ApiTarget, parse_xml, section_kv, section_table

LABEL = "AWS (EC2 & Elastic Beanstalk)"
DEFAULTS = {"port": 443, "scheme": "https", "verify_tls": True, "address": "eu-central-1"}
FIELDS = {"username": "Access key ID", "secret": "Secret access key",
          "help": "Address = AWS region (e.g. eu-central-1) - add one system per region. Use a dedicated IAM user with the managed "
                  "policies AmazonEC2ReadOnlyAccess and AWSElasticBeanstalkReadOnly. The fix buttons also need "
                  "ec2:ModifyInstanceMetadataOptions and elasticbeanstalk:RestartAppServer."}
REGION_RE = re.compile(r"^[a-z]{2}(-gov)?-[a-z]+-\d$")
EC2_VERSION, EB_VERSION = "2016-11-15", "2010-12-01"
SENSITIVE = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 1433: "MSSQL", 1521: "Oracle", 6379: "Redis",
             27017: "MongoDB", 9200: "Elasticsearch", 11211: "Memcached", 2375: "Docker API", 2376: "Docker API (TLS)",
             5900: "VNC", 23: "Telnet", 445: "SMB", 21: "FTP", 5601: "Kibana", 8086: "InfluxDB", 9000: "Portainer/PHP-FPM",
             10250: "Kubelet", 5984: "CouchDB", 9042: "Cassandra", 15672: "RabbitMQ admin"}
WORLD = ("0.0.0.0/0", "::/0")


# ------------------------------------------------------------------ Signature Version 4

def _hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def sigv4_headers(method: str, url: str, region: str, service: str, key_id: str, secret: str, body: bytes = b"",
                  headers: dict[str, str] | None = None, amz_date: str | None = None, session_token: str = "") -> dict[str, str]:
    """Return the request headers including Authorization (AWS Signature Version 4). `url` is percent-encoded already: what is
    signed is encoded once, as S3 expects it. A body that is sent in pieces is not passed; its hash is in x-amz-content-sha256."""
    u = urlsplit(url)
    amz_date = amz_date or datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    date = amz_date[:8]
    hdrs = {k.lower(): str(v).strip() for k, v in (headers or {}).items()}
    hdrs["host"] = u.netloc
    hdrs["x-amz-date"] = amz_date
    if session_token:
        hdrs["x-amz-security-token"] = session_token
    signed = ";".join(sorted(hdrs))
    canon_headers = "".join(f"{k}:{' '.join(hdrs[k].split())}\n" for k in sorted(hdrs))
    query = "&".join("=".join(p) for p in sorted([quote(unquote(x), safe="-_.~") for x in p.partition("=")[::2]] for p in u.query.split("&") if p))
    canonical = "\n".join([method, quote(unquote(u.path) or "/", safe="/-_.~"), query, canon_headers, signed,
                           hdrs.get("x-amz-content-sha256") or hashlib.sha256(body).hexdigest()])
    scope = f"{date}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
    k = _hmac(_hmac(_hmac(_hmac(("AWS4" + secret).encode(), date), region), service), "aws4_request")
    sig = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
    out = {k2: v for k2, v in hdrs.items() if k2 != "host"}
    out["authorization"] = f"AWS4-HMAC-SHA256 Credential={key_id}/{scope}, SignedHeaders={signed}, Signature={sig}"
    return out


def _endpoint(service: str, region: str) -> str:
    suffix = "amazonaws.com.cn" if region.startswith("cn-") else "amazonaws.com"
    return f"https://{service}.{region}.{suffix}/"


def _strip_ns(root: ET.Element) -> ET.Element:
    for el in root.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    return root


async def query(c: httpx.AsyncClient, api: ApiTarget, service: str, version: str, action: str, params: dict[str, Any] | None = None) -> ET.Element:
    region = api.address.strip()
    url = _endpoint(service, region)
    body = urlencode({"Action": action, "Version": version, **{k: str(v) for k, v in (params or {}).items()}}).encode()
    headers = sigv4_headers("POST", url, region, service, api.username, api.secret, body,
                            {"content-type": "application/x-www-form-urlencoded; charset=utf-8"},
                            session_token=str(api.options.get("session_token") or ""))
    r = await c.post(url, content=body, headers=headers)
    try:
        root = _strip_ns(parse_xml(r.content))
    except ET.ParseError as exc:
        raise ApiError(f"{service} {action}: HTTP {r.status_code}, unreadable answer") from exc
    if r.status_code >= 400:
        code = root.findtext(".//Code") or f"HTTP {r.status_code}"
        msg = root.findtext(".//Message") or ""
        if code in ("AuthFailure", "InvalidClientTokenId", "SignatureDoesNotMatch", "UnrecognizedClientException"):
            raise ApiError(f"AWS rejected the access key ({code})")
        raise ApiError(f"{service} {action}: {code} {msg}"[:300])
    return root


def _t(el: ET.Element | None, path: str, default: str = "") -> str:
    if el is None:
        return default
    v = el.findtext(path)
    return v.strip() if v else default


def _tags(el: ET.Element) -> dict[str, str]:
    return {_t(i, "key"): _t(i, "value") for i in el.findall("tagSet/item")}


# ------------------------------------------------------------------ collection

async def _paged(c, api, action: str, params: dict[str, Any], item_path: str) -> list[ET.Element]:
    out: list[ET.Element] = []
    token = ""
    for _ in range(50):
        p = dict(params)
        if token:
            p["NextToken"] = token
        root = await query(c, api, "ec2", EC2_VERSION, action, p)
        out += root.findall(item_path)
        token = _t(root, "nextToken")
        if not token:
            break
    return out


def _rules(sg: ET.Element) -> list[dict[str, Any]]:
    rules = []
    for p in sg.findall("ipPermissions/item"):
        proto = _t(p, "ipProtocol")
        lo, hi = _t(p, "fromPort"), _t(p, "toPort")
        cidrs = [_t(r, "cidrIp") for r in p.findall("ipRanges/item")] + [_t(r, "cidrIpv6") for r in p.findall("ipv6Ranges/item")]
        rules.append({"proto": "all" if proto == "-1" else proto, "from": int(lo) if lo.lstrip("-").isdigit() else None,
                      "to": int(hi) if hi.lstrip("-").isdigit() else None, "cidrs": [x for x in cidrs if x],
                      "groups": [_t(g, "groupId") for g in p.findall("groups/item")]})
    return rules


def open_findings(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Rules reachable from the whole internet, with the sensitive ports they expose."""
    out = []
    for r in rules:
        if not any(c in WORLD for c in r["cidrs"]):
            continue
        if r["proto"] == "all" or (r["from"] in (0, -1, None) and r["to"] in (65535, -1, None) and r["proto"] in ("tcp", "udp", "all")):
            out.append({**r, "exposes": ["all ports"], "all": True})
            continue
        if r["proto"] not in ("tcp", "udp", "6", "17"):
            continue
        lo, hi = r["from"] or 0, r["to"] if r["to"] is not None else r["from"] or 0
        exposed = [f"{p} {n}" for p, n in SENSITIVE.items() if lo <= p <= hi]
        out.append({**r, "exposes": exposed, "all": False})
    return out


async def collect(api: ApiTarget) -> dict:
    region = api.address.strip()
    if not REGION_RE.match(region):
        raise ApiError("the address must be an AWS region, e.g. eu-central-1")
    errors: dict[str, str] = {}
    instances: list[dict[str, Any]] = []
    sgs: list[dict[str, Any]] = []
    unencrypted: list[dict[str, Any]] = []
    public_snaps: list[str] = []
    public_amis: list[str] = []
    idle_eips: list[str] = []
    envs: list[dict[str, Any]] = []
    async with Client(limit=50 * MIB, timeout=30, transport=api.transport,
                      headers={"User-Agent": "NovaShield", "Accept-Encoding": "gzip"}) as c:
        for it in await _paged(c, api, "DescribeInstances", {"MaxResults": 1000}, "reservationSet/item/instancesSet/item"):
            tags = _tags(it)
            md = it.find("metadataOptions")
            instances.append({
                "id": _t(it, "instanceId"), "name": tags.get("Name", ""), "type": _t(it, "instanceType"),
                "state": _t(it, "instanceState/name"), "public_ip": _t(it, "ipAddress"), "private_ip": _t(it, "privateIpAddress"),
                "image": _t(it, "imageId"), "launched": _t(it, "launchTime"), "key": _t(it, "keyName"),
                "platform": "windows" if "windows" in (_t(it, "platform") + _t(it, "platformDetails")).lower() else "linux",
                "imds_tokens": _t(md, "httpTokens", "optional"), "imds_endpoint": _t(md, "httpEndpoint", "enabled"),
                "sgs": [_t(g, "groupId") for g in it.findall("groupSet/item")], "role": _t(it, "iamInstanceProfile/arn"),
                "eb_env": tags.get("elasticbeanstalk:environment-name", ""),
            })
        used = {g for i in instances if i["state"] != "terminated" for g in i["sgs"]}
        for sg in await _paged(c, api, "DescribeSecurityGroups", {"MaxResults": 1000}, "securityGroupInfo/item"):
            gid = _t(sg, "groupId")
            sgs.append({"id": gid, "name": _t(sg, "groupName"), "vpc": _t(sg, "vpcId"), "rules": _rules(sg), "in_use": gid in used})
        try:
            for v in await _paged(c, api, "DescribeVolumes", {"MaxResults": 500}, "volumeSet/item"):
                if _t(v, "encrypted") != "true":
                    unencrypted.append({"id": _t(v, "volumeId"), "size": _t(v, "size"),
                                        "instance": _t(v, "attachmentSet/item/instanceId")})
        except ApiError as exc:
            errors["volumes"] = str(exc)
        try:
            root = await query(c, api, "ec2", EC2_VERSION, "DescribeSnapshots", {"Owner.1": "self", "RestorableBy.1": "all"})
            public_snaps = [_t(s, "snapshotId") for s in root.findall("snapshotSet/item")]
        except ApiError as exc:
            errors["snapshots"] = str(exc)
        try:
            root = await query(c, api, "ec2", EC2_VERSION, "DescribeImages", {"Owner.1": "self"})
            public_amis = [_t(i, "imageId") for i in root.findall("imagesSet/item") if _t(i, "isPublic") == "true"]
        except ApiError as exc:
            errors["images"] = str(exc)
        try:
            root = await query(c, api, "ec2", EC2_VERSION, "DescribeAddresses")
            idle_eips = [_t(a, "publicIp") for a in root.findall("addressesSet/item") if not _t(a, "associationId")]
        except ApiError as exc:
            errors["addresses"] = str(exc)
        try:
            root = await query(c, api, "elasticbeanstalk", EB_VERSION, "DescribeEnvironments", {"IncludeDeleted": "false"})
            platforms: dict[str, dict[str, str]] = {}
            for e in root.findall(".//Environments/member"):
                env = {"name": _t(e, "EnvironmentName"), "app": _t(e, "ApplicationName"), "id": _t(e, "EnvironmentId"),
                       "platform_arn": _t(e, "PlatformArn"), "stack": _t(e, "SolutionStackName"), "health": _t(e, "Health"),
                       "health_status": _t(e, "HealthStatus"), "status": _t(e, "Status"), "version": _t(e, "VersionLabel"),
                       "cname": _t(e, "CNAME"), "updated": _t(e, "DateUpdated"), "tier": _t(e, "Tier/Name")}
                arn = env["platform_arn"]
                if arn and arn not in platforms:
                    try:
                        pr = await query(c, api, "elasticbeanstalk", EB_VERSION, "DescribePlatformVersion", {"PlatformArn": arn})
                        platforms[arn] = {"lifecycle": _t(pr, ".//PlatformLifecycleState"),
                                          "branch_state": _t(pr, ".//PlatformBranchLifecycleState"),
                                          "branch": _t(pr, ".//PlatformBranchName"), "status": _t(pr, ".//PlatformStatus")}
                    except ApiError:
                        platforms[arn] = {}
                env.update({f"platform_{k}": v for k, v in platforms.get(arn, {}).items()})
                try:
                    cr = await query(c, api, "elasticbeanstalk", EB_VERSION, "DescribeConfigurationSettings",
                                     {"ApplicationName": env["app"], "EnvironmentName": env["name"]})
                    opts = {(_t(o, "Namespace"), _t(o, "OptionName")): _t(o, "Value") for o in cr.findall(".//OptionSettings/member")}
                    env["managed_updates"] = opts.get(("aws:elasticbeanstalk:managedactions", "ManagedActionsEnabled"), "")
                    env["update_level"] = opts.get(("aws:elasticbeanstalk:managedactions:platformupdate", "UpdateLevel"), "")
                    env["imdsv1_disabled"] = opts.get(("aws:autoscaling:launchconfiguration", "DisableIMDSv1"), "")
                    env["env_type"] = opts.get(("aws:elasticbeanstalk:environment", "EnvironmentType"), "")
                    env["https_listener"] = any(ns.startswith(("aws:elbv2:listener:443", "aws:elb:listener:443")) and
                                                k == "ListenerEnabled" and v == "true" for (ns, k), v in opts.items()) or \
                        any(ns == "aws:elb:listener:443" for (ns, _k) in opts)
                except ApiError as exc:
                    env["config_error"] = str(exc)
                envs.append(env)
        except ApiError as exc:
            errors["elasticbeanstalk"] = str(exc)
    running = [i for i in instances if i["state"] == "running"]
    exposed_sgs = [{"id": g["id"], "name": g["name"], "in_use": g["in_use"], "open": open_findings(g["rules"])} for g in sgs]
    exposed_sgs = [g for g in exposed_sgs if g["open"]]
    facts: dict[str, Any] = {
        "os": {"id": "aws", "pretty": f"AWS {region}", "version_id": region},
        "meta": {"hostname": region},
        "aws": {"region": region, "instances": instances, "security_groups_open": exposed_sgs, "unencrypted_volumes": unencrypted,
                "public_snapshots": public_snaps, "public_images": public_amis, "idle_eips": idle_eips, "eb": envs, "errors": errors,
                "public_ips": [i["public_ip"] for i in running if i["public_ip"]]},
        "cloud_devices": [{"ip": i["public_ip"] or i["private_ip"], "name": i["name"] or i["id"], "active": i["state"] == "running",
                           "kind": "windows" if i["platform"] == "windows" else "linux",
                           "guess": f"AWS EC2 {i['id']} ({i['type']}{', Elastic Beanstalk ' + i['eb_env'] if i['eb_env'] else ''})"}
                          for i in instances if i["state"] in ("running", "stopped") and (i["public_ip"] or i["private_ip"])],
    }
    facts["inventory"] = {"sections": [
        section_kv(f"AWS {region}", {"Instances": f"{len(running)} running / {len(instances)}", "Elastic Beanstalk environments": len(envs),
                                     "Security groups open to the internet": len(exposed_sgs), "Unencrypted volumes": len(unencrypted),
                                     "Public snapshots / AMIs": f"{len(public_snaps)} / {len(public_amis)}",
                                     "Unused Elastic IPs": len(idle_eips), "Errors": "; ".join(f"{k}: {v}" for k, v in errors.items()) or "none"}),
        section_table("EC2 instances", ["Name", "Instance", "Type", "State", "Public IP", "Private IP", "IMDS", "Platform"],
                      [[i["name"], i["id"], i["type"], i["state"], i["public_ip"], i["private_ip"],
                        "v2 only" if i["imds_tokens"] == "required" else ("off" if i["imds_endpoint"] == "disabled" else "v1 allowed"),
                        i["platform"], i["id"]] for i in instances],
                      actions=[{"label": "Enforce IMDSv2", "action": "enforce_imdsv2", "params": {"instance_id": 8},
                                "confirm": "Require session tokens for the instance metadata service (IMDSv2)? Software that "
                                           "still uses IMDSv1 on this instance loses access to its credentials."}]),
        section_table("Security groups open to the internet", ["Group", "Name", "In use", "Open rules"],
                      [[g["id"], g["name"], "yes" if g["in_use"] else "no",
                        "; ".join(f"{r['proto']} {r['from'] if r['from'] is not None else ''}-{r['to'] if r['to'] is not None else ''} "
                                  f"({', '.join(r['exposes']) or 'other'})" for r in g["open"])] for g in exposed_sgs]),
        section_table("Elastic Beanstalk environments", ["Environment", "Application", "Health", "Status", "Platform", "Platform state",
                                                         "Managed updates", "URL"],
                      [[e["name"], e["app"], e["health"], e["status"], e.get("platform_branch") or e["stack"],
                        e.get("platform_branch_state") or e.get("platform_lifecycle") or "", e.get("managed_updates") or "?",
                        e["cname"], e["name"]] for e in envs],
                      actions=[{"label": "Restart app servers", "action": "restart_app_server", "params": {"environment": 8},
                                "confirm": "Restart the application server on every instance of this environment?"}]),
    ]}
    return facts


# ------------------------------------------------------------------ actions

async def enforce_imdsv2(api: ApiTarget, params: dict) -> str:
    iid = str(params.get("instance_id", ""))
    if not re.match(r"^i-[0-9a-f]{8,17}$", iid):
        raise ApiError("invalid instance id")
    async with Client(limit=50 * MIB, timeout=30, transport=api.transport) as c:
        await query(c, api, "ec2", EC2_VERSION, "ModifyInstanceMetadataOptions",
                    {"InstanceId": iid, "HttpTokens": "required", "HttpEndpoint": "enabled"})
    return f"{iid}: IMDSv2 is now required"


async def restart_app_server(api: ApiTarget, params: dict) -> str:
    env = str(params.get("environment", ""))
    if not re.match(r"^[A-Za-z0-9-]{4,40}$", env):
        raise ApiError("invalid environment name")
    async with Client(limit=50 * MIB, timeout=30, transport=api.transport) as c:
        await query(c, api, "elasticbeanstalk", EB_VERSION, "RestartAppServer", {"EnvironmentName": env})
    return f"{env}: app servers are restarting"


ACTIONS = {"enforce_imdsv2": enforce_imdsv2, "restart_app_server": restart_app_server}
