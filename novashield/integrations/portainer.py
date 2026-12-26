# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Portainer (CE/BE) via its REST API. Create an access token: Portainer > My account > Access tokens."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

import httpx

from ..netutil import MIB, Client
from .base import MAX_ITEMS, ApiError, ApiTarget, section_kv, section_table

LABEL = "Portainer (all Docker environments)"
DEFAULTS = {"port": 443, "scheme": "https", "verify_tls": True}
FIELDS = {"username": "", "secret": "Portainer access token (My account > Access tokens)",
          "help": "NovaShield reads environments, stacks and containers. Use the token of a standard (non-admin) user with "
                  "read access - only the 'pull & redeploy' button needs an admin token, and an admin token lets whoever "
                  "holds it run containers on every Docker host."}
DOCKER_TYPES = {1, 2, 4}  # local docker, agent, edge agent
DRIFT_RE = re.compile(r"^/((usr/)?(local/)?(s?bin|lib(32|64)?)/|etc/(passwd|shadow|group|sudoers|ld\.so\.preload|crontab|cron\.|profile\.d/|rc\.local)|"
                      r"root/\.(ssh|bashrc|profile)|(tmp|dev/shm|var/tmp)/\.[^/]+$)")
# new scripts in web roots and app folders (web shells) - only added files, apps legitimately rewrite their own
WEBSHELL_RE = re.compile(r"^/(var/www|app|srv|opt|home|usr/share/nginx)/.*\.(php[0-9]?|phtml|phar|jspx?|aspx?|cgi|pl|sh|so)$")
MAX_DRIFT_CHECKS = 40
BUDGET = 64 * MIB  # of all answers of one scan: every running container is asked for its details (about 10 KB)


class NotFound(ApiError):
    pass


def drift_of(changes: list[dict] | None) -> dict:
    """Docker's /changes list (Kind 0 = modified, 1 = added, 2 = deleted) -> drift summary like the collector's."""
    sus = [f"{'C' if ch.get('Kind') == 0 else 'A'} {ch.get('Path', '')}" for ch in changes or []
           if ((ch.get("Kind") in (0, 1) and DRIFT_RE.match(ch.get("Path", ""))) or
               (ch.get("Kind") == 1 and WEBSHELL_RE.match(ch.get("Path", "")))) and "__pycache__" not in ch.get("Path", "")
           and not ch.get("Path", "").endswith(".pyc")]
    return {"changes": len(changes or []), "suspicious": len(sus), "sample": sus[:6]}


def _h(api: ApiTarget) -> dict[str, str]:
    return {"X-API-Key": api.secret}


async def _get(c: httpx.AsyncClient, api: ApiTarget, path: str, **params: Any) -> Any:
    r = await c.get(path, headers=_h(api), params=params or None)
    if r.status_code == 401:
        raise ApiError("Portainer rejected the access token")
    if r.status_code == 403:
        raise ApiError("Portainer does not allow this with NovaShield's token (HTTP 403)")
    if r.status_code >= 400:
        raise (NotFound if r.status_code == 404 else ApiError)(f"GET {path} -> HTTP {r.status_code}")
    return r.json()


def _ts(v: Any) -> str:
    try:
        return datetime.fromtimestamp(int(v), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        return ""


async def collect(api: ApiTarget) -> dict:
    containers: list[dict] = []
    envs_out: list[dict] = []
    drift_budget = MAX_DRIFT_CHECKS
    errors: dict[str, str] = {}  # what Portainer refused or did not answer, and why
    undetailed = 0

    def note(what: str, env: str, exc: Exception) -> None:
        errors[what] = "; ".join(filter(None, (errors.get(what), f"{env}: {str(exc) or type(exc).__name__}")))
    async with api.client(timeout=30, budget=BUDGET) as c:
        status = await _get(c, api, "/api/status")
        try:
            me = await _get(c, api, "/api/users/me")
        except (ApiError, httpx.HTTPError):
            me = {}
        envs = api.first(await _get(c, api, "/api/endpoints"))
        stacks = api.first(await _get(c, api, "/api/stacks"))
        env_names = {e.get("Id"): e.get("Name", "") for e in envs}
        if not envs:
            errors["environments"] = errors["containers"] = "Portainer shows NovaShield's token no environment"
        for e in envs:
            snap = (e.get("Snapshots") or [{}])[0] if e.get("Snapshots") else {}
            up = e.get("Status") == 1
            envs_out.append({"id": e.get("Id"), "name": e.get("Name", ""), "type": e.get("Type"), "url": e.get("URL", ""), "up": up,
                             "docker": snap.get("DockerVersion", ""), "running": snap.get("RunningContainerCount"),
                             "stopped": snap.get("StoppedContainerCount")})
            if e.get("Type") not in DOCKER_TYPES or not up:
                continue
            eid = e["Id"]
            try:
                listing = await _get(c, api, f"/api/endpoints/{eid}/docker/containers/json", all=1)
            except (ApiError, httpx.HTTPError) as exc:
                note("containers", e.get("Name", eid), exc)
                continue
            try:
                images = {i.get("Id"): i for i in await _get(c, api, f"/api/endpoints/{eid}/docker/images/json")}
            except (ApiError, httpx.HTTPError) as exc:
                images = {}
                note("images", e.get("Name", eid), exc)
            for ct in listing[:300]:
                if len(containers) >= MAX_ITEMS:
                    api.cut = True
                    break
                name = (ct.get("Names") or ["/?"])[0].lstrip("/")
                detail: dict = {}
                drift = None
                if ct.get("State") == "running":
                    try:
                        detail = await _get(c, api, f"/api/endpoints/{eid}/docker/containers/{ct['Id']}/json")
                    except (ApiError, httpx.HTTPError) as exc:
                        if isinstance(exc, NotFound) and not (ct.get("Portainer") or {}).get("Agent"):
                            continue  # it ended after the list was made. With "Agent" it may run on another node of a swarm, which was not asked
                        undetailed += 1
                        errors["container details"] = f"{undetailed} containers did not show their settings"
                    if drift_budget > 0:
                        drift_budget -= 1
                        try:
                            drift = drift_of(await _get(c, api, f"/api/endpoints/{eid}/docker/containers/{ct['Id']}/changes"))
                        except (ApiError, httpx.HTTPError, AttributeError):
                            drift = None
                hc = detail.get("HostConfig") or {}
                state = detail.get("State") or {}
                ports = [f"{p.get('IP', '0.0.0.0')}:{p['PublicPort']}->{p.get('PrivatePort')}/{p.get('Type', 'tcp')}"
                         for p in api.first(ct.get("Ports")) if p.get("PublicPort")]
                img = images.get(ct.get("ImageID"), {})
                health = ""
                m = re.search(r"\((healthy|unhealthy|health: starting)\)", ct.get("Status", ""))
                if m:
                    health = m.group(1).replace("health: ", "")
                containers.append({
                    "runtime": f"portainer:{e.get('Name', eid)}", "env_id": eid, "id": ct.get("Id", "")[:12],
                    "name": f"{e.get('Name', eid)}/{name}", "image": ct.get("Image", ""), "state": ct.get("State", ""), "health": health,
                    "restarts": int(detail.get("RestartCount") or 0), "privileged": bool(hc.get("Privileged")),
                    "network": hc.get("NetworkMode", (ct.get("HostConfig") or {}).get("NetworkMode", "")), "pid": hc.get("PidMode", ""),
                    "cap_add": hc.get("CapAdd") or [], "mounts": [{"src": mt.get("Source", ""), "dst": mt.get("Destination", ""), "rw": bool(mt.get("RW"))}
                                                               for mt in api.first(ct.get("Mounts"))],
                    "user": (detail.get("Config") or {}).get("User", ""), "readonly": bool(hc.get("ReadonlyRootfs")),
                    "memory": hc.get("Memory") or 0, "restart_policy": (hc.get("RestartPolicy") or {}).get("Name", ""),
                    "created": _ts(ct.get("Created")), "image_id": ct.get("ImageID", ""), "ports": ports,
                    "exit_code": int(state.get("ExitCode") or 0), "started": state.get("StartedAt", ""),
                    "image_created": _ts(img.get("Created")), "image_tags": img.get("RepoTags") or [],
                    "stack": (ct.get("Labels") or {}).get("com.docker.compose.project", ""), "drift": drift,
                })
    stacks_out = [{"id": s.get("Id"), "name": s.get("Name", ""), "env": env_names.get(s.get("EndpointId"), s.get("EndpointId")),
                   "env_id": s.get("EndpointId"), "type": {1: "swarm", 2: "compose", 3: "kubernetes"}.get(s.get("Type"), "?"),
                   "active": s.get("Status") == 1, "git": bool(s.get("GitConfig")), "updated": _ts(s.get("UpdateDate") or s.get("CreationDate"))}
                  for s in stacks]
    version = status.get("Version", "")
    latest = ""
    try:
        async with Client(total=20, timeout=10, headers={"User-Agent": "NovaShield", "Accept": "application/vnd.github+json"},
                          transport=api.transport) as gh:
            r = await gh.get("https://api.github.com/repos/portainer/portainer/releases/latest")
            if r.status_code == 200:
                latest = r.json().get("tag_name", "")
    except httpx.HTTPError:
        latest = ""
    facts = {
        "os": {"id": "portainer", "pretty": f"Portainer {version}", "version_id": version},
        "meta": {"hostname": api.address},
        "portainer": {"version": version, "latest_release": latest, "environments": envs_out, "stacks": stacks_out,
                      "token_admin": (me or {}).get("Role") == 1 if isinstance(me, dict) and me.get("Role") else None,
                      # Portainer CE: a standard user with access to a Docker environment may create containers there
                      "token_can_deploy": len([e for e in envs_out if e.get("type") in DOCKER_TYPES])
                      if isinstance(me, dict) and me.get("Role") == 2 else 0, "errors": errors},
        "containers": {"runtimes": {"portainer": version}, "containers": containers, "sock": "", "daemon": {}, "trivy": {}, "kubernetes": []},
    }
    facts["inventory"] = {"sections": [
        section_kv("Portainer", {"Version": version, "Environments": len(envs_out), "Stacks": len(stacks_out),
                                 "Containers": f"{len(containers)}, not all could be read" if "containers" in errors else len(containers)}),
        section_table("Environments", ["Name", "Status", "Docker", "Running", "Stopped", "URL"],
                      [[e["name"], "up" if e["up"] else "DOWN", e["docker"], e["running"], e["stopped"], e["url"]] for e in envs_out]),
        section_table("Stacks", ["Name", "Environment", "Type", "Source", "Status", "Updated"],
                      [[s["name"], s["env"], s["type"], "git" if s["git"] else "editor/file", "active" if s["active"] else "inactive", s["updated"], s["id"], s["env_id"]]
                       for s in stacks_out],
                      actions=[{"label": "Update (pull & redeploy)", "action": "redeploy_stack", "params": {"stack_id": 6, "env_id": 7},
                                "confirm": "Pull the newest images and redeploy this stack? Containers restart. NovaShield refuses "
                                           "if a container of the stack was modified at runtime (evidence would be lost)."},
                               {"label": "Redeploy despite drift", "action": "redeploy_stack", "params": {"stack_id": 6, "env_id": 7, "force": True},
                                "confirm": "Only after you inspected and saved the modified containers (docker export): they are "
                                           "replaced and the evidence is lost. Redeploy anyway?"}]),
        section_table("Containers", ["Container", "Image", "State", "Ports", "Image age (days)"],
                      [[ct["name"], ct["image"], ct["health"] or ct["state"], ", ".join(ct["ports"]), _age(ct["image_created"]), ct["env_id"], ct["id"]]
                       for ct in containers],
                      actions=[{"label": "Restart", "action": "restart_container", "params": {"env_id": 5, "container_id": 6},
                                "confirm": "Restart this container?"}]),
    ]}
    return api.keep(facts)


def _age(ts: str) -> Any:
    try:
        return (datetime.now(timezone.utc) - datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)).days
    except ValueError:
        return ""


MAX_GUARD_CONTAINERS = 200


async def _stack_containers(c: httpx.AsyncClient, api: ApiTarget, eid: int, stack: dict) -> list[dict]:
    """Every container of a stack - running or stopped, compose or swarm."""
    name = str(stack.get("Name", ""))
    labels = [f"com.docker.compose.project={name}", f"com.docker.compose.project={name.lower()}",
              f"com.docker.stack.namespace={name}"]
    seen: dict[str, dict] = {}
    for label in dict.fromkeys(labels):
        listing = await _get(c, api, f"/api/endpoints/{eid}/docker/containers/json", all=1, filters='{"label":["' + label + '"]}')
        for ct in listing if isinstance(listing, list) else []:
            seen.setdefault(ct.get("Id", ""), ct)
    return list(seen.values())


async def redeploy_stack(api: ApiTarget, params: dict) -> str:
    """Pull & redeploy a stack - refused while one of its containers shows runtime drift (unless forced). The guard
    fails closed: a container that cannot be checked counts as modified."""
    sid, eid = int(params["stack_id"]), int(params["env_id"])
    async with api.client(timeout=300) as c:
        stack = await _get(c, api, f"/api/stacks/{sid}")
        env = stack.get("Env") or []
        if not params.get("force"):
            try:
                cts = await _stack_containers(c, api, eid, stack)
            except (ApiError, httpx.HTTPError) as exc:
                raise ApiError(f"not redeployed: the stack's containers could not be listed ({exc}) - use 'Redeploy despite "
                               "drift' only after checking them yourself") from exc
            if len(cts) > MAX_GUARD_CONTAINERS:
                raise ApiError(f"not redeployed: {len(cts)} containers are more than NovaShield checks for runtime changes - "
                               "check them yourself, then use 'Redeploy despite drift'")
            tampered, unchecked = [], []
            for ct in cts:
                nm = (ct.get("Names") or ["?"])[0].lstrip("/")
                try:
                    d = drift_of(await _get(c, api, f"/api/endpoints/{eid}/docker/containers/{ct['Id']}/changes"))
                except (ApiError, httpx.HTTPError, KeyError):
                    unchecked.append(nm)
                    continue
                if d["suspicious"]:
                    tampered.append(f"{nm} ({', '.join(d['sample'][:3])})")
            if tampered or unchecked:
                raise ApiError("not redeployed: " + (
                    "containers of this stack were modified at runtime - " + "; ".join(tampered) + ". " if tampered else "") + (
                    f"could not check {', '.join(unchecked)} for runtime changes. " if unchecked else "") +
                    "A redeploy would replace them and destroy the evidence. Inspect and save them first "
                    "(docker diff / docker export), then use 'Redeploy despite drift'.")
        if stack.get("GitConfig"):
            ref = stack["GitConfig"].get("ReferenceName", "")
            r = await c.put(f"/api/stacks/{sid}/git/redeploy", params={"endpointId": eid}, headers=_h(api),
                            json={"env": env, "prune": False, "pullImage": True, "repositoryReferenceName": ref})
        else:
            content = (await _get(c, api, f"/api/stacks/{sid}/file")).get("StackFileContent", "")
            r = await c.put(f"/api/stacks/{sid}", params={"endpointId": eid}, headers=_h(api),
                            json={"stackFileContent": content, "env": env, "prune": False, "pullImage": True})
        if r.status_code >= 400:
            raise ApiError(f"redeploy failed (HTTP {r.status_code}): {r.text[:200]}")
        # which images run now: the digests go into the audit log, so a bad pull can be traced
        try:
            now = await _stack_containers(c, api, eid, stack)
            digests = sorted({f"{ct.get('Image', '?')}@{str(ct.get('ImageID', ''))[:19]}" for ct in now})
        except (ApiError, httpx.HTTPError):
            digests = []
    return f"stack {stack.get('Name', sid)} redeployed with freshly pulled images" + (
        f" - now running: {', '.join(digests[:10])}" if digests else "")


async def restart_container(api: ApiTarget, params: dict) -> str:
    eid, cid = int(params["env_id"]), str(params["container_id"])
    if not re.match(r"^[0-9a-f]{6,64}$", cid):
        raise ApiError("invalid container id")
    async with api.client(timeout=120) as c:
        r = await c.post(f"/api/endpoints/{eid}/docker/containers/{cid}/restart", headers=_h(api))
    if r.status_code >= 400:
        raise ApiError(f"restart failed (HTTP {r.status_code})")
    return f"container {cid} restarted"


ACTIONS = {"redeploy_stack": redeploy_stack, "restart_container": restart_container}
