# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Hosts, credentials, scans, findings, vulnerabilities, health, playbooks, jobs, accepted risks."""
from __future__ import annotations

import asyncio
import re
import shlex
from datetime import timedelta
from typing import Any, Iterable

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import PlainTextResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from ..audit import audit
from ..auth import Principal, current_principal, require
from ..config import get_settings
from ..connectors import ssh as ssh_mod
from ..crypto import get_vault
from ..db import DbRoute, get_db
from ..models import (Credential, Finding, HealthSample, Host, Job, RiskAcceptance, Scan, ThreatEvent, Vulnerability,
                      utcnow)
from ..remediation import playbooks as pbs
from ..remediation import runner
from ..scanner.checks import CATEGORIES
from .. import alarms, botnet, engine, findings, gate, notify, realtime, selfaddr, shield
from .common import ADDRESS_RE, clean_tags, iso, model_dict

router = APIRouter(prefix="/api", route_class=DbRoute)
_bg: set[asyncio.Task] = set()


def spawn(coro) -> None:
    t = asyncio.get_running_loop().create_task(coro)
    _bg.add(t)
    t.add_done_callback(_bg.discard)


# =========================================================================== credentials


class CredentialIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    kind: str = Field(pattern="^(ssh_key|password)$")
    secret: str = Field(min_length=1, max_length=20000)
    passphrase: str | None = Field(default=None, max_length=1024)


def _cred_out(c: Credential, db: Session) -> dict[str, Any]:
    return {"id": c.id, "name": c.name, "kind": c.kind, "public_key": c.public_key, "fingerprint": c.fingerprint,
            "key_type": ssh_mod.key_type_of(c.public_key) if c.public_key else None,
            "managed": c.managed, "created_at": iso(c.created_at),
            "used_by": db.query(Host).filter(Host.credential_id == c.id).count()}


def install_command(public_key: str) -> str:
    return ("mkdir -p ~/.ssh && chmod 700 ~/.ssh && "
            f"grep -qxF '{public_key}' ~/.ssh/authorized_keys 2>/dev/null || echo '{public_key}' >> ~/.ssh/authorized_keys && "
            "chmod 600 ~/.ssh/authorized_keys")


DEDICATED_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")


def remove_root_key_snippet(public_key: str) -> str:
    blob = public_key.split()[1]
    return gate.KEY_FILES + f"if drop_key /root/.ssh/authorized_keys '{blob}'; then echo 'removed the NovaShield key from root'; fi\n"


def remove_key_snippet(public_key: str, user: str = "root") -> str:
    """Take NovaShield's key out of an account's authorized_keys: root writes there only where root owns every directory on the way."""
    if user == "root":
        return remove_root_key_snippet(public_key)
    if not gate.USER_RE.match(user):
        return ""
    return (f"U={user}; B={shlex.quote(public_key.split()[1])}\n{gate.KEY_FILES}{gate.UNDO}"
            'H=$(field /etc/passwd 6); AK=$H/.ssh/authorized_keys\n'
            f"DROP={shlex.quote(gate.KEY_FILES + 'drop_key ' + chr(34) + '$1' + chr(34) + ' ' + chr(34) + '$2' + chr(34))}\n"
            'if rootdir "$H" && rootdir "$H/.ssh"; then sh -c "$DROP" sh "$AK" "$B"; else asuser "$DROP" "$B" </dev/null; fi && '
            f"echo 'removed the NovaShield key from {user}'\n")


def remove_rule_snippet(user: str) -> str:
    """Take back the sudo rule setup_body wrote for an account that NovaShield does not use any more: the file next to a rule of the
    account's own goes. A rule that may be the account's only one is just named - its owner decides."""
    if user == "root" or not gate.USER_RE.match(user):
        return ""
    s = f"/etc/sudoers.d/{user}"
    return (f"if [ -f {s}-novashield ]; then rm -f {s}-novashield; fi\n"
            f"[ \"$(grep -v '^Defaults:' {s} 2>/dev/null)\" != '{user} ALL=(ALL) NOPASSWD:ALL' ] || "
            f"echo 'NOTE: {s} gives {user} root without a password. NovaShield wrote such a rule when it was set up there with full sudo and does "
            f"not need it any more - delete the file if {user} does not need it either.'\n")


def setup_body(public_key: str, user: str = "novashield", remove_root_key: bool = True) -> str:
    """POSIX sh run as root: dedicated SSH user with passwordless sudo and the NovaShield key.

    Works on Debian/Ubuntu, RHEL family and Alpine (busybox). Ends by printing the host key fingerprints so the
    admin can paste them into NovaShield, which then refuses to connect if a different server answers.
    """
    if not DEDICATED_USER_RE.match(user) or user == "root":
        raise ValueError("invalid user name")
    rk = remove_root_key_snippet(public_key) if remove_root_key else ""
    return f"""U={user}
K='{public_key}'
command -v sudo >/dev/null 2>&1 || apt-get install -y sudo || dnf install -y sudo || yum install -y sudo || apk add sudo
if ! id "$U" >/dev/null 2>&1; then
  useradd -m -s /bin/bash "$U" 2>/dev/null || adduser -D -s /bin/sh "$U"
  passwd -l "$U" >/dev/null 2>&1 || true
  if sshd -T 2>/dev/null | grep -qi '^usepam no'; then usermod -p '*' "$U" 2>/dev/null || sed -i "s/^$U:[^:]*:/$U:*:/" /etc/shadow; fi
fi
mkdir -p /etc/sudoers.d
S=/etc/sudoers.d/$U
[ ! -s "$S" ] || grep -q "^$U ALL=(ALL) NOPASSWD:ALL" "$S" || S=$S-novashield  # a rule of its own stays
printf 'Defaults:%s !requiretty\\n%s ALL=(ALL) NOPASSWD:ALL\\n' "$U" "$U" > "$S" && chmod 440 "$S"
visudo -cf "$S" >/dev/null || {{ rm -f "$S"; echo "sudoers check failed"; exit 1; }}
H=$(awk -F: -v u="$U" '$1==u{{print $6}}' /etc/passwd); G=$(id -gn "$U")
install -d -m 700 -o "$U" -g "$G" "$H/.ssh"
grep -qxF "$K" "$H/.ssh/authorized_keys" 2>/dev/null || echo "$K" >> "$H/.ssh/authorized_keys"
chown "$U:$G" "$H/.ssh/authorized_keys" && chmod 600 "$H/.ssh/authorized_keys"
command -v restorecon >/dev/null 2>&1 && restorecon -R "$H/.ssh" || true
{rk}A=$(sshd -T 2>/dev/null | grep -iE '^(allowusers|allowgroups) ' || true)
[ -z "$A" ] || echo "NOTE: sshd only allows some users ($A) - add $U there"
sudo -u "$U" sudo -n true && echo "sudo ok"
for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$f"; done
"""


def setup_script(public_key: str, user: str = "novashield") -> str:
    """Copy-paste version for a root shell (heredoc, stops at the first error)."""
    return "sh -es <<'NOVASHIELD'\n" + setup_body(public_key, user) + "NOVASHIELD"


@router.get("/credentials")
def list_credentials(p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    return [_cred_out(c, db) for c in db.query(Credential).order_by(Credential.managed.desc(), Credential.name).all()]


@router.post("/credentials")
def create_credential(body: CredentialIn, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    if db.query(Credential).filter(Credential.name == body.name).first():
        raise HTTPException(409, "name exists")
    vault = get_vault()
    pub = fp = None
    if body.kind == "ssh_key":
        try:
            pub = ssh_mod.public_from_private(body.secret.strip() + "\n", body.passphrase)
            fp = ssh_mod.fingerprint(pub)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(400, f"invalid private key: {exc}") from exc
    c = Credential(name=body.name, kind=body.kind,
                   secret_enc=vault.encrypt(body.secret.strip() + ("\n" if body.kind == "ssh_key" else ""), "credential"),
                   passphrase_enc=vault.encrypt(body.passphrase, "credential") if body.passphrase else None,
                   public_key=pub, fingerprint=fp)
    db.add(c)
    db.flush()
    audit(db, p.username, "credential.created", c.name, c.kind, ip=p.ip)
    return _cred_out(c, db)


class GenIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    key_type: str = Field(default=ssh_mod.DEFAULT_KEY_TYPE, max_length=32)  # ed25519 | mldsa44-ed25519 (post-quantum)


@router.post("/credentials/generate")
def generate_credential(body: GenIn, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    if db.query(Credential).filter(Credential.name == body.name).first():
        raise HTTPException(409, "name exists")
    try:
        priv, pub = ssh_mod.generate_keypair(f"novashield:{body.name}", body.key_type)
    except ssh_mod.SSHError as exc:
        raise HTTPException(400, str(exc)) from exc
    c = Credential(name=body.name, kind="ssh_key", secret_enc=get_vault().encrypt(priv, "credential"),
                   public_key=pub, fingerprint=ssh_mod.fingerprint(pub), managed=True)
    db.add(c)
    db.flush()
    audit(db, p.username, "credential.generated", c.name, c.fingerprint, ip=p.ip)
    return _cred_out(c, db)


def installer_url(request: Request, db: Session) -> str:
    from ..settings_store import get_setting

    public = (get_setting(db, "public_url") or "").rstrip("/")
    return (public or str(request.base_url).rstrip("/")) + "/api/gate/install.sh"


def suggested_from(db: Session, request: Request | None = None) -> tuple[str, str]:
    """(NovaShield's address as the servers see it, where the guess comes from: observed | request | "")."""
    seen: dict[str, int] = {}
    for h in db.query(Host).filter(Host.observed_source_ip.isnot(None), Host.observed_source_ip != "").all():
        seen[h.observed_source_ip] = seen.get(h.observed_source_ip, 0) + 1
    if seen:
        return max(seen, key=seen.get), "observed"
    # no server seen yet: the address the admin reaches NovaShield at - in a LAN usually the one servers see too
    from ..netutil import ip_obj

    addr = ip_obj(request.url.hostname if request is not None else "")
    if addr is not None and not addr.is_loopback and (addr.is_private or addr.is_global):
        return str(addr), "request"
    return "", ""


@router.get("/credentials/{cid}/install")
def credential_install(cid: int, request: Request, user: str = "novashield", tier: str = "protect", from_: str | None = None,
                       p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    c = db.get(Credential, cid)
    if not c or not c.public_key:
        raise HTTPException(404, "no public key")
    source, warning = "chosen", ""
    seen, seen_source = suggested_from(db, request)
    if from_ is None:  # not chosen yet: NovaShield's address as the existing servers see it
        from_, source = seen, seen_source
        if from_:  # an address that is not known to stay would lock NovaShield out after its next change
            adv = selfaddr.from_advice(db, from_)
            from_, warning = adv["value"], adv["warning"]
        if source == "observed":
            views = sorted({h.observed_source_ip for h in db.query(Host).all() if h.observed_source_ip})
            if len(views) > 1:  # which one the new server will see is unknown: a wrong guess locks NovaShield out
                from_ = ""
                warning = (warning + " " if warning else "") + (
                    f"Your servers see NovaShield at different addresses ({', '.join(views[:4])}), so the field is left "
                    "empty - enter the one this server will see if you know it.")
    try:
        setup = setup_script(c.public_key, user)
        gated = gate.setup_command(installer_url(request, db), user, tier, from_.strip(), c.public_key)
    except ValueError as exc:
        raise HTTPException(400, "user name: lowercase letters, digits, - and _ (not root)") from exc
    except gate.GateError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"public_key": c.public_key, "command": install_command(c.public_key), "setup": setup, "user": user,
            "gate_setup": gated, "tier": tier, "from": from_.strip(), "suggested_from": seen,
            "from_source": source, "from_warning": warning,
            "gate_version": gate.version(), "tiers": gate.TIER_TEXT,
            "download": f"/credentials/{cid}/gate-installer?user={user}&tier={tier}&from_={from_.strip()}"}


@router.get("/credentials/{cid}/gate-installer")
def credential_gate_installer(cid: int, user: str = "novashield", tier: str = "protect", from_: str = "",
                              p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    """The complete installer with the account settings filled in - for servers that cannot reach NovaShield."""
    c = db.get(Credential, cid)
    if not c or not c.public_key:
        raise HTTPException(404, "no public key")
    try:
        script = gate.installer(user=user, tier=tier, from_=from_.strip(), key=c.public_key)
    except gate.GateError as exc:
        raise HTTPException(400, str(exc)) from exc
    return Response(script, media_type="text/x-shellscript",
                    headers={"Content-Disposition": 'attachment; filename="novashield-gate-install.sh"'})


@router.get("/gate/install.sh", include_in_schema=False)
def gate_install_script():
    """The generic installer (no keys, no settings): public, verified by its SHA-256 in the setup command."""
    return PlainTextResponse(gate.installer(), media_type="text/x-shellscript")


@router.get("/gate/bundle", include_in_schema=False)
def gate_bundle():
    """The signed release of the gate files (public: servers check the signature themselves)."""
    from .. import release

    b = release.bundle()
    if b is None:
        raise HTTPException(404, "this NovaShield build carries no signed gate release")
    return PlainTextResponse(b, media_type="text/plain")


@router.get("/gate/info")
def gate_info(request: Request, p: Principal = Depends(require("viewer")), db: Session = Depends(get_db)):
    from .. import release

    url = installer_url(request, db)
    rel = release.load()
    base = url.rsplit("/api/gate/install.sh", 1)[0]
    return {"version": gate.version(), "installer_sha256": gate.installer_sha256(), "tiers": gate.TIER_TEXT,
            "installer_url": url, "update_command": gate.update_command(url),
            "signed": bool(rel), "release_key": rel["key_id"] if rel else "", "release_seq": rel["seq"] if rel else 0,
            "self_update_command": gate.self_update_command(base) if rel else ""}


@router.delete("/credentials/{cid}")
def delete_credential(cid: int, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    c = db.get(Credential, cid)
    if not c:
        raise HTTPException(404, "not found")
    if db.query(Host).filter(Host.credential_id == cid).count():
        raise HTTPException(400, "credential is in use by hosts")
    db.delete(c)
    audit(db, p.username, "credential.deleted", c.name, ip=p.ip)
    return {"ok": True}


def ensure_managed_key(db: Session) -> None:
    if db.query(Credential).filter(Credential.managed.is_(True), Credential.name == "NovaShield key").first():
        return
    priv, pub = ssh_mod.generate_keypair("novashield")
    db.add(Credential(name="NovaShield key", kind="ssh_key", secret_enc=get_vault().encrypt(priv, "credential"),
                      public_key=pub, fingerprint=ssh_mod.fingerprint(pub), managed=True))


# =========================================================================== hosts


KIND_PATTERN = "^(linux|windows|endpoint|fritzbox|portainer|opnsense|mikrotik|aws)$"
SSH_USER_RE = re.compile(r"^[a-zA-Z0-9_.\-]+$")


class HostIn(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    kind: str = Field(default="linux", pattern=KIND_PATTERN)
    address: str = Field(min_length=1, max_length=255)
    port: int = Field(default=22, ge=1, le=65535)
    username: str = Field(default="root", max_length=128, pattern=r"^[^\s]*$")
    options: dict[str, Any] = {}
    credential_id: int | None = None
    password: str | None = Field(default=None, max_length=1024)  # creates a password credential inline
    sudo_mode: str = Field(default="nopasswd", pattern="^(none|nopasswd|password)$")
    sudo_password: str | None = Field(default=None, max_length=1024)
    tags: list[str] = []
    notes: str = Field(default="", max_length=5000)
    expected_ports: list[int] = []
    web_urls: list[str] = []
    enabled: bool = True
    auto_security_updates: bool = False
    auto_harden: bool = False
    auto_reboot: bool = False
    shield_enabled: bool = False
    shield_ssh_ratelimit: bool = True
    shield_drop_invalid: bool = True
    connection: str = Field(default="ssh", pattern="^(ssh|agent)$")  # agent: the server reports, NovaShield never logs in
    agent_tier: str = Field(default="protect", pattern="^(monitor|protect|manage)$")
    # still root / full sudo after the first connection? switch to the gate with this tier (empty: leave it)
    auto_gate: str = Field(default="", pattern="^(|monitor|protect|manage)$")


class HostPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    address: str | None = Field(default=None, max_length=255)
    port: int | None = Field(default=None, ge=1, le=65535)
    username: str | None = Field(default=None, max_length=128, pattern=r"^[^\s]*$")
    options: dict[str, Any] | None = None
    credential_id: int | None = None
    password: str | None = Field(default=None, max_length=1024)
    sudo_mode: str | None = Field(default=None, pattern="^(none|nopasswd|password)$")
    sudo_password: str | None = Field(default=None, max_length=1024)
    tags: list[str] | None = None
    notes: str | None = Field(default=None, max_length=5000)
    expected_ports: list[int] | None = None
    web_urls: list[str] | None = None
    enabled: bool | None = None
    auto_security_updates: bool | None = None
    auto_harden: bool | None = None
    auto_reboot: bool | None = None
    shield_enabled: bool | None = None
    shield_ssh_ratelimit: bool | None = None
    shield_drop_invalid: bool | None = None
    port_guard: list[dict[str, Any]] | None = None


HOST_FIELDS = ["id", "name", "kind", "address", "port", "username", "credential_id", "sudo_mode", "tags", "notes", "options",
               "enabled", "expected_ports", "web_urls", "host_key_fp", "status", "status_detail", "last_seen",
               "last_scan_at", "last_probe_at", "score", "grade", "health_score", "health_status", "os_id", "os_name",
               "os_version", "kernel", "auto_security_updates", "auto_harden", "auto_reboot", "shield_enabled",
               "shield_ssh_ratelimit", "shield_drop_invalid", "shield_status", "shield_last_sync", "port_guard",
               "observed_source_ip", "created_at"]


def _latest_scan(db: Session, host_id: int, done_only: bool = True) -> Scan | None:
    q = db.query(Scan).filter(Scan.host_id == host_id)
    if done_only:
        q = q.filter(Scan.status == "done")
    return q.order_by(Scan.id.desc()).first()


def _resources(db: Session, h: Host, settings: dict[str, Any], summary: dict[str, Any]) -> dict[str, Any] | None:
    live = realtime.live(h.id) if realtime.live_fresh(h.id) else None
    sample = None
    if not live:
        sample = (db.query(HealthSample).filter(HealthSample.host_id == h.id, HealthSample.online.is_(True))
                  .order_by(HealthSample.ts.desc()).first())
    return alarms.resources(h, settings, sample=sample, live=live, summary=summary)


def host_out(db: Session, h: Host, full: bool = False, settings: dict[str, Any] | None = None) -> dict[str, Any]:
    d = model_dict(h, HOST_FIELDS)
    d["options"] = {k: v for k, v in (d.get("options") or {}).items() if k not in ("tls_pin_pem", "agent_token_hash")}
    d["facts"] = h.facts or {}
    d["health_status"] = alarms.known_health(h)
    d["scanning"] = engine.is_scanning(h.id)
    d["has_sudo_password"] = bool(h.sudo_password_enc)
    d["credential_name"] = h.credential.name if h.credential else None
    d["credential_kind"] = h.credential.kind if h.credential else None
    rt = realtime.status().get(h.id)
    d["realtime"] = rt
    s = _latest_scan(db, h.id)
    d["summary"] = s.summary if s else {}
    if h.kind in ("linux", "windows"):
        from ..settings_store import all_settings

        try:
            d["resources"] = r = _resources(db, h, settings if settings is not None else all_settings(db), d["summary"] or {})
            if r and r.get("uptime_s") and s and s.finished_at and h.status == "online":  # uptime as of now, not of the scan
                r["uptime_s"] = float(r["uptime_s"]) + max(0.0, (utcnow() - s.finished_at).total_seconds())
        except (ArithmeticError, TypeError, ValueError):  # odd numbers from this server: the list of all servers goes on
            d["resources"] = None
    d["attacks_24h"] = db.query(func.sum(ThreatEvent.count)).filter(
        ThreatEvent.host_id == h.id, ThreatEvent.ts >= utcnow() - timedelta(hours=24), shield.ATTACKS).scalar() or 0
    if full:
        last_any = _latest_scan(db, h.id, done_only=False)
        d["last_scan"] = {"id": last_any.id, "status": last_any.status, "error": last_any.error,
                          "started_at": iso(last_any.started_at), "finished_at": iso(last_any.finished_at)} if last_any else None
        d["categories"] = CATEGORIES
        if h.observed_source_ip and h.kind == "linux":
            d["from_advice"] = selfaddr.from_advice(db, h.observed_source_ip)
    return d


def _validate_address(addr: str) -> str:
    addr = addr.strip()
    if not ADDRESS_RE.match(addr):
        raise HTTPException(400, "invalid address")
    return addr


SSH_KINDS = ("linux", "windows")
# fields that decide WHERE NovaShield sends a host's secrets (or which secret): only admins change them
SECRET_ROUTING = ("address", "port", "username", "sudo_mode", "credential_id", "password", "sudo_password")
SECRET_OPTIONS = ("scheme", "verify_tls", "host_key_fps", "tls_pin")


def _check_secret_routing(db: Session, h: Host, data: dict[str, Any], role: str, new: bool) -> None:
    """Operators must not be able to point stored secrets at a server of their choice (or pick secrets)."""
    if role == "admin":
        return
    cid = data.get("credential_id")
    if cid is not None and not data.get("password"):
        c = db.get(Credential, cid)
        managed_ok = c is not None and c.managed and c.kind == "ssh_key" and (data.get("kind") or h.kind) in SSH_KINDS
        if not managed_ok and (new or cid != h.credential_id):
            raise HTTPException(403, "only admins can attach a stored credential (operators: the NovaShield key, or enter a new password)")
    if new:
        return
    has_secret = h.credential_id is not None or h.sudo_password_enc
    if not has_secret:
        return
    changed = [f for f in SECRET_ROUTING if data.get(f) not in (None, "") and data.get(f) != getattr(h, f, None)
               and f not in ("password", "sudo_password")]
    if data.get("password") or data.get("sudo_password"):
        changed.append("password")
    opts, cur = data.get("options") or {}, dict(h.options or {})
    defaults: dict[str, Any] = {}
    if h.kind not in SSH_KINDS:
        from .. import integrations

        defaults = dict(getattr(integrations.MODULES.get(h.kind), "DEFAULTS", {}) or {})
    for k in SECRET_OPTIONS:
        if k not in opts:
            continue
        if k == "host_key_fps":
            raw = opts[k] if isinstance(opts[k], str) else " ".join(map(str, opts[k] or []))
            if ssh_mod.parse_fingerprints(raw) != list(cur.get(k) or []):
                changed.append("options.host_key_fps")
        elif k == "verify_tls":
            if bool(opts[k]) != bool(cur.get(k, defaults.get(k, True))):
                changed.append("options.verify_tls")
        elif k == "tls_pin":
            if opts[k] == "" and cur.get("tls_pin_pem"):
                changed.append("options.tls_pin")
        elif str(opts[k]) != str(cur.get(k) or defaults.get(k) or "https"):
            changed.append(f"options.{k}")
    if changed:
        raise HTTPException(403, f"only admins can change {', '.join(changed)} of a system with stored credentials")


def _apply(db: Session, h: Host, data: dict[str, Any], actor: str, role: str = "admin", new_host: bool = False) -> None:
    vault = get_vault()
    _check_secret_routing(db, h, data, role, new_host)
    kind = data.get("kind") or h.kind
    before = selfaddr.way_in(h)
    with_key = before[1]
    if "address" in data and data["address"] is not None:
        new = _validate_address(data["address"])
        if new != h.address and h.address:
            h.host_key, h.host_key_fp = None, None  # new machine, new key (admins only, audited)
            audit(db, actor, "host.address_changed", h.name, f"{h.address} -> {new}; pinned host key reset")
        h.address = new
    if data.get("password"):
        # a typed password belongs to this host only - never look up (and overwrite) a credential by name
        cur = db.get(Credential, h.credential_id) if h.credential_id else None
        shared = cur is not None and db.query(Host).filter(Host.credential_id == cur.id, Host.id != h.id).count() > 0
        if cur is None or cur.kind != "password" or cur.managed or shared:
            base = f"{data.get('name') or h.name} password"
            cname, n = base, 2
            while db.query(Credential).filter(Credential.name == cname).first():
                cname, n = f"{base} {n}", n + 1
            cur = Credential(name=cname[:128], kind="password", secret_enc="")
            db.add(cur)
        cur.secret_enc = vault.encrypt(data["password"], "credential")
        db.flush()
        h.credential_id, with_key = cur.id, False
    elif "credential_id" in data and data["credential_id"] is not None:
        c = db.get(Credential, data["credential_id"])
        if not c:
            raise HTTPException(400, "credential not found")
        if c.kind == "ssh_key" and kind not in SSH_KINDS:
            raise HTTPException(400, "an SSH key can only be used for SSH systems (Linux, Windows)")
        h.credential_id, with_key = c.id, c.kind == "ssh_key"
    if data.get("sudo_password"):
        h.sudo_password_enc = vault.encrypt(data["sudo_password"], "sudo")
    if data.get("shield_enabled") and not h.shield_enabled and not gate.allows(engine.access_of(h), "shield"):
        raise HTTPException(409, f"this server grants NovaShield '{engine.access_of(h).get('tier', 'monitor')}' access - the "
                                 "Active Shield needs 'protect' (on the server, as root: novashield-gate set-tier protect)")
    if not new_host and h.kind == "linux" and (data.get("username") or before[0], with_key) != before:
        engine.renamed(db, h, before)
    switched = data.get("shield_enabled") not in (None, h.shield_enabled)
    for f in ("name", "kind", "port", "username", "sudo_mode", "notes", "enabled", "auto_security_updates",
              "auto_harden", "auto_reboot", "shield_enabled", "shield_ssh_ratelimit", "shield_drop_invalid"):
        if f in data and data[f] is not None:
            setattr(h, f, data[f])
    if switched and not new_host:
        realtime.broadcast_block([])  # load or remove the rules now, not at the next health check
    if data.get("port_guard") is not None:
        from ..portguard import clean_rules

        try:
            acc = engine.access_of(h)
            h.port_guard = clean_rules(data["port_guard"], gate.pg_minimum(acc), gate.port_ranges(acc), stored=h.port_guard)
        except (ValueError, TypeError) as exc:
            raise HTTPException(400, f"Port Guard: {exc}") from exc
        realtime.broadcast_block([])  # resync the host's ruleset
    if data.get("options") is not None:
        o = data["options"]
        new = dict(h.options or {})
        if o.get("scheme") in ("http", "https"):
            new["scheme"] = o["scheme"]
        if "verify_tls" in o:
            new["verify_tls"] = bool(o["verify_tls"])
        if "host_key_fps" in o:
            raw = o["host_key_fps"]
            raw = raw if isinstance(raw, str) else " ".join(map(str, raw or []))
            fps = ssh_mod.parse_fingerprints(raw)
            if raw.strip() and not fps:
                raise HTTPException(400, "no SHA256 fingerprint found - paste the output of ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub")
            if fps != (h.options or {}).get("host_key_fps", []) and h.status == "hostkey_mismatch":
                h.status, h.status_detail = "unknown", ""  # retry with the corrected fingerprints
            new["host_key_fps"] = fps
        if o.get("tls_pin") == "" and (h.options or {}).get("tls_pin_pem"):  # trust the device's new certificate at next contact
            new.pop("tls_pin_pem", None)
            new.pop("tls_pin", None)
            audit(db, actor, "tls.pin_reset", h.name, "the next connection pins the certificate the device presents")
        if "verify_tls" in o and bool(o["verify_tls"]) != bool((h.options or {}).get("verify_tls", True)):
            new.pop("tls_pin_pem", None)  # another kind of check: pin again when needed
            new.pop("tls_pin", None)
        if "refresh_updates" in o and h.kind == "opnsense":  # lets NovaShield ask OPNsense to refresh its update list (a POST)
            new["refresh_updates"] = bool(o["refresh_updates"])
        if "shield_observe" in o:
            new["shield_observe"] = bool(o["shield_observe"])
            if new["shield_observe"] != bool((h.options or {}).get("shield_observe")):
                audit(db, actor, "shield.observe" if new["shield_observe"] else "shield.enforce", h.name, "")
                realtime.broadcast_block([])  # resync the host's ruleset
        h.options = new
    if h.kind in ("linux", "windows") and h.username and not SSH_USER_RE.match(h.username):
        raise HTTPException(400, "invalid SSH user name")
    if data.get("tags") is not None:
        h.tags = clean_tags(data["tags"])
    if data.get("expected_ports") is not None:
        h.expected_ports = sorted({int(x) for x in data["expected_ports"] if 0 < int(x) < 65536})
    if data.get("web_urls") is not None:
        urls = [u.strip() for u in data["web_urls"] if u and u.strip()]
        for u in urls:
            if not (u.startswith(("http://", "https://")) or ADDRESS_RE.match(u)) or len(u) > 300:
                raise HTTPException(400, f"invalid URL {u!r}")
        h.web_urls = urls[:20]


@router.get("/hosts")
def list_hosts(p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    from ..settings_store import all_settings

    settings = all_settings(db)
    return [host_out(db, h, settings=settings) for h in db.query(Host).order_by(Host.name).all()]


@router.post("/hosts")
async def create_host(body: HostIn, request: Request, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    if db.query(Host).filter(Host.name == body.name).first():
        raise HTTPException(409, "a host with this name exists")
    h = Host(name=body.name, kind=body.kind, address=_validate_address(body.address))
    data = body.model_dump()
    agent = body.kind == "linux" and body.connection == "agent"
    if agent:
        data.update(credential_id=None, password=None, sudo_password=None, username="", sudo_mode="none")
    elif body.kind in ("linux", "windows") and not body.credential_id and not body.password:
        managed = db.query(Credential).filter(Credential.managed.is_(True), Credential.name == "NovaShield key").first()
        data["credential_id"] = managed.id if managed else None
    db.add(h)
    _apply(db, h, data, p.username, p.role, new_host=True)
    token = ""
    if agent:
        from .agent_routes import new_token

        token, th = new_token()
        h.options = {**(h.options or {}), "agent_token_hash": th,
                     "access": {"mode": "agent", "tier": body.agent_tier, "state": "waiting"}}
    elif body.kind == "linux" and body.auto_gate:
        h.options = {**(h.options or {}), "auto_gate": body.auto_gate}
    db.flush()
    audit(db, p.username, "host.created", h.name, f"{h.kind} {h.address}" + (" (push agent)" if agent else ""), ip=p.ip)
    from ..models import DiscoveredDevice

    dev = db.query(DiscoveredDevice).filter(DiscoveredDevice.ip == h.address).first()
    if dev:
        dev.status, dev.host_id = "managed", h.id
    setup = agent_setup(request, db, body.agent_tier, token) if agent else ""  # refuses before anything is stored
    out = host_out(db, h)
    db.commit()
    if agent:
        out["agent_setup"] = setup
        return out
    engine.start_scan(h.id, "added")
    return out


def own_pin() -> str:
    """The key of NovaShield's own certificate (often a self-signed one), whatever address the agents use: an agent that meets another
    certificate there - a reverse proxy's - accepts that one only when it is valid for the address (agent.sh: trust)."""
    import os

    try:
        with open(os.environ.get("NOVASHIELD_TLS_CERT") or str(get_settings().data_dir / "tls.crt"), "rb") as f:
            return gate.tls_pin(f.read())
    except (OSError, ValueError):
        return ""


def agent_setup(request: Request, db: Session, tier: str, token: str) -> str:
    from ..settings_store import get_setting

    public = (get_setting(db, "public_url") or "").rstrip("/")
    if public:
        base = public
    elif request.url.scheme == "https" and not request.headers.get("x-forwarded-proto"):
        base = str(request.base_url).rstrip("/")
    else:
        raise HTTPException(400, "Push agents only talk to NovaShield over https. Set NovaShield's public https:// address "
                                 "in Settings -> General (public URL) first.")
    if not base.startswith("https://"):
        raise HTTPException(400, "The public URL must start with https:// - push agents send their token with every request.")
    try:
        return gate.agent_setup_command(base + "/api/gate/install.sh", base, tier, token, own_pin())
    except gate.GateError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.post("/hosts/{hid}/agent-token")
def agent_token(hid: int, request: Request, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    """New agent token and setup command for a push-agent server (the old token stops working)."""
    from .agent_routes import regenerate

    h = db.get(Host, hid)
    if not h or engine.access_of(h).get("mode") != "agent":
        raise HTTPException(400, "this server does not use the push agent")
    tier = engine.access_of(h).get("tier", "protect")
    tier = tier if tier in gate.TIERS else "protect"
    agent_setup(request, db, tier, "A" * 43)  # refuses (no https address) before the old token is replaced
    db.commit()
    tok = regenerate(hid, p.username)
    return {"agent_setup": agent_setup(request, db, tier, tok)}


def fleet_row(h: Host, rel: dict | None, rt: dict, now, realtime_on: bool = True, accepted: Iterable[str] = ()) -> dict[str, Any]:
    """The state of NovaShield's access to one server, and what needs attention there (not what was ``accepted`` as a finding)."""
    a = engine.access_of(h) if h.kind == "linux" else {}
    mode = a.get("mode", "legacy") if h.kind == "linux" else ("ssh" if h.kind == "windows" else "api")
    live = rt.get(h.id) or {}
    issues: list[tuple[str, str]] = []  # (severity, text)
    if h.kind == "linux":
        if mode == "legacy":
            issues.append(("high", "full root access (legacy) - restrict it to the gate"))
        elif a.get("sudo_full"):
            issues.append(("high", "gate account still has full sudo through another rule"))
        if mode in ("gate", "agent"):
            state = a.get("state", "")
            if state == "modified":
                issues.append(("critical", "gate files were changed on the server"))
            elif state == "broken":
                issues.append(("high", "gate cannot reach root (sudo rule missing)"))
            elif a.get("version") and a.get("version") != gate.version():
                issues.append(("low", f"gate update available ({a.get('version')} -> {gate.version()})"))
            if rel and not a.get("release"):
                issues.append(("low", "release key not pinned - updates not signature-checked"))
            elif rel and a.get("release") and a.get("release") != rel["key_id"]:
                issues.append(("medium", "server pins another release key"))
            if a.get("update_error") and a.get("version") != gate.version():
                issues.append(("medium", f"gate update failed: {str(a['update_error'])[:120]}"))
            elif a.get("updates") == "nocheck":
                issues.append(("medium", "cannot check signed gate updates (OpenSSL older than 3.0, no python3)"))
        if h.shield_enabled and gate.stale_ruleset(a):
            issues.append(("medium", "loaded firewall rules come from an older gate"))
        if h.shield_enabled and str(h.shield_status or "").startswith("error"):
            issues.append(("medium", f"shield: {str(h.shield_status)[7:120]}"))
        elif not h.shield_enabled and h.shield_status:
            issues.append(("medium", "the Active Shield is off, but its rules may still be loaded - NovaShield removes them as soon as it reaches the server"))
        if a.get("account") and "NSA-010" not in accepted:
            issues.append(("medium", f"NovaShield's account there may be somebody's: {a['account'][:120]}"))
        if mode == "agent" and not realtime.agent_alive(h.id, 180):
            issues.append(("high", "agent is not reporting"))
        elif realtime_on and mode != "agent" and h.enabled and h.status == "online" and not live.get("connected"):
            issues.append(("low", "no live stream (realtime detection and 10-second health are off)"))
        if mode == "gate" and not a.get("from") and "NSA-002" not in accepted:
            issues.append(("low", "key accepted from any address (no from=)"))
    if h.status in ("offline", "error", "hostkey_mismatch"):
        issues.append(("high" if h.status != "offline" else "medium", f"{h.status}: {str(h.status_detail or '')[:100]}"))
    elif (h.alarm_state or {}).get("reports"):
        issues.append(("high", f"no health report since {str(h.alarm_state['reports'].get('since'))[:16].replace('T', ' ')} UTC"))
    elif (h.scan_fails and not engine.is_scanning(h.id)) or h.scan_told:
        issues.append(("medium", "the last scan failed - its page shows why" if h.scan_fails else "no complete scan for a long time"))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    issues.sort(key=lambda x: order.get(x[0], 9))
    return {
        "id": h.id, "name": h.name, "kind": h.kind, "address": h.address, "status": h.status, "enabled": h.enabled,
        "mode": mode, "tier": a.get("tier", ""), "user": a.get("user", ""), "from": a.get("from", ""),
        "gate_version": a.get("version", ""), "gate_state": a.get("state", ""), "gate_current": a.get("version") == gate.version(),
        "release_key": a.get("release", ""), "release_ok": bool(rel and a.get("release") == rel["key_id"]),
        "release_seq": a.get("seq", 0), "updates": a.get("updates", ""),
        "signed_update": engine.signed_update_possible(a),
        "shield_enabled": h.shield_enabled, "shield_status": h.shield_status or "", "shield_observe": bool((h.options or {}).get("shield_observe")),
        "shield_last_sync": iso(h.shield_last_sync), "ruleset_gate": a.get("shield_gate"), "ruleset_current": not gate.stale_ruleset(a),
        "live": bool(live.get("connected")), "live_since": live.get("since"), "live_error": live.get("error", ""),
        "agent_alive": realtime.agent_alive(h.id, 180) if mode == "agent" else None,
        "last_scan": iso(h.last_scan_at), "last_probe": iso(h.last_probe_at), "access_checked": a.get("checked", ""),
        "issues": [{"severity": sev, "text": t} for sev, t in issues],
    }


@router.get("/fleet")
def fleet_state(p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    """Fleet state: how NovaShield reaches every server and what needs attention."""
    from .. import release

    rel = release.load()
    rt = realtime.status()
    now = utcnow()
    from ..settings_store import get_setting

    realtime_on = get_setting(db, "realtime_enabled") is not False
    accepted = findings.accepted_checks(db)
    rows = [fleet_row(h, rel, rt, now, realtime_on, accepted.get(h.id, ())) for h in db.query(Host).order_by(Host.name).all() if h.kind in ("linux", "windows")]
    count: dict[str, int] = {}
    for r in rows:
        count[r["mode"]] = count.get(r["mode"], 0) + 1
    return {"rows": rows, "gate_version": gate.version(), "release_key": rel["key_id"] if rel else "",
            "release_seq": rel["seq"] if rel else 0, "modes": count,
            "attention": sum(1 for r in rows if r["issues"]),
            "outdated": sum(1 for r in rows if r["mode"] in ("gate", "agent") and not r["gate_current"])}


@router.get("/hosts/{hid}")
def get_host(hid: int, p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    h = db.get(Host, hid)
    if not h:
        raise HTTPException(404, "not found")
    return host_out(db, h, full=True)


@router.patch("/hosts/{hid}")
def update_host(hid: int, body: HostPatch, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    h = db.get(Host, hid)
    if not h:
        raise HTTPException(404, "not found")
    data = body.model_dump(exclude_unset=True)
    _apply(db, h, data, p.username, p.role)
    h.last_scan_try = None  # changed settings are tried at once
    audit(db, p.username, "host.updated", h.name, ", ".join(k for k in data if "password" not in k), ip=p.ip)
    return host_out(db, h)


async def _cleanup_host(hid: int, uninstall: bool = False) -> str:
    """Before deleting a server: remove NovaShield's firewall rules (shield table, boot service, isolation) - or,
    with ``uninstall``, everything NovaShield put there (gate, agent, its key and sudo rule)."""
    if get_settings().demo_mode:
        return "skipped (demo mode)"
    if uninstall:
        try:
            return await engine.remove_from_host(hid)
        except Exception as exc:  # noqa: BLE001
            by_hand = "; finish on the server with: sudo novashield-gate uninstall" if engine.access_of_id(hid).get("mode") == "gate" else ""
            return f"not removed: {exc}{by_hand}"
    if engine.access_of_id(hid).get("mode") == "agent":
        return "skipped (push agent: uninstall it on the server with novashield-gate uninstall)"
    try:
        conn = await asyncio.wait_for(engine.open_host(hid, "cleanup"), 25)
        async with conn:
            access = await engine.detect_access(conn, hid)
            if not gate.allows(access, "cleanup"):
                return ("not removed: at tier 'monitor' this server's older gate does not let NovaShield take back firewall rules that it "
                        "loaded before - if there are any, as root there: novashield-gate shield-off")
            r = await engine.gate_call(conn, access, "cleanup", timeout=60)
        return "removed" if r.exit_status == 0 else f"failed: {(r.stdout + r.stderr)[-200:]}"
    except Exception as exc:  # noqa: BLE001
        return f"not reachable: {exc}"


async def _delete_host(db: Session, hid: int, actor: str, ip: str, cleanup: bool, uninstall: bool = False) -> dict[str, Any]:
    h = db.get(Host, hid)
    if not h:
        raise HTTPException(404, "not found")
    name, kind = h.name, h.kind
    result = ""
    if (cleanup or uninstall) and kind == "linux":
        result = await _cleanup_host(hid, uninstall)
    from ..models import DiscoveredDevice

    for dev in db.query(DiscoveredDevice).filter(DiscoveredDevice.host_id == hid).all():
        dev.status, dev.host_id = "known", None
    realtime.forget(hid)
    db.delete(h)
    audit(db, actor, "host.deleted", name, f"{'removal' if uninstall else 'cleanup'}={result or 'no'}", ip=ip)
    return {"ok": True, "name": name, "cleanup": result}


@router.delete("/hosts/{hid}")
async def delete_host(hid: int, cleanup: bool = False, uninstall: bool = False, p: Principal = Depends(require("admin")),
                      db: Session = Depends(get_db)):
    """cleanup: remove NovaShield's firewall rules from the server; uninstall: remove everything NovaShield put there."""
    return await _delete_host(db, hid, p.username, p.ip, cleanup, uninstall)


class BulkIn(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=500)
    action: str = Field(pattern="^(scan|shield_on|shield_off|pause|resume|auto_patch_on|auto_patch_off|delete)$")
    tag: str | None = Field(default=None, max_length=32)
    cleanup: bool = False
    uninstall: bool = False


@router.post("/hosts/bulk")
async def bulk(body: BulkIn, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    if body.action == "delete" and not p.has("admin"):
        raise HTTPException(403, "deleting systems requires an admin")
    done, results = 0, {}
    for hid in body.ids:
        h = db.get(Host, hid)
        if h is None:
            continue
        if body.action == "scan":
            if h.status != "hostkey_mismatch":
                engine.start_scan(hid, f"manual:{p.username}")
        elif body.action in ("shield_on", "shield_off"):
            if h.kind != "linux":
                continue
            if body.action == "shield_on" and not gate.allows(engine.access_of(h), "shield"):
                results[hid] = f"skipped: tier '{engine.access_of(h).get('tier', 'monitor')}' does not allow the Active Shield"
                continue
            h.shield_enabled = body.action == "shield_on"
        elif body.action in ("pause", "resume"):
            h.enabled, h.last_scan_try = body.action == "resume", None
        elif body.action in ("auto_patch_on", "auto_patch_off"):
            if h.kind == "linux":
                h.auto_security_updates = body.action == "auto_patch_on"
        elif body.action == "delete":
            db.commit()  # never keep a write transaction open while the next server is cleaned up over SSH
            results[hid] = (await _delete_host(db, hid, p.username, p.ip, body.cleanup, body.uninstall))["cleanup"]
            db.commit()
        done += 1
    audit(db, p.username, f"host.bulk_{body.action}", f"{done} systems", str(body.ids)[:500], ip=p.ip)
    db.commit()  # what follows reads the change, and the write lock is free before the event loop goes on
    if body.action.startswith("shield"):
        realtime.broadcast_block([])
    if body.action in ("pause", "resume"):
        realtime.reconcile()
    return {"ok": True, "count": done, "results": results}


@router.post("/hosts/{hid}/test")
async def test_host(hid: int, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    res = await engine.test_connection(hid)
    h = db.get(Host, hid)
    if h and res.get("ok"):
        h.last_scan_try = None  # it answers: a scan that is due does not wait any longer
    return res


@router.post("/hosts/{hid}/scan")
async def scan_host(hid: int, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    h = db.get(Host, hid)
    if not h:
        raise HTTPException(404, "not found")
    if h.status == "hostkey_mismatch":
        raise HTTPException(409, "SSH host key changed - verify and reset the pinned key first")
    started = engine.start_scan(hid, f"manual:{p.username}")
    return {"status": {"running": "already running", "requested": "requested - the agent starts it within seconds"}.get(started, started)}


@router.post("/scan-all")
async def scan_all(p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    ids = [h.id for h in db.query(Host).filter(Host.enabled.is_(True), Host.status != "hostkey_mismatch").all()]
    for hid in ids:
        engine.start_scan(hid, f"manual:{p.username}")
    return {"started": len(ids)}


class RebootIn(BaseModel):
    only_if_required: bool = False


@router.post("/hosts/{hid}/reboot")
async def reboot_host(hid: int, body: RebootIn, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    """Reboot a Linux (reboot playbook, watched until it is back) or Windows system."""
    from ..config import get_settings
    from ..remediation import playbooks as pbs
    from ..remediation import runner

    if get_settings().demo_mode:
        raise HTTPException(400, "demo mode - reboots are disabled")
    h = db.get(Host, hid)
    if not h:
        raise HTTPException(404, "not found")
    db.commit()
    if h.kind == "linux":
        try:
            jid = runner.start_job(hid, "reboot", {"only_if_required": body.only_if_required}, p.username)
        except pbs.PlaybookError as exc:
            raise HTTPException(400, str(exc)) from exc
        return {"ok": True, "job_id": jid, "message": "Reboot started - NovaShield reports when the system is back"}
    if h.kind == "windows":
        try:
            msg = await engine.reboot_windows(hid, p.username)
        except ssh_mod.SSHError as exc:
            raise HTTPException(502, str(exc)) from exc
        return {"ok": True, "message": msg + " - NovaShield reports when it is back"}
    raise HTTPException(400, "NovaShield can reboot Linux and Windows systems")


class SwitchUserIn(BaseModel):
    user: str = Field(default="novashield", pattern=r"^[a-z_][a-z0-9_-]{0,31}$")
    remove_root_key: bool = True


@router.post("/hosts/{hid}/switch-user")
async def switch_user(hid: int, body: SwitchUserIn, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    """Let NovaShield create a dedicated sudo user on a server it reaches as root, then use that instead."""
    from ..config import get_settings

    if get_settings().demo_mode:
        raise HTTPException(400, "demo mode - SSH is disabled")
    if body.user == "root":
        raise HTTPException(400, "choose a user other than root")
    db.commit()
    try:
        return await engine.switch_to_dedicated_user(hid, body.user, p.username, body.remove_root_key)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except ssh_mod.SSHError as exc:
        raise HTTPException(502, str(exc)) from exc


class RestrictIn(BaseModel):
    tier: str = Field(pattern="^(monitor|protect|manage)$")
    from_: str = Field(default="", max_length=400, alias="from")


@router.get("/hosts/{hid}/live")
def host_live(hid: int, p: Principal = Depends(require("viewer"))):
    """Health metrics the server streams every 10 seconds (last hour, kept in memory)."""
    return realtime.live(hid)


@router.post("/hosts/{hid}/restrict")
async def restrict_access(hid: int, body: RestrictIn, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    """Switch a server to the NovaShield gate (or lower its tier). NovaShield can never raise its own access."""
    if get_settings().demo_mode:
        raise HTTPException(400, "demo mode - SSH is disabled")
    db.commit()
    try:
        return await engine.restrict_access(hid, body.tier, body.from_.strip(), p.username)
    except gate.Restricted as exc:
        raise HTTPException(409, str(exc)) from exc
    except (ValueError, gate.GateError) as exc:
        raise HTTPException(400, str(exc)) from exc
    except ssh_mod.SSHError as exc:
        raise HTTPException(502, str(exc)) from exc


@router.post("/hosts/{hid}/gate-update")
async def gate_update(hid: int, request: Request, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    if get_settings().demo_mode:
        raise HTTPException(400, "demo mode - SSH is disabled")
    db.commit()
    try:
        return await engine.update_gate(hid, p.username, installer_url(request, db))
    except gate.Restricted as exc:
        raise HTTPException(409, str(exc)) from exc
    except ssh_mod.SSHError as exc:
        raise HTTPException(502, str(exc)) from exc


@router.post("/hosts/{hid}/reset-hostkey")
def reset_hostkey(hid: int, p: Principal = Depends(require("admin")), db: Session = Depends(get_db)):
    h = db.get(Host, hid)
    if not h:
        raise HTTPException(404, "not found")
    old = h.host_key_fp
    h.host_key, h.host_key_fp, h.status, h.status_detail, h.last_scan_try = None, None, "unknown", "", None
    audit(db, p.username, "hostkey.reset", h.name, f"old {old}", ip=p.ip)
    return {"ok": True}


@router.get("/hosts/{hid}/findings")
def host_findings(hid: int, p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    s = _latest_scan(db, hid)
    if not s:
        return {"scan": None, "findings": []}
    rows = db.query(Finding).filter(Finding.scan_id == s.id).all()
    return {"scan": {"id": s.id, "finished_at": iso(s.finished_at), "score": s.score, "grade": s.grade,
                     "health_score": s.health_score, "summary": s.summary},
            "findings": [model_dict(f, ["id", "check_id", "category", "title", "severity", "status", "detail",
                                        "evidence", "remediation", "playbook", "accepted", "items"]) for f in rows]}


@router.post("/findings/{fid}/confirm")
def confirm_changes(fid: int, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    """ "This was me": what a check of changes (CHG-...) found is known from now on."""
    f = db.get(Finding, fid)
    if f is None or not f.check_id.startswith(findings.CHANGES) or f.status != "warn":
        raise HTTPException(404, "not found")
    if not findings.confirm(db, f):
        raise HTTPException(409, "there is a newer scan - look at its result first")
    audit(db, p.username, "change.confirmed", db.get(Host, f.host_id).name, f"{f.title} ({len(f.items or [])}): {', '.join(f.items or [])[:1500]}", ip=p.ip)
    return {"ok": True}


@router.get("/hosts/{hid}/scans")
def host_scans(hid: int, p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    rows = db.query(Scan).filter(Scan.host_id == hid).order_by(Scan.id.desc()).limit(200).all()
    return [model_dict(s, ["id", "trigger", "status", "started_at", "finished_at", "score", "grade", "health_score", "error"])
            for s in rows]


@router.get("/scans/{sid}")
def get_scan(sid: int, p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    s = db.get(Scan, sid)
    if not s:
        raise HTTPException(404, "not found")
    d = model_dict(s, ["id", "host_id", "trigger", "status", "started_at", "finished_at", "score", "grade",
                       "health_score", "summary", "error"])
    d["facts"] = s.facts
    return d


@router.get("/hosts/{hid}/vulns")
def host_vulns(hid: int, p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    s = _latest_scan(db, hid)
    if not s:
        return []
    rows = db.query(Vulnerability).filter(Vulnerability.scan_id == s.id).all()
    return [model_dict(v, ["id", "package", "installed_version", "fixed_version", "vuln_id", "aliases", "severity",
                           "cvss", "summary", "source", "security_update"]) for v in rows]


@router.get("/integrations")
def integrations_meta(p: Principal = Depends(current_principal)):
    from .. import integrations

    return integrations.meta()


class IntegrationActionIn(BaseModel):
    action: str = Field(max_length=64)
    params: dict[str, Any] = {}


@router.post("/hosts/{hid}/integration-action")
async def integration_action(hid: int, body: IntegrationActionIn, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    from .. import integrations
    from ..config import get_settings

    h = db.get(Host, hid)
    if not h or h.kind not in integrations.API_KINDS:
        raise HTTPException(404, "not an integration")
    if get_settings().demo_mode:
        raise HTTPException(400, "demo mode - actions are disabled")
    api = engine.build_api_target(h)
    try:
        msg = await integrations.action(h.kind, api, body.action, body.params)
    except Exception as exc:  # noqa: BLE001
        audit(db, p.username, f"integration.{body.action}", h.name, f"failed: {exc}", ip=p.ip)
        db.commit()  # the error below rolls back what is not saved yet
        raise HTTPException(400, f"{type(exc).__name__}: {exc}") from exc
    audit(db, p.username, f"integration.{body.action}", h.name, f"{body.params} -> {msg}", ip=p.ip)
    return {"ok": True, "message": msg}


@router.get("/hosts/{hid}/portguard")
def portguard_info(hid: int, p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    from .. import portguard

    h = db.get(Host, hid)
    if not h:
        raise HTTPException(404, "not found")
    s = _latest_scan(db, hid)
    facts = s.facts if s else {}
    return {"rules": h.port_guard or [], "suggested": portguard.suggest(facts), "profiles": portguard.PROFILES,
            "games": portguard.detect_games(facts), "shield_enabled": h.shield_enabled,
            "counters": (h.facts or {}).get("shield_counters", [])}


class DiskRuleIn(BaseModel):
    mount: str = Field(min_length=1, max_length=256)
    mode: str = "default"  # default | custom | off
    warn: float | None = None
    crit: float | None = None


def _disks_view(db: Session, h: Host) -> dict[str, Any]:
    live = realtime.live(h.id) if realtime.live_fresh(h.id) else None
    if live and live.get("disks"):
        disks, source = alarms.all_disks(h, live["disks"]), "live"
    else:
        s = _latest_scan(db, h.id)
        disks, source = ((s.facts if s else {}) or {}).get("disks") or [], "scan"
    state = h.alarm_state or {}
    rows = []
    for d in sorted((x for x in disks if isinstance(x, dict) and x.get("mount")), key=lambda x: str(x["mount"]))[:200]:
        rows.append({"mount": d["mount"], "fs": d.get("fs", ""), "pct": d.get("pct"), "rule": alarms.disk_rule(h, d["mount"]),
                     "alarm": (state.get(f"disk:{d['mount']}") or {}).get("level", "")})
    present = {r["mount"] for r in rows}
    gone = [{"mount": m, "rule": alarms.disk_rule(h, m), "missing": True}
            for m in sorted(((h.options or {}).get("disk_alarms") or {})) if m not in present]
    return {"source": source, "disks": rows + gone}


@router.get("/hosts/{hid}/disks")
def host_disks(hid: int, p: Principal = Depends(require("viewer")), db: Session = Depends(get_db)):
    h = db.get(Host, hid)
    if not h:
        raise HTTPException(404, "not found")
    return _disks_view(db, h)


@router.put("/hosts/{hid}/disks")
def set_disk_rule(hid: int, body: DiskRuleIn, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    """Per drive: the global thresholds, its own, or no alarm (a drive that is full by design)."""
    h = db.get(Host, hid)
    if not h:
        raise HTTPException(404, "not found")
    mount = body.mount.strip()
    if not mount.startswith("/") or any(ord(c) < 32 for c in mount):
        raise HTTPException(400, "a mount point such as /media/storage")
    if body.mode not in alarms.DISK_MODES:
        raise HTTPException(400, "mode must be default, custom or off")
    opts = dict(h.options or {})
    rules = dict(opts.get("disk_alarms") or {})
    if body.mode == "default":
        rules.pop(mount, None)
    elif body.mode == "off":
        rules[mount] = {"mode": "off"}
    else:
        if body.warn is None or body.crit is None or not 1 <= body.warn < body.crit <= 100:
            raise HTTPException(400, "own thresholds: warning below critical, both between 1 and 100 %")
        rules[mount] = {"mode": "custom", "warn": round(body.warn, 1), "crit": round(body.crit, 1)}
    if len(rules) > alarms.MAX_DISK_RULES:
        raise HTTPException(400, f"at most {alarms.MAX_DISK_RULES} drive rules per server")
    opts["disk_alarms"] = rules
    h.options = opts
    if body.mode != "default":  # an alarm that is on now ends quietly; the next evaluation judges by the new rule
        state = dict(h.alarm_state or {})
        for key in (f"disk:{mount}", f"inode:{mount}") if body.mode == "off" else (f"disk:{mount}",):
            state.pop(key, None)
            notify.forget(f"alarm:{h.id}:{key}")
        h.alarm_state = state
    what = ("global thresholds" if body.mode == "default" else "no alarm" if body.mode == "off"
            else f"own thresholds {body.warn:g}/{body.crit:g} %")
    audit(db, p.username, "host.disk_alarm", h.name, f"{mount}: {what}", ip=p.ip)
    db.flush()
    return _disks_view(db, h)


@router.get("/hosts/{hid}/health")
def host_health(hid: int, hours: int = 24, p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    hours = max(1, min(hours, 24 * 30))
    rows = (db.query(HealthSample).filter(HealthSample.host_id == hid, HealthSample.ts >= utcnow() - timedelta(hours=hours))
            .order_by(HealthSample.ts).all())
    return [model_dict(r, ["ts", "online", "load1", "cpu_count", "cpu_pct", "mem_pct", "swap_pct", "disk_pct",
                           "failed_units", "attacks", "latency_ms"]) for r in rows]


@router.get("/hosts/{hid}/threats")
def host_threats(hid: int, p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    rows = (db.query(ThreatEvent).filter(ThreatEvent.host_id == hid, ThreatEvent.ts >= utcnow() - timedelta(days=7), shield.ATTACKS)
            .order_by(ThreatEvent.ts.desc()).limit(500).all())
    return [model_dict(r, ["id", "ip", "kind", "count", "ts", "sample"]) for r in rows]


# =========================================================================== playbooks & jobs


class JobIn(BaseModel):
    host_id: int
    playbook: str = Field(max_length=64)
    params: dict[str, Any] = {}


def _check_playbook_allowed(pb: pbs.Playbook, p: Principal) -> None:
    if pb.admin_only and not p.has("admin"):
        raise HTTPException(403, "admin only")
    if pb.id == "custom_command" and not get_settings().allow_custom_commands:
        raise HTTPException(403, "custom commands are disabled (set NOVASHIELD_ALLOW_CUSTOM_COMMANDS=true)")


@router.get("/playbooks")
def list_playbooks(host_id: int | None = None, p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    h = db.get(Host, host_id) if host_id else None
    info = runner.host_info(db, h) if h else None
    out = []
    for pb in pbs.PLAYBOOKS.values():
        if pb.id == "custom_command" and not get_settings().allow_custom_commands:
            continue
        out.append(pb.meta(runner.host_info(db, h, pb.id) if h and pb.notes else info))  # (some notes are about what only this playbook gets)
    return out


@router.post("/playbooks/preview")
def preview(body: JobIn, p: Principal = Depends(require("operator"))):
    try:
        pb = pbs.get(body.playbook)
        _check_playbook_allowed(pb, p)
        return runner.preview(body.host_id, body.playbook, body.params)
    except pbs.PlaybookError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.post("/jobs")
async def create_job(body: JobIn, p: Principal = Depends(require("operator"))):
    try:
        pb = pbs.get(body.playbook)
        _check_playbook_allowed(pb, p)
        if pb.risk == "high" and pb.id not in ("release_isolation",) and not p.has("operator"):
            raise HTTPException(403, "operator role required")
        jid = runner.start_job(body.host_id, body.playbook, body.params, p.username)
        if body.playbook == "web_scraper_block":
            botnet._spawn(botnet.by_hand(body.host_id, jid))
    except pbs.PlaybookError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"id": jid}


JOB_FIELDS = ["id", "host_id", "playbook", "params", "status", "triggered_by", "started_at", "finished_at", "exit_code"]


@router.get("/jobs")
def list_jobs(host_id: int | None = None, p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    q = db.query(Job)
    if host_id:
        q = q.filter(Job.host_id == host_id)
    names = {h.id: h.name for h in db.query(Host).all()}
    out = []
    for j in q.order_by(Job.id.desc()).limit(300).all():
        d = model_dict(j, JOB_FIELDS)
        d["host_name"] = names.get(j.host_id, "?")
        d["title"] = pbs.PLAYBOOKS[j.playbook].title if j.playbook in pbs.PLAYBOOKS else j.playbook
        out.append(d)
    return out


@router.get("/jobs/{jid}")
def get_job(jid: int, p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    j = db.get(Job, jid)
    if not j:
        raise HTTPException(404, "not found")
    d = model_dict(j, JOB_FIELDS + ["output"])
    h = db.get(Host, j.host_id)
    d["host_name"] = h.name if h else "?"
    d["title"] = pbs.PLAYBOOKS[j.playbook].title if j.playbook in pbs.PLAYBOOKS else j.playbook
    return d


# =========================================================================== accepted risks


class AcceptIn(BaseModel):
    check_id: str = Field(max_length=32)
    host_id: int | None = None
    reason: str = Field(min_length=3, max_length=2000)
    days: int | None = Field(default=None, ge=1, le=3650)
    finding_id: int | None = None  # only this finding; without it all that the check finds now


@router.get("/acceptances")
def list_acceptances(p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
    names = {h.id: h.name for h in db.query(Host).all()}
    out = []
    for a in db.query(RiskAcceptance).all():
        row = {**model_dict(a, ["id", "check_id", "host_id", "reason", "created_by", "created_at", "expires_at"]),
               "host_name": names.get(a.host_id, "all hosts"), "title": "", "items": [],
               "covers": a.covers is None or findings.waits(a, names)}  # (False: of an earlier version, and nothing was there)
        out += [{**row, "title": title, "covers": bool(c["items"] or c.get("next")) or row["covers"], "items": [i for i in c["items"] if i != findings.WHOLE], "reason": c.get("reason") or a.reason,
                 "created_by": c.get("by") or a.created_by, "created_at": c.get("at") or row["created_at"],
                 "expires_at": c["until"] if "until" in c else row["expires_at"]} for title, c in (a.covers or {}).items()] or [row]
    return out


@router.post("/acceptances")
def create_acceptance(body: AcceptIn, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    if not findings.accept(db, body.check_id, body.host_id, body.finding_id, body.reason, p.username,
                           utcnow() + timedelta(days=body.days) if body.days else None):
        raise HTTPException(400, "nothing to accept: this check finds nothing right now")
    audit(db, p.username, "risk.accepted", body.check_id, f"host={body.host_id} reason={body.reason}", ip=p.ip)
    return {"ok": True}


@router.delete("/acceptances/{aid}")
def delete_acceptance(aid: int, title: str | None = None, p: Principal = Depends(require("operator")), db: Session = Depends(get_db)):
    a = db.get(RiskAcceptance, aid)
    if not a:
        raise HTTPException(404, "not found")
    findings.revoke(db, a, title)
    audit(db, p.username, "risk.revoked", a.check_id, f"host={a.host_id}" + (f" {title}" if title else ""), ip=p.ip)
    return {"ok": True}
