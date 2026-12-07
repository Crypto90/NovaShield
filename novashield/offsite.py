# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Encrypted off-site backups to S3-compatible storage (AWS S3, MinIO, Backblaze B2, Wasabi, Cloudflare R2,
Hetzner Object Storage ...).

The upload is the same file as a manual backup: the database (and, only if chosen, the vault key) encrypted
with the off-site passphrase (scrypt + AES-256-GCM) - the storage provider sees nothing but ciphertext.
Old backups beyond `keep` are deleted. Changing the target needs the admin's password: it decides where a copy
of everything goes.
"""
from __future__ import annotations

import hashlib
import logging
import time
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

from .crypto import get_vault
from .db import session_scope
from .models import Setting, utcnow

log = logging.getLogger("novashield.offsite")
DEFAULT: dict[str, Any] = {
    "enabled": False, "endpoint": "", "region": "us-east-1", "bucket": "", "prefix": "novashield/", "addressing": "path",
    "access_key_id": "", "include_key": False, "keep": 14, "interval_hours": 24,
    "last_upload": "", "last_key": "", "last_size": 0, "last_error": "",
}
SECRETS = ("secret_access_key", "passphrase")
TRANSPORT: httpx.AsyncBaseTransport | None = None  # tests inject a mock


class OffsiteError(Exception):
    pass


def get_config(db) -> dict[str, Any]:
    row = db.get(Setting, "offsite")
    return {**DEFAULT, **(row.value if row is not None and isinstance(row.value, dict) else {})}


def public_config(cfg: dict[str, Any]) -> dict[str, Any]:
    out = {k: v for k, v in cfg.items() if not k.endswith("_enc")}
    for k in SECRETS:
        out[f"{k}_set"] = bool(cfg.get(f"{k}_enc"))
    return out


def target_changed(cfg: dict[str, Any], values: dict[str, Any]) -> bool:
    """Would this change where the backups go (or what they contain)? Then the admin's password is needed."""
    for k in ("endpoint", "bucket", "prefix", "region", "addressing", "access_key_id", "include_key"):
        if k in values and values[k] != cfg.get(k):
            return True
    return any(values.get(k) for k in SECRETS)


def save_config(db, values: dict[str, Any]) -> dict[str, Any]:
    cfg = get_config(db)
    for k, v in values.items():
        if k in SECRETS:
            if v:
                if k == "passphrase" and len(str(v)) < 12:
                    raise OffsiteError("the backup passphrase needs at least 12 characters")
                cfg[f"{k}_enc"] = get_vault().encrypt(str(v), f"offsite:{k}")
            continue
        if k == "endpoint":
            v = str(v or "").strip().rstrip("/")
            if v and not v.startswith("https://"):
                raise OffsiteError("the endpoint must be an https:// URL")
        elif k == "bucket":
            v = str(v or "").strip()
            if v and not all(c.isalnum() or c in ".-_" for c in v):
                raise OffsiteError("invalid bucket name")
        elif k == "prefix":
            v = str(v or "").strip().lstrip("/")
            if v and not all(c.isalnum() or c in "/._-" for c in v):
                raise OffsiteError("invalid folder")
            if v and not v.endswith("/"):
                v += "/"
        elif k == "region":
            v = str(v or "").strip() or "us-east-1"
        elif k == "addressing":
            v = "virtual" if v == "virtual" else "path"
        elif k in ("enabled", "include_key"):
            v = bool(v)
        elif k == "keep":
            v = max(1, min(365, int(v or 14)))
        elif k == "interval_hours":
            v = max(1, min(168, int(v or 24)))
        elif k == "access_key_id":
            v = str(v or "").strip()
        else:
            raise OffsiteError(f"unknown setting {k}")
        cfg[k] = v
    if cfg["enabled"] and not (cfg["endpoint"] and cfg["bucket"] and cfg["access_key_id"] and cfg.get("secret_access_key_enc")
                               and cfg.get("passphrase_enc")):
        raise OffsiteError("endpoint, bucket, access key, secret key and passphrase are needed")
    _store(db, cfg)
    return cfg


def _store(db, cfg: dict[str, Any]) -> None:
    row = db.get(Setting, "offsite")
    if row is None:
        db.add(Setting(key="offsite", value=cfg))
    else:
        row.value = dict(cfg)


def _url(cfg: dict[str, Any], key: str = "", query: str = "") -> str:
    ep = urlsplit(cfg["endpoint"])
    path = "/" + quote(key, safe="/-_.~") if key else "/"
    if cfg.get("addressing") == "virtual":
        base = f"{ep.scheme}://{cfg['bucket']}.{ep.netloc}"
    else:
        base = f"{ep.scheme}://{ep.netloc}/{cfg['bucket']}"
        path = path if key else ""
    return base + path + (f"?{query}" if query else "")


async def _request(cfg: dict[str, Any], method: str, url: str, body: bytes = b"") -> httpx.Response:
    from .integrations.aws import sigv4_headers
    from .netutil import guard_request

    secret = get_vault().decrypt(cfg["secret_access_key_enc"], "offsite:secret_access_key")
    sha = hashlib.sha256(body).hexdigest()
    headers = sigv4_headers(method, url, cfg.get("region") or "us-east-1", "s3", cfg["access_key_id"], secret, body,
                            headers={"x-amz-content-sha256": sha})
    if body:
        headers["content-type"] = "application/octet-stream"
    async with httpx.AsyncClient(timeout=300, transport=TRANSPORT, event_hooks={"request": [guard_request]},
                                 headers={"User-Agent": "NovaShield"}) as c:
        r = await c.request(method, url, content=body, headers=headers)
    if r.status_code >= 300:
        code = ""
        try:
            code = ET.fromstring(r.text).findtext("Code") or ""
        except ET.ParseError:
            pass
        raise OffsiteError(f"{method} {urlsplit(url).path} -> HTTP {r.status_code} {code}".strip())
    return r


async def _list(cfg: dict[str, Any]) -> list[str]:
    q = f"list-type=2&prefix={quote(cfg['prefix'] + 'novashield-', safe='')}"
    r = await _request(cfg, "GET", _url(cfg, query=q))
    root = ET.fromstring(r.text)
    keys = [el.text or "" for el in root.iter() if el.tag.endswith("}Key") or el.tag == "Key"]
    return sorted(k for k in keys if k.endswith(".nsbackup"))


async def upload(cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """Create an encrypted backup, upload it, delete the oldest beyond `keep`."""
    import asyncio

    from . import backup

    with session_scope() as db:
        cfg = cfg or get_config(db)
    if not (cfg.get("endpoint") and cfg.get("bucket") and cfg.get("secret_access_key_enc") and cfg.get("passphrase_enc")):
        raise OffsiteError("off-site backup is not configured")
    passphrase = get_vault().decrypt(cfg["passphrase_enc"], "offsite:passphrase")
    blob = await asyncio.to_thread(backup.create_backup, passphrase, bool(cfg.get("include_key")))
    key = f"{cfg['prefix']}novashield-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}.nsbackup"
    try:
        await _request(cfg, "PUT", _url(cfg, key), blob)
        removed = 0
        keys = await _list(cfg)
        for old in keys[: max(0, len(keys) - int(cfg.get("keep") or 14))]:
            await _request(cfg, "DELETE", _url(cfg, old))
            removed += 1
        status = {"last_upload": utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"), "last_key": key, "last_size": len(blob),
                  "last_error": ""}
        result = {"ok": True, "key": key, "size": len(blob), "removed": removed}
    except (OffsiteError, httpx.HTTPError, ET.ParseError) as exc:
        status = {"last_error": str(exc)[:300]}
        result = {"ok": False, "error": str(exc)[:300]}
    with session_scope() as db:
        cur = get_config(db)
        cur.update(status)
        _store(db, cur)
    if not result["ok"]:
        from .notify import notify

        notify("backup", "high", "Off-site backup failed", f"{result['error']}. The local data is fine; the off-site copy is "
               "missing until the next successful run.", dedup_key="offsite-failed", link_path="/#/settings/backup")
    return result


async def test(cfg: dict[str, Any]) -> dict[str, Any]:
    """Write, list and delete a small test object - checks endpoint, bucket, keys and permissions."""
    key = f"{cfg['prefix']}novashield-connection-test.txt"
    try:
        await _request(cfg, "PUT", _url(cfg, key), b"NovaShield off-site backup test\n")
        await _list(cfg)
        await _request(cfg, "DELETE", _url(cfg, key))
    except (OffsiteError, httpx.HTTPError, ET.ParseError) as exc:
        return {"ok": False, "error": str(exc)[:300]}
    return {"ok": True}


def due(cfg: dict[str, Any]) -> bool:
    if not cfg.get("enabled"):
        return False
    last = cfg.get("last_upload") or ""
    if not last:
        return True
    from datetime import datetime, timezone

    try:
        t = datetime.strptime(last, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return True
    return time.time() - t >= int(cfg.get("interval_hours") or 24) * 3600 - 300
