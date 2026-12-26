# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Encrypted off-site backups to S3-compatible storage (AWS S3, MinIO, Backblaze B2, Wasabi, Cloudflare R2,
Hetzner Object Storage ...).

The upload is the same file as a manual backup: the database (and, only if chosen, the vault key) encrypted
with the off-site passphrase (scrypt + AES-256-GCM) - the storage provider sees nothing but ciphertext.
The scheduled upload deletes copies beyond the newest `keep` once they are older than `keep` intervals; copies less than
an interval apart count as one. An upload by hand deletes nothing, and there can be about as many of them as regular ones -
deleting the outdated copies along with it needs the admin's password. So does changing the target (it decides where a
copy of everything goes), the interval and the number of copies.
"""
from __future__ import annotations

import asyncio
import calendar
import hashlib
import io
import logging
import re
import time
import xml.etree.ElementTree as ET
from typing import Any, AsyncIterator, BinaryIO
from urllib.parse import quote, urlsplit

import httpx
from cryptography.exceptions import InvalidTag

from . import backup
from .config import get_settings
from .crypto import get_vault
from .db import session_scope
from .integrations.base import parse_xml
from .models import Setting, utcnow
from .netutil import MIB

log = logging.getLogger("novashield.offsite")
DEFAULT: dict[str, Any] = {
    "enabled": False, "endpoint": "", "region": "us-east-1", "bucket": "", "prefix": "novashield/", "addressing": "path",
    "access_key_id": "", "include_key": False, "keep": 14, "interval_hours": 24,
    "last_upload": "", "last_key": "", "last_size": 0, "last_error": "", "last_try": 0.0,
}
SECRETS = ("secret_access_key", "passphrase")
TRANSPORT: httpx.AsyncBaseTransport | None = None  # tests inject a mock
ANSWER_MAX, UPLOAD_S = 8 * MIB, 6 * 3600  # bytes of one answer (a list of copies), seconds for one request (a large backup over a slow line)


class OffsiteError(Exception):
    pass


def get_config(db) -> dict[str, Any]:
    return {**DEFAULT, **backup.state(db, "offsite")}


def public_config(cfg: dict[str, Any]) -> dict[str, Any]:
    out = {k: v for k, v in cfg.items() if not k.endswith("_enc")}
    for k in SECRETS:
        out[f"{k}_set"] = bool(cfg.get(f"{k}_enc"))
    return {**out, "key_in_volume": get_settings().key_in_volume}


def target_changed(cfg: dict[str, Any], values: dict[str, Any]) -> bool:
    """Would this change where the backups go (or what they contain)? Then the admin's password is needed."""
    for k in ("endpoint", "bucket", "prefix", "region", "addressing", "access_key_id", "include_key"):
        if k in values and values[k] != cfg.get(k):
            return True
    return any(values.get(k) for k in SECRETS)


def schedule_change(cfg: dict[str, Any], values: dict[str, Any]) -> str:
    """Does this change how many backups there are and how far back they go (switched off, copies to keep, interval)?
    What changes, or ""."""
    new = {**cfg, **values}
    out = ["off-site backups switched off"] if cfg.get("enabled") and not new["enabled"] else []
    for k, what in (("keep", "copies to keep"), ("interval_hours", "hours between two uploads")):
        if (a := clean_number(k, cfg[k])) != (b := clean_number(k, new[k])):
            out.append(f"{what}: {a} -> {b}")
    return ", ".join(out)


def clean_number(key: str, value: Any) -> int:
    default, top = {"keep": (14, 365), "interval_hours": (24, 168)}[key]
    return max(1, min(top, int(value or default)))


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
        elif k in ("keep", "interval_hours"):
            v = clean_number(k, v)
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


async def _pieces(f: BinaryIO) -> AsyncIterator[bytes]:
    while piece := await asyncio.to_thread(f.read, MIB):
        yield piece


async def _request(cfg: dict[str, Any], method: str, url: str, body: bytes | BinaryIO = b"") -> httpx.Response:
    from .integrations.aws import sigv4_headers
    from .netutil import Client, guard_request

    secret = get_vault().decrypt(cfg["secret_access_key_enc"], "offsite:secret_access_key")
    f = io.BytesIO(body) if isinstance(body, bytes) else body
    size = f.seek(0, io.SEEK_END)
    f.seek(0)
    sha = (await asyncio.to_thread(hashlib.file_digest, f, "sha256")).hexdigest()
    f.seek(0)
    headers = sigv4_headers(method, url, cfg.get("region") or "us-east-1", "s3", cfg["access_key_id"], secret,
                            headers={"x-amz-content-sha256": sha})
    if size:
        headers.update({"content-type": "application/octet-stream", "content-length": str(size)})
    async with Client(limit=ANSWER_MAX, total=UPLOAD_S, timeout=300, transport=TRANSPORT, event_hooks={"request": [guard_request]},
                                 headers={"User-Agent": "NovaShield"}) as c:
        r = await c.request(method, url, content=_pieces(f) if size else None, headers=headers)
    if r.status_code >= 300:
        code = ""
        try:
            code = parse_xml(r.content).findtext("Code") or ""
        except ET.ParseError:
            pass
        raise OffsiteError(f"{method} {urlsplit(url).path} -> HTTP {r.status_code} {code}".strip())
    return r


async def _list(cfg: dict[str, Any]) -> list[str]:
    q = f"list-type=2&prefix={quote(cfg['prefix'] + 'novashield-', safe='')}"
    r = await _request(cfg, "GET", _url(cfg, query=q))
    root = parse_xml(r.content)
    keys = [el.text or "" for el in root.iter() if el.tag.endswith("}Key") or el.tag == "Key"]
    return sorted(k for k in keys if k.endswith(".nsbackup"))


def outdated(cfg: dict[str, Any], keys: list[str], now: float | None = None) -> list[str]:
    """The copies to delete: older than `keep` intervals and not among the newest `keep` (by the time in their name).
    Copies less than an interval apart count as one, so extra ones do not take the place of older ones."""
    keep, hours = clean_number("keep", cfg.get("keep")), clean_number("interval_hours", cfg.get("interval_hours"))
    limit = (time.time() if now is None else now) - (keep - 0.5) * hours * 3600
    out, counted, last = [], 0, 0.0
    for key in sorted(keys, reverse=True):
        m = re.search(r"novashield-(\d{8}-\d{6})\.nsbackup$", key)
        try:
            t = calendar.timegm(time.strptime(m.group(1), "%Y%m%d-%H%M%S")) if m else None
        except ValueError:
            t = None
        if t is None:
            continue
        if not counted or last - t >= 0.9 * hours * 3600:  # the regular ones come up to 5 minutes early
            counted, last = counted + 1, t
        if counted > keep and t < limit:
            out.append(key)
    return sorted(out)


def too_many(cfg: dict[str, Any], n: int) -> str:
    """With `n` copies in the bucket: why there is no room for an upload by hand (twice as many as are kept, at least 10
    more), or ""."""
    keep, hours = clean_number("keep", cfg.get("keep")), clean_number("interval_hours", cfg.get("interval_hours"))
    if n < (most := keep + max(keep, 10)):
        return ""
    return (f"there are {n} copies in the bucket, and uploads by hand stop at {most} because they delete none. Delete some in the "
            f"bucket, or let the automatic upload do it (all but the newest {keep} once they are {keep * hours / 24:.3g} days old)")


_turn = asyncio.Lock()


async def upload(cfg: dict[str, Any] | None = None, by_hand: bool = False, clean_up: bool = False) -> dict[str, Any]:
    """Create an encrypted backup, upload it, delete outdated copies (by hand only with `clean_up`). One at a time: the
    scheduled upload waits for its turn, another one by hand is refused."""
    if by_hand and _turn.locked():
        raise OffsiteError("an off-site backup is being uploaded right now")
    async with _turn:
        if cfg is None:
            with session_scope() as db:
                cfg = get_config(db)
        if not (cfg.get("endpoint") and cfg.get("bucket") and cfg.get("secret_access_key_enc") and cfg.get("passphrase_enc")):
            raise OffsiteError("off-site backup is not configured")
        return await _upload(cfg, by_hand, clean_up or not by_hand)


async def _upload(cfg: dict[str, Any], by_hand: bool, clean_up: bool) -> dict[str, Any]:
    try:
        passphrase = get_vault().decrypt(cfg["passphrase_enc"], "offsite:passphrase")
        if by_hand:
            old = outdated(cfg, keys := await _list(cfg))
            if full := too_many(cfg, len(keys) - (len(old) if clean_up else 0)):
                if not cfg.get("enabled"):  # nothing else makes room: shown on the page until the next upload
                    backup.remember("offsite", {"last_error": full})
                return {"ok": False, "error": full, "outdated": len(old)}
        with await asyncio.to_thread(backup.create_backup, passphrase, bool(cfg.get("include_key"))) as f:
            key = f"{cfg['prefix']}novashield-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}.nsbackup"
            size = f.seek(0, io.SEEK_END)
            await _request(cfg, "PUT", _url(cfg, key), f)
        removed, error = 0, ""
        try:
            for name in outdated(cfg, await _list(cfg)) if clean_up else []:
                await _request(cfg, "DELETE", _url(cfg, name))
                removed += 1
        except (OffsiteError, httpx.HTTPError, ET.ParseError) as exc:  # the backup is there all the same: shown, no failed backup
            error = f"the last backup was uploaded, but outdated copies could not be deleted: {str(exc) or type(exc).__name__}"[:300]
        status = {"last_upload": utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"), "last_key": key, "last_size": size, "last_error": error}
        result = {"ok": True, "key": key, "size": size, "removed": removed}
        if not cfg.get("include_key") and get_settings().key_in_volume and not cfg.get("key_told"):
            from .notify import notify

            notify("backup", "high", "Off-site backups cannot be restored without the vault key",
                   f"They do not contain it, and it exists only in {get_settings().data_dir / 'secret.key'}: when this machine is lost, so is the key. "
                   "Tick 'Include the vault key' (the backups are encrypted with your passphrase) or keep a copy of that file somewhere else.",
                   dedup_key="offsite-key", link_path="/#/settings/backup")
            status["key_told"] = True
    except Exception as exc:  # noqa: BLE001 - also what goes wrong before the upload: no space, no key, a damaged database
        error = "the stored passphrase or key cannot be read - was NOVASHIELD_SECRET_KEY changed?" if isinstance(exc, InvalidTag) else \
            str(exc)[:300] if isinstance(exc, OffsiteError) else f"{type(exc).__name__}: {exc}"[:300]
        status, result = {"last_error": error}, {"ok": False, "error": error}
    if result["ok"] or not by_hand:  # who uploads by hand sees the error
        status.update(backup.outcome(cfg, "Off-site backup", "offsite", result.get("error", "")))
    backup.remember("offsite", status)
    return result


async def test(cfg: dict[str, Any]) -> dict[str, Any]:
    """Write, list and delete a small test object - checks endpoint, bucket, keys and permissions."""
    key = f"{cfg['prefix']}novashield-connection-test.txt"
    try:
        await _list(cfg)
        await _request(cfg, "PUT", _url(cfg, key), b"NovaShield off-site backup test\n")
        await _request(cfg, "DELETE", _url(cfg, key))
    except (OffsiteError, httpx.HTTPError, ET.ParseError) as exc:
        return {"ok": False, "error": str(exc)[:300]}
    return {"ok": True}


def due(cfg: dict[str, Any]) -> bool:
    if not cfg.get("enabled") or 0 <= time.time() - (cfg.get("last_try") or 0) < 1800:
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
