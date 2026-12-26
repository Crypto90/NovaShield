# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reports what the host-side auto-updater (deploy/novashield-autoupdate.sh) did.

The updater runs outside the container - NovaShield never gets the Docker socket. Before it starts a new (or, after
a failed update, the previous) image, and when something keeps it from updating, it writes /data/autoupdate-status.json;
NovaShield reports it once, at its start or within the hour, as a notification and in the audit log."""
from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any

log = logging.getLogger("novashield.autoupdate")
STATUS = "autoupdate-status.json"
REPO = "https://github.com/Crypto90/NovaShield"


def _short(rev: Any) -> str:
    rev = str(rev or "")
    return rev[:7] if re.fullmatch(r"[0-9a-f]{7,40}", rev) else ""


def report(data_dir: Path) -> dict[str, Any] | None:
    """Notify the last auto-update once. Returns what was reported (None: nothing new)."""
    path = Path(data_dir) / STATUS
    try:
        d = json.loads(path.read_text(encoding="utf-8", errors="replace")[:20000], strict=False)
    except (OSError, ValueError):
        return None
    if not isinstance(d, dict) or d.get("reported") or d.get("result") not in ("updated", "rolled_back", "refused"):
        return None
    from .audit import audit
    from .db import session_scope
    from .notify import notify

    old, new = _short(d.get("from")), _short(d.get("to"))
    detail = re.sub(r"[\x00-\x1f]", " ", str(d.get("detail") or ""))[:400]
    changes = f"\nChanges: {REPO}/compare/{old}...{new}" if old and new else (f"\nCommit: {REPO}/commit/{new}" if new else "")
    if d["result"] == "updated":
        notify("update", "low", f"NovaShield updated automatically{' to ' + new if new else ''}",
               f"The data was backed up before the switch and the previous version kept for a rollback.{changes}",
               dedup_key=f"autoupdate:{d.get('to_image', new)}", link_path="/#/settings")
    elif d["result"] == "refused":
        notify("update", "high", f"NovaShield was not updated automatically{' to ' + new if new else ''}",
               f"{detail}\nThe running version stays. If this does not go away by itself, look at the updater's log.{changes}",
               dedup_key=f"autoupdate-refused:{d.get('to_image', new)}", link_path="/#/settings")
    else:
        notify("update", "high", f"Automatic NovaShield update{' to ' + new if new else ''} failed - rolled back",
               f"{detail}\nThe previous version runs again; this image will not be tried again - the next published one "
               f"will.{changes}", dedup_key=f"autoupdate-failed:{d.get('to_image', new)}", link_path="/#/settings")
    with session_scope() as db:
        audit(db, "auto-update", f"system.autoupdate.{d['result']}", new or str(d.get("to_image", ""))[:80],
              f"{old or d.get('from_image', '')} -> {new or d.get('to_image', '')} at {d.get('at', '')}: {detail}"[:1000])
    d["reported"] = True
    try:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(d), encoding="utf-8")
        tmp.replace(path)
    except OSError as exc:  # (a full disk) without the file it is not reported again either
        log.warning("could not mark the auto-update status as reported: %s", exc)
        path.unlink(missing_ok=True)
    return d
