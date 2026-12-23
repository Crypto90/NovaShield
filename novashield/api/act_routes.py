# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Action links from notifications. GET only describes; POST executes (once)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from .. import actions
from ..auth import current_principal
from ..db import DbRoute, get_db

router = APIRouter(prefix="/api", route_class=DbRoute)


def _principal(request: Request, db: Session):
    try:
        return current_principal(request, db)
    except HTTPException:
        return None


@router.get("/act/{token}")
def act_info(token: str, request: Request, db: Session = Depends(get_db)):
    a = actions.find(db, token)
    if a is None:
        raise HTTPException(404, "unknown or invalid link")
    p = _principal(request, db)
    return {**actions.describe(a, db), "signed_in_as": p.username if p else None, "role": p.role if p else None}


@router.post("/act/{token}")
async def act_run(token: str, request: Request, db: Session = Depends(get_db)):
    p = _principal(request, db)
    db.close()
    actor = f"{p.username} (notification)" if p else "notification link"
    try:
        result = await actions.run(token, actor, p.role if p else None)
    except actions.ActionError as exc:
        raise HTTPException(409, str(exc)) from exc
    return {"ok": not result.startswith(("failed", "refused")), "result": result}
