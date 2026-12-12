"""Knowledge API: facts SamiGPT has learned about this environment.

- ``GET    /api/knowledge``          facts (filters: status, about, q), counts, total uses
- ``POST   /api/knowledge``          an analyst adds a fact (approved at once)
- ``PATCH  /api/knowledge/{id}``     edit, approve, reject or retire
- ``DELETE /api/knowledge/{id}``     delete
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field

from ...knowledge import get_knowledge
from .audit_log import record_action

router = APIRouter(tags=["knowledge"])


class FactBody(BaseModel):
    about: str = Field(min_length=1, max_length=40)
    fact: str = Field(min_length=1, max_length=500)


class FactPatch(BaseModel):
    about: Optional[str] = Field(default=None, max_length=40)
    fact: Optional[str] = Field(default=None, max_length=500)
    status: Optional[str] = Field(default=None, max_length=20)


def _user(request: Request) -> str:
    user = getattr(request.state, "user", None) or {}
    return str(user.get("username") or "analyst")


@router.get("/api/knowledge")
async def list_facts(status: Optional[str] = Query(default=None, max_length=80),
                     about: Optional[str] = Query(default=None, max_length=40),
                     q: Optional[str] = Query(default=None, max_length=200)) -> Dict[str, Any]:
    return {"success": True, **get_knowledge().list(status=status, about=about, q=q)}


@router.post("/api/knowledge")
async def add_fact(body: FactBody, request: Request) -> Dict[str, Any]:
    try:
        item = get_knowledge().add(about=body.about, fact=body.fact, actor=_user(request))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    record_action(_user(request), f"added knowledge fact {item['id']}")
    return {"success": True, "fact": item}


@router.patch("/api/knowledge/{fact_id}")
async def update_fact(fact_id: str, body: FactPatch, request: Request) -> Dict[str, Any]:
    try:
        item = get_knowledge().update(fact_id, actor=_user(request), fact=body.fact, about=body.about, status=body.status)
    except KeyError:
        raise HTTPException(status_code=404, detail="No such fact") from None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if body.status:
        record_action(_user(request), f"marked knowledge fact {fact_id} {body.status}")
    return {"success": True, "fact": item}


@router.delete("/api/knowledge/{fact_id}")
async def delete_fact(fact_id: str, request: Request) -> Dict[str, Any]:
    try:
        get_knowledge().delete(fact_id)
    except KeyError:
        raise HTTPException(status_code=404, detail="No such fact") from None
    record_action(_user(request), f"deleted knowledge fact {fact_id}")
    return {"success": True}
