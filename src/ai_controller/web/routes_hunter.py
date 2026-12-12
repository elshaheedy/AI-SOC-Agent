"""Hunter API: saved conversations with the investigation assistant.

- ``GET    /api/hunter/conversations``              list (newest first; ``case_id``, ``archived`` filters)
- ``POST   /api/hunter/conversations``              start one (optionally linked to a case)
- ``GET    /api/hunter/conversations/{id}``         messages with timestamps; poll while a reply is pending
- ``POST   /api/hunter/conversations/{id}/messages`` send a message; Hunter's reply starts as pending
- ``PATCH  /api/hunter/conversations/{id}``         rename, archive, link to a case
- ``DELETE /api/hunter/conversations/{id}``         delete
"""

from __future__ import annotations

import re
from typing import Any, Dict, Optional

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field

from ...hunter import get_hunter
from ...hunter.service import ReplyInProgress
from ...hunter.store import ConversationNotFound

router = APIRouter(tags=["hunter"])
_CASE = re.compile(r"^CASE-\d{4,}$")


class NewConversation(BaseModel):
    title: Optional[str] = Field(default=None, max_length=120)
    case_id: Optional[str] = Field(default=None, max_length=20)


class NewMessage(BaseModel):
    text: str = Field(min_length=1, max_length=8000)


class ConversationPatch(BaseModel):
    title: Optional[str] = Field(default=None, max_length=120)
    archived: Optional[bool] = None
    case_id: Optional[str] = Field(default=None, max_length=20)


def _user(request: Request) -> str:
    user = getattr(request.state, "user", None) or {}
    return str(user.get("username") or "analyst")


def _case_id(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    value = value.strip().upper()
    if not _CASE.match(value):
        raise HTTPException(status_code=400, detail="case_id must look like CASE-0412")
    from ...cases.store import CaseNotFound, get_store

    try:
        get_store().get(value)
    except CaseNotFound:
        raise HTTPException(status_code=404, detail=f"No case {value}") from None
    return value


def _owned(conv_id: str, request: Request) -> Dict[str, Any]:
    try:
        conv = get_hunter().store.get(conv_id)
    except ConversationNotFound:
        raise HTTPException(status_code=404, detail="No such conversation") from None
    if conv.get("owner") != _user(request):
        raise HTTPException(status_code=404, detail="No such conversation")
    return conv


@router.get("/api/hunter/conversations")
async def list_conversations(request: Request, case_id: Optional[str] = Query(default=None, max_length=20),
                             archived: bool = False) -> Dict[str, Any]:
    rows = get_hunter().store.list(owner=_user(request), case_id=case_id, include_archived=archived)
    return {"success": True, "conversations": rows}


@router.post("/api/hunter/conversations")
async def create_conversation(body: NewConversation, request: Request) -> Dict[str, Any]:
    conv = get_hunter().store.create(owner=_user(request), title=body.title, case_id=_case_id(body.case_id))
    return {"success": True, "conversation": conv}


@router.get("/api/hunter/conversations/{conv_id}")
async def get_conversation(conv_id: str, request: Request) -> Dict[str, Any]:
    conv = _owned(conv_id, request)
    return {"success": True, "conversation": conv, "busy": get_hunter().is_busy(conv_id)}


@router.post("/api/hunter/conversations/{conv_id}/messages")
async def send_message(conv_id: str, body: NewMessage, request: Request) -> Dict[str, Any]:
    _owned(conv_id, request)
    try:
        conv = await get_hunter().send(conv_id, body.text, author=_user(request))
    except ReplyInProgress as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"success": True, "conversation": conv}


@router.patch("/api/hunter/conversations/{conv_id}")
async def update_conversation(conv_id: str, body: ConversationPatch, request: Request) -> Dict[str, Any]:
    _owned(conv_id, request)
    case_id = _case_id(body.case_id) if body.case_id else ("" if body.case_id == "" else None)
    conv = get_hunter().store.update(conv_id, title=body.title, archived=body.archived, case_id=case_id)
    return {"success": True, "conversation": conv}


@router.delete("/api/hunter/conversations/{conv_id}")
async def delete_conversation(conv_id: str, request: Request) -> Dict[str, Any]:
    _owned(conv_id, request)
    if get_hunter().is_busy(conv_id):
        raise HTTPException(status_code=409, detail="Wait for Hunter to finish answering")
    get_hunter().store.delete(conv_id)
    return {"success": True}
