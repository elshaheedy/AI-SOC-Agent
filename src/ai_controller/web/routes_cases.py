"""Cases API: the alert queue, case pages, analyst verdicts and answers.

- ``GET  /api/cases``                         queue rows with status and verdict (filters: status, verdict, source, q)
- ``GET  /api/cases/stats``                   counts by status and verdict, analyst agreement
- ``GET  /api/cases/questions``               open agent questions across cases
- ``GET  /api/cases/{id}``                    the full case: alert, sessions, evidence, timeline, notes
- ``POST /api/cases/ingest``                  open a case from a raw alert (normalized first)
- ``POST /api/cases/{id}/verdict``            analyst confirms or overrides (completes the case)
- ``POST /api/cases/{id}/questions/{qid}``    analyst answers an agent question (re-queues the case)
- ``POST /api/cases/{id}/notes``              analyst note
- ``POST /api/cases/{id}/investigate``        queue the case again (after Error, or to re-check)
- ``GET  /api/cases/intake``                  which connectors feed the queue, last pull result
- ``POST /api/cases/intake/pull``             pull new alerts now
- ``GET  /api/response-mode``                 verdict-only or approval mode

Everything here writes only SamiGPT's own case records. The UI renders case
text with ``textContent``: alert fields can be attacker-controlled.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field

from ...cases.store import CaseNotFound, get_store
from ...core.logging import get_logger
from ...core.response_policy import describe as describe_response_mode
from .audit_log import record_action

logger = get_logger("sami.web.cases")

router = APIRouter(tags=["cases"])

MAX_ALERT_BYTES = 512 * 1024


class IngestBody(BaseModel):
    source: str = Field(min_length=1, max_length=60)
    alert: Dict[str, Any]
    mapping_id: Optional[str] = Field(default=None, max_length=120)
    connector_id: Optional[str] = Field(default=None, max_length=120)


class VerdictBody(BaseModel):
    verdict: str = Field(min_length=1, max_length=40)
    comment: Optional[str] = Field(default=None, max_length=2000)


class AnswerBody(BaseModel):
    answer: str = Field(min_length=1, max_length=2000)


class NoteBody(BaseModel):
    text: str = Field(min_length=1, max_length=8000)


def _user(request: Request) -> str:
    user = getattr(request.state, "user", None) or {}
    return str(user.get("username") or "analyst")


def _case_or_404(case_id: str) -> Dict[str, Any]:
    try:
        return get_store().get(case_id)
    except CaseNotFound:
        raise HTTPException(status_code=404, detail=f"No case {case_id}") from None


def _poke() -> None:
    from ...cases.runner import get_investigator

    get_investigator().poke()


@router.get("/api/response-mode")
async def response_mode() -> Dict[str, Any]:
    return {"success": True, **describe_response_mode()}


@router.get("/api/cases")
async def list_cases(
    status: Optional[str] = Query(default=None, max_length=200),
    verdict: Optional[str] = Query(default=None, max_length=200),
    source: Optional[str] = Query(default=None, max_length=60),
    q: Optional[str] = Query(default=None, max_length=200),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> Dict[str, Any]:
    from ...cases.runner import get_investigator

    data = get_store().list(status=status, verdict=verdict, source=source, q=q, limit=limit, offset=offset)
    return {"success": True, "running": get_investigator().running, **data}


@router.get("/api/cases/stats")
async def case_stats() -> Dict[str, Any]:
    return {"success": True, **get_store().stats(), "response_mode": describe_response_mode()["mode"]}


@router.get("/api/cases/questions")
async def open_questions() -> Dict[str, Any]:
    return {"success": True, "questions": get_store().open_questions()}


@router.get("/api/cases/intake")
async def intake_status() -> Dict[str, Any]:
    from ...cases.intake import get_intake, intake_connectors, intake_settings

    return {"success": True, "settings": intake_settings(),
            "connectors": [c.get("id") for c in intake_connectors()], "last_run": get_intake().last_run}


@router.post("/api/cases/intake/pull")
async def intake_pull(request: Request) -> Dict[str, Any]:
    import asyncio

    from ...cases.intake import get_intake

    report = await asyncio.to_thread(get_intake().pull)
    record_action(_user(request), "pulled new alerts into the queue")
    return {"success": True, "report": report}


@router.get("/api/cases/{case_id}")
async def get_case(case_id: str) -> Dict[str, Any]:
    return {"success": True, "case": _case_or_404(case_id)}


@router.post("/api/cases/ingest")
async def ingest(body: IngestBody, request: Request) -> Dict[str, Any]:
    import json

    if len(json.dumps(body.alert, default=str)) > MAX_ALERT_BYTES:
        raise HTTPException(status_code=413, detail="The alert is larger than 512 KB")
    from ...normalize import normalize_alert

    try:
        normalized = normalize_alert(body.alert, body.mapping_id)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Could not read the alert: {exc}") from exc
    case, created = get_store().create_from_alert(
        normalized.to_dict(include_raw=True), source=body.source.strip().lower(),
        connector_id=body.connector_id, actor=_user(request),
    )
    if created:
        record_action(_user(request), f"opened {case['id']} from a {body.source} alert")
        _poke()
    return {"success": True, "created": created, "case": case}


@router.post("/api/cases/{case_id}/verdict")
async def set_verdict(case_id: str, body: VerdictBody, request: Request) -> Dict[str, Any]:
    _case_or_404(case_id)
    try:
        case = get_store().analyst_verdict(case_id, verdict=body.verdict, comment=body.comment, actor=_user(request))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    record_action(_user(request), f"{case['analyst_verdict']['action']} {case_id} as {case['analyst_verdict']['display']}")
    _after_analyst_verdict(case)
    return {"success": True, "case": get_store().get(case_id)}


def _after_analyst_verdict(case: Dict[str, Any]) -> None:
    """Write the final verdict back to integrations (ServiceNow, Defender) when configured."""
    try:
        from ...cases.integrations import on_analyst_verdict

        on_analyst_verdict(case)
    except ImportError:
        return
    except Exception:
        logger.exception("Write-back after analyst verdict failed for %s", case.get("id"))


@router.post("/api/cases/{case_id}/questions/{question_id}")
async def answer(case_id: str, question_id: str, body: AnswerBody, request: Request) -> Dict[str, Any]:
    _case_or_404(case_id)
    try:
        case = get_store().answer_question(case_id, question_id, answer=body.answer, actor=_user(request))
    except KeyError:
        raise HTTPException(status_code=404, detail="No such question on this case") from None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    record_action(_user(request), f"answered the agent's question on {case_id}")
    if case["status"] == "queued":
        _poke()
    return {"success": True, "case": case}


@router.post("/api/cases/{case_id}/notes")
async def add_note(case_id: str, body: NoteBody, request: Request) -> Dict[str, Any]:
    _case_or_404(case_id)
    try:
        note = get_store().add_note(case_id, body.text, author=_user(request))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"success": True, "note": note}


@router.post("/api/cases/{case_id}/investigate")
async def reinvestigate(case_id: str, request: Request) -> Dict[str, Any]:
    _case_or_404(case_id)
    try:
        case = get_store().retry(case_id, actor=_user(request))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    record_action(_user(request), f"queued {case_id} for another investigation")
    _poke()
    return {"success": True, "case": case}
