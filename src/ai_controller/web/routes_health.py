"""Liveness, readiness, Prometheus metrics, connector health and dead letters.

- ``GET /healthz``   liveness: the process answers (no auth, no details)
- ``GET /readyz``    readiness: setup finished, config readable, data dir writable (503 otherwise)
- ``GET /metrics``   Prometheus text; bearer ``SAMIGPT_METRICS_TOKEN`` or a signed-in session
- ``GET /api/health``  heartbeats, circuit breakers, unresolved secret refs, MCP connectors
- ``POST /api/health/heartbeat``  run the heartbeats now
- ``GET /api/dead-letters`` and ``POST /api/dead-letters/{id}/retry|discard``
"""

from __future__ import annotations

import asyncio
import hmac
import os
import tempfile
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse

from ...core.logging import get_logger

logger = get_logger("sami.web.health")

router = APIRouter(tags=["health"])


@router.get("/healthz")
async def healthz():
    return {"status": "ok"}


def _readiness() -> dict:
    checks = {}
    try:
        from .auth import setup_required

        checks["setup_complete"] = not setup_required()
    except Exception:
        checks["setup_complete"] = False
    try:
        from ...core.config_storage import load_raw_config

        checks["config_readable"] = isinstance(load_raw_config(), dict)
    except Exception:
        checks["config_readable"] = False
    data_dir = Path(os.environ.get("SAMIGPT_DATA_DIR", "data"))
    try:
        data_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=data_dir, prefix=".ready-", delete=True):
            pass
        checks["data_writable"] = True
    except OSError:
        checks["data_writable"] = False
    return checks


@router.get("/readyz")
async def readyz():
    checks = await asyncio.to_thread(_readiness)
    ready = all(checks.values())
    return JSONResponse(status_code=200 if ready else 503, content={"status": "ready" if ready else "not_ready",
                                                                     "checks": checks})


@router.get("/metrics")
async def metrics(request: Request):
    token = os.environ.get("SAMIGPT_METRICS_TOKEN", "")
    header = request.headers.get("authorization", "")
    signed_in = getattr(request.state, "user", None) is not None
    by_token = bool(token) and header.lower().startswith("bearer ") and hmac.compare_digest(header[7:].strip(), token)
    if not (signed_in or by_token):
        return JSONResponse(status_code=401, content={"success": False, "detail": "Authentication required"})
    from ...core.metrics import REGISTRY

    text = await asyncio.to_thread(REGISTRY.render)
    return PlainTextResponse(text, media_type="text/plain; version=0.0.4; charset=utf-8")


@router.get("/api/health")
async def health_overview():
    from ...core.dead_letters import get_store
    from ...core.heartbeat import get_monitor
    from ...core.resilience import breaker_snapshots
    from ...core.secret_refs import unresolved_refs

    monitor = get_monitor()
    try:
        from ...mcp.upstream.broker import get_broker

        upstream = get_broker().status()
    except Exception as exc:
        upstream = {"error": str(exc)}
    return {
        "success": True,
        "heartbeat_interval_seconds": monitor.interval,
        "heartbeats": monitor.results(),
        "circuit_breakers": breaker_snapshots(),
        "unresolved_secret_refs": sorted(unresolved_refs()),
        "upstream_mcp": upstream,
        "dead_letters": get_store().counts(),
    }


@router.post("/api/health/heartbeat")
async def run_heartbeat():
    from ...core.heartbeat import get_monitor

    results = await asyncio.to_thread(get_monitor().run_once)
    return {"success": True, "heartbeats": results}


@router.get("/api/dead-letters")
async def list_dead_letters(status: str = "open"):
    from ...core.dead_letters import get_store

    store = get_store()
    return {"success": True, "letters": store.list(None if status == "all" else status), "counts": store.counts()}


def _actor(request: Request) -> str:
    user = getattr(request.state, "user", None) or {}
    return str(user.get("username") or "analyst") if isinstance(user, dict) else "analyst"


@router.post("/api/dead-letters/{letter_id}/retry")
async def retry_dead_letter(letter_id: str, request: Request):
    from ...core.dead_letters import get_store

    try:
        result = await asyncio.to_thread(get_store().retry, letter_id, _actor(request))
    except KeyError:
        raise HTTPException(status_code=404, detail="No such dead letter") from None
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    return result


@router.post("/api/dead-letters/{letter_id}/discard")
async def discard_dead_letter(letter_id: str, request: Request):
    from ...core.dead_letters import get_store

    try:
        letter = get_store().discard(letter_id, _actor(request))
    except KeyError:
        raise HTTPException(status_code=404, detail="No such dead letter") from None
    return {"success": True, "letter": letter}
