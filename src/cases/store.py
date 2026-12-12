"""Case store: one JSON file per case, written atomically, cached in memory.

Files live in ``data/cases/`` (``SAMIGPT_CASES_DIR`` to override) with mode
0600. Every change also appends a timeline entry, so the case page can show
what happened and who did it. Text that came from alerts or the model is
stored as data and clipped; the UI renders it with ``textContent`` only.
"""

from __future__ import annotations

import json
import os
import re
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from ..core.fsutil import atomic_write_json
from ..core.logging import get_logger
from .model import (
    AGENT,
    ANALYST,
    STATUSES,
    STATUS_LABELS,
    VERDICT_LABELS,
    VERDICTS,
    check_transition,
    clean_list,
    clip,
    effective_verdict,
    parse_confidence,
    parse_verdict,
)

logger = get_logger("sami.cases")

MAX_SESSIONS = 50
MAX_TRACE_STEPS = 400
MAX_TRACE_TEXT = 4000
MAX_EVIDENCE = 500
MAX_TIMELINE = 1000
MAX_NOTES = 500
_ID_RE = re.compile(r"^CASE-\d{4,}$")

Listener = Callable[[str, Dict[str, Any]], None]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _short_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


def _default_dir() -> Path:
    explicit = os.environ.get("SAMIGPT_CASES_DIR")
    if explicit:
        return Path(explicit)
    return Path(os.environ.get("SAMIGPT_DATA_DIR", "data")) / "cases"


class CaseNotFound(KeyError):
    pass


class CaseStore:
    def __init__(self, directory: Optional[Path] = None) -> None:
        self.dir = Path(directory) if directory else _default_dir()
        self._lock = threading.RLock()
        self._cases: Dict[str, Dict[str, Any]] = {}
        self._by_alert: Dict[str, str] = {}
        self._listeners: List[Listener] = []
        self._next = 1
        self._load()

    # ------------------------------------------------------------------ io
    def _load(self) -> None:
        if not self.dir.is_dir():
            return
        highest = 0
        for path in sorted(self.dir.glob("CASE-*.json")):
            try:
                case = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                logger.error("Case file %s unreadable: %s", path, exc)
                continue
            if not isinstance(case, dict) or not _ID_RE.match(str(case.get("id", ""))):
                continue
            self._cases[case["id"]] = case
            if case.get("alert_key"):
                self._by_alert[case["alert_key"]] = case["id"]
            highest = max(highest, int(case["id"].split("-")[1]))
        self._next = highest + 1

    def _save(self, case: Dict[str, Any]) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        atomic_write_json(self.dir / f"{case['id']}.json", case, mode=0o600)

    def subscribe(self, listener: Listener) -> Callable[[], None]:
        with self._lock:
            self._listeners.append(listener)

        def unsubscribe() -> None:
            with self._lock:
                if listener in self._listeners:
                    self._listeners.remove(listener)

        return unsubscribe

    def _commit(self, case: Dict[str, Any], event: str) -> Dict[str, Any]:
        case["updated_at"] = _now()
        self._save(case)
        for listener in list(self._listeners):
            try:
                listener(event, summarize(case))
            except Exception:  # a broken listener never blocks a write
                logger.exception("Case listener failed")
        return json.loads(json.dumps(case))

    def _get(self, case_id: str) -> Dict[str, Any]:
        case = self._cases.get(case_id)
        if case is None:
            raise CaseNotFound(case_id)
        return case

    @staticmethod
    def _timeline(case: Dict[str, Any], kind: str, text: str, actor: str, **extra: Any) -> None:
        entry = {"id": _short_id("tl"), "at": extra.pop("at", None) or _now(), "kind": kind,
                 "text": clip(text, 1000), "actor": actor}
        entry.update({k: v for k, v in extra.items() if v is not None})
        timeline = case.setdefault("timeline", [])
        timeline.append(entry)
        if len(timeline) > MAX_TIMELINE:
            del timeline[: len(timeline) - MAX_TIMELINE]

    # --------------------------------------------------------------- create
    def create_from_alert(
        self,
        alert: Dict[str, Any],
        *,
        source: str,
        connector_id: Optional[str] = None,
        actor: str = "intake",
    ) -> Tuple[Dict[str, Any], bool]:
        """Open a queued case for a normalized alert, or return the existing one.

        Returns ``(case, created)``. The same ``source`` + alert id never opens
        two cases.
        """
        alert_id = str(alert.get("id") or "").strip()
        if not alert_id:
            raise ValueError("The alert has no id")
        key = f"{source}:{alert_id}"
        with self._lock:
            existing = self._by_alert.get(key)
            if existing and existing in self._cases:
                return json.loads(json.dumps(self._cases[existing])), False
            case_id = f"CASE-{self._next:04d}"
            self._next += 1
            now = _now()
            entities = [e for e in (alert.get("entities") or []) if isinstance(e, dict)][:50]
            case = {
                "id": case_id,
                "alert_key": key,
                "alert_id": alert_id,
                "source": source,
                "connector_id": connector_id,
                "title": clip(alert.get("title") or "Untitled alert", 300),
                "severity": str(alert.get("severity") or "unknown"),
                "severity_id": alert.get("severity_id"),
                "alert_time": alert.get("time"),
                "rule": alert.get("rule"),
                "mitre": alert.get("mitre") or [],
                "entities": entities,
                "alert": alert,
                "status": "queued",
                "status_detail": "Waiting for the agent",
                "attempts": 0,
                "error": None,
                "verdict": None,
                "analyst_verdict": None,
                "sessions": [],
                "evidence": [],
                "timeline": [],
                "notes": [],
                "questions": [],
                "external": {},
                "created_at": now,
                "updated_at": now,
            }
            self._timeline(case, "created", f"Alert received from {source}", actor, at=now)
            self._cases[case_id] = case
            self._by_alert[key] = case_id
            return self._commit(case, "created"), True

    # ----------------------------------------------------------------- read
    def get(self, case_id: str) -> Dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self._get(case_id)))

    def find_by_alert(self, source: str, alert_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            case_id = self._by_alert.get(f"{source}:{alert_id}")
            return self.get(case_id) if case_id else None

    def list(
        self,
        *,
        status: Optional[str] = None,
        verdict: Optional[str] = None,
        source: Optional[str] = None,
        q: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> Dict[str, Any]:
        with self._lock:
            cases = list(self._cases.values())
        rows = [summarize(c) for c in cases]
        counts = {s: 0 for s in STATUSES}
        for row in rows:
            counts[row["status"]] = counts.get(row["status"], 0) + 1
        if status:
            wanted = set(status.split(","))
            rows = [r for r in rows if r["status"] in wanted]
        if verdict:
            wanted = set(verdict.split(","))
            rows = [r for r in rows if (r["verdict"] or {}).get("label") in wanted]
        if source:
            rows = [r for r in rows if r["source"] == source]
        if q:
            needle = q.lower()
            rows = [r for r in rows if needle in _search_text(r)]
        rows.sort(key=lambda r: r["updated_at"], reverse=True)
        total = len(rows)
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))
        return {"cases": rows[offset: offset + limit], "total": total, "counts": counts}

    def queued_ids(self) -> List[str]:
        with self._lock:
            queued = [c for c in self._cases.values() if c["status"] == "queued"]
        queued.sort(key=lambda c: (-(c.get("severity_id") or 0), c["created_at"]))
        return [c["id"] for c in queued]

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            cases = list(self._cases.values())
        counts = {s: 0 for s in STATUSES}
        verdicts = {v: 0 for v in VERDICTS}
        agreed = overridden = 0
        for case in cases:
            counts[case["status"]] = counts.get(case["status"], 0) + 1
            final = effective_verdict(case)
            if final:
                verdicts[final["label"]] = verdicts.get(final["label"], 0) + 1
            if case.get("analyst_verdict") and case.get("verdict"):
                if case["analyst_verdict"]["label"] == case["verdict"]["label"]:
                    agreed += 1
                else:
                    overridden += 1
        reviewed = agreed + overridden
        return {
            "total": len(cases),
            "counts": counts,
            "verdicts": verdicts,
            "analyst_agreement": round(agreed / reviewed, 2) if reviewed else None,
            "reviewed": reviewed,
        }

    # --------------------------------------------------------------- status
    def set_status(
        self,
        case_id: str,
        status: str,
        *,
        detail: Optional[str] = None,
        error: Optional[str] = None,
        actor: str = AGENT,
    ) -> Dict[str, Any]:
        with self._lock:
            case = self._get(case_id)
            check_transition(case["status"], status)
            changed = case["status"] != status
            case["status"] = status
            if detail is not None:
                case["status_detail"] = clip(detail, 300)
            if status == "error":
                case["error"] = clip(error or "Investigation failed", 2000)
            elif status in ("queued", "investigating", "completed"):
                case["error"] = None
            if changed:
                text = f"Status: {STATUS_LABELS[status]}"
                if status == "error" and error:
                    text += f" ({clip(error, 200)})"
                self._timeline(case, "status", text, actor, status=status)
            return self._commit(case, "status")

    def set_detail(self, case_id: str, detail: str) -> None:
        """Update the one-line 'what the agent is doing' text without a timeline entry."""
        with self._lock:
            case = self._get(case_id)
            case["status_detail"] = clip(detail, 300)
            self._commit(case, "detail")

    def retry(self, case_id: str, actor: str = ANALYST) -> Dict[str, Any]:
        with self._lock:
            case = self._get(case_id)
            if case["status"] not in ("error", "completed", "waiting_on_analyst"):
                raise ValueError("Only cases in Error, Completed or Waiting can be re-investigated")
            return self.set_status(case_id, "queued", detail="Queued again", actor=actor)

    # ------------------------------------------------------------- sessions
    def start_session(self, case_id: str, *, trigger: str = "auto", actor: str = AGENT) -> Dict[str, Any]:
        with self._lock:
            case = self._get(case_id)
            session = {
                "id": f"S-{len(case.get('sessions', [])) + 1}",
                "started_at": _now(),
                "ended_at": None,
                "status": "running",
                "trigger": trigger,
                "actor": actor,
                "summary": None,
                "error": None,
                "tool_calls": 0,
                "tokens": None,
                "cost_usd": None,
                "model": None,
                "trace": [],
            }
            sessions = case.setdefault("sessions", [])
            sessions.append(session)
            if len(sessions) > MAX_SESSIONS:
                del sessions[: len(sessions) - MAX_SESSIONS]
            case["attempts"] = int(case.get("attempts") or 0) + 1
            self._timeline(case, "session", f"Agent session {session['id']} started", actor, session_id=session["id"])
            self._commit(case, "session")
            return dict(session)

    def update_trace(self, case_id: str, session_id: str, trace: Iterable[Dict[str, Any]]) -> None:
        """Replace a running session's trace (thoughts and tool calls), clipped."""
        steps = []
        for step in list(trace)[-MAX_TRACE_STEPS:]:
            if not isinstance(step, dict):
                continue
            item = {}
            for key, value in step.items():
                if isinstance(value, (str, int, float, bool)) or value is None:
                    item[key] = clip(value, MAX_TRACE_TEXT) if isinstance(value, str) else value
                else:
                    item[key] = clip(json.dumps(value, default=str), MAX_TRACE_TEXT)
            steps.append(item)
        with self._lock:
            case = self._get(case_id)
            session = _find(case.get("sessions", []), session_id)
            if session is None:
                return
            session["trace"] = steps
            session["tool_calls"] = sum(1 for s in steps if s.get("kind") in ("tool", "tool_call"))
            last_tool = next((s for s in reversed(steps) if s.get("kind") in ("tool", "tool_call")), None)
            if last_tool and case["status"] == "investigating":
                case["status_detail"] = clip(f"Running {last_tool.get('name') or 'a tool'}", 300)
            self._commit(case, "trace")

    def finish_session(
        self,
        case_id: str,
        session_id: str,
        *,
        status: str,
        summary: Optional[str] = None,
        error: Optional[str] = None,
        usage: Optional[Dict[str, Any]] = None,
        model: Optional[str] = None,
        tool_calls: Optional[int] = None,
    ) -> Dict[str, Any]:
        if status not in ("completed", "failed", "stopped", "waiting"):
            raise ValueError(f"Unknown session status {status!r}")
        with self._lock:
            case = self._get(case_id)
            session = _find(case.get("sessions", []), session_id)
            if session is None:
                raise KeyError(session_id)
            session.update(status=status, ended_at=_now(), summary=clip(summary, 4000) if summary else None,
                           error=clip(error, 2000) if error else None, model=model)
            if tool_calls is not None:
                session["tool_calls"] = int(tool_calls)
            if usage:
                session["tokens"] = {
                    k: usage.get(k) for k in ("prompt_tokens", "completion_tokens", "total_tokens") if usage.get(k) is not None
                } or None
                session["cost_usd"] = usage.get("cost_usd")
            label = {"completed": "finished", "failed": "failed", "stopped": "was stopped", "waiting": "is waiting on the analyst"}[status]
            self._timeline(case, "session", f"Agent session {session_id} {label}", AGENT, session_id=session_id)
            return self._commit(case, "session")

    # ------------------------------------------------------------- evidence
    def add_evidence(
        self,
        case_id: str,
        *,
        kind: str,
        title: str,
        value: Any = None,
        source: Optional[str] = None,
        session_id: Optional[str] = None,
        actor: str = AGENT,
        verdict_relevance: Optional[str] = None,
    ) -> Dict[str, Any]:
        kind = clip(kind or "note", 40).strip().lower()
        title = clip(title, 300).strip()
        if not title:
            raise ValueError("Evidence needs a title")
        if isinstance(value, (dict, list)):
            value = json.dumps(value, default=str)
        value_text = clip(value, 8000) if value is not None else None
        with self._lock:
            case = self._get(case_id)
            evidence = case.setdefault("evidence", [])
            for item in evidence:
                if item["kind"] == kind and item["title"] == title and item.get("value") == value_text:
                    return dict(item)
            if len(evidence) >= MAX_EVIDENCE:
                raise ValueError("This case already has the maximum number of evidence items")
            item = {
                "id": f"E-{len(evidence) + 1}",
                "kind": kind,
                "title": title,
                "value": value_text,
                "source": clip(source, 120) if source else None,
                "session_id": session_id,
                "added_by": actor,
                "relevance": verdict_relevance if verdict_relevance in ("supports", "refutes", "context") else None,
                "at": _now(),
            }
            evidence.append(item)
            self._timeline(case, "evidence", f"Evidence added: {title}", actor, evidence_id=item["id"], session_id=session_id)
            self._commit(case, "evidence")
            return dict(item)

    def add_note(self, case_id: str, text: str, *, author: str) -> Dict[str, Any]:
        text = clip(text, 8000).strip()
        if not text:
            raise ValueError("A note cannot be empty")
        with self._lock:
            case = self._get(case_id)
            notes = case.setdefault("notes", [])
            if len(notes) >= MAX_NOTES:
                raise ValueError("This case already has the maximum number of notes")
            note = {"id": _short_id("note"), "at": _now(), "author": clip(author, 120), "text": text}
            notes.append(note)
            self._timeline(case, "note", "Note added", author)
            self._commit(case, "note")
            return dict(note)

    # -------------------------------------------------------------- verdict
    def submit_verdict(
        self,
        case_id: str,
        *,
        verdict: Any,
        confidence: Any = None,
        summary: Optional[str] = None,
        reasons: Any = None,
        recommended_actions: Any = None,
        session_id: Optional[str] = None,
        actor: str = AGENT,
    ) -> Dict[str, Any]:
        """Record the agent's verdict. Recommendations are text for the team; nothing runs."""
        label = parse_verdict(verdict)
        record = {
            "label": label,
            "display": VERDICT_LABELS[label],
            "confidence": parse_confidence(confidence),
            "summary": clip(summary, 4000) if summary else None,
            "reasons": clean_list(reasons),
            "recommended_actions": clean_list(recommended_actions),
            "session_id": session_id,
            "by": actor,
            "at": _now(),
        }
        with self._lock:
            case = self._get(case_id)
            case["verdict"] = record
            conf = f" ({int(record['confidence'] * 100)}%)" if record["confidence"] is not None else ""
            self._timeline(case, "verdict", f"Agent verdict: {record['display']}{conf}", actor, session_id=session_id)
            return self._commit(case, "verdict")

    def analyst_verdict(
        self,
        case_id: str,
        *,
        verdict: Any,
        actor: str,
        comment: Optional[str] = None,
    ) -> Dict[str, Any]:
        """An analyst confirms or overrides the verdict. The case is completed."""
        label = parse_verdict(verdict)
        if label == "needs_review":
            raise ValueError("Pick True positive, False positive or Benign true positive")
        with self._lock:
            case = self._get(case_id)
            agent = case.get("verdict") or {}
            action = "confirmed" if agent.get("label") == label else ("overrode" if agent else "set")
            case["analyst_verdict"] = {
                "label": label,
                "display": VERDICT_LABELS[label],
                "comment": clip(comment, 2000) if comment else None,
                "action": action,
                "by": clip(actor, 120),
                "at": _now(),
            }
            text = f"Analyst {action} the verdict: {VERDICT_LABELS[label]}"
            self._timeline(case, "verdict", text, actor)
            for question in case.get("questions", []):
                if question["status"] == "open":
                    question.update(status="closed", answered_at=_now(), answered_by=actor, answer=None)
            if case["status"] != "completed":
                check_transition(case["status"], "completed")
                case["status"] = "completed"
                case["status_detail"] = "Closed by analyst"
                case["error"] = None
                self._timeline(case, "status", "Status: Completed", actor, status="completed")
            return self._commit(case, "verdict")

    # ------------------------------------------------------------ questions
    def ask_analyst(
        self,
        case_id: str,
        *,
        question: str,
        options: Any = None,
        session_id: Optional[str] = None,
        actor: str = AGENT,
    ) -> Dict[str, Any]:
        question = clip(question, 1000).strip()
        if not question:
            raise ValueError("The question is empty")
        with self._lock:
            case = self._get(case_id)
            item = {
                "id": _short_id("q"),
                "at": _now(),
                "question": question,
                "options": clean_list(options, limit=6, item_chars=80),
                "session_id": session_id,
                "asked_by": actor,
                "status": "open",
                "answer": None,
                "answered_by": None,
                "answered_at": None,
            }
            case.setdefault("questions", []).append(item)
            self._timeline(case, "question", f"Agent asked: {question}", actor, session_id=session_id)
            self._commit(case, "question")
            return dict(item)

    def answer_question(self, case_id: str, question_id: str, *, answer: str, actor: str) -> Dict[str, Any]:
        """Record the analyst's answer. When no questions remain open the case is queued again."""
        answer = clip(answer, 2000).strip()
        if not answer:
            raise ValueError("The answer is empty")
        with self._lock:
            case = self._get(case_id)
            item = _find(case.get("questions", []), question_id)
            if item is None:
                raise KeyError(question_id)
            if item["status"] != "open":
                raise ValueError("This question was already answered")
            item.update(status="answered", answer=answer, answered_by=clip(actor, 120), answered_at=_now())
            self._timeline(case, "answer", f"Analyst answered: {answer}", actor)
            still_open = any(q["status"] == "open" for q in case["questions"])
            if not still_open and case["status"] == "waiting_on_analyst":
                case["status"] = "queued"
                case["status_detail"] = "Analyst answered; the agent will continue"
                self._timeline(case, "status", "Status: Queued", actor, status="queued")
            return self._commit(case, "answer")

    def open_questions(self) -> List[Dict[str, Any]]:
        with self._lock:
            out = []
            for case in self._cases.values():
                for q in case.get("questions", []):
                    if q["status"] == "open":
                        out.append(dict(q, case_id=case["id"], case_title=case["title"]))
        out.sort(key=lambda q: q["at"])
        return out

    # ------------------------------------------------------------- external
    def set_external(self, case_id: str, system: str, data: Dict[str, Any], *, actor: str = AGENT) -> Dict[str, Any]:
        with self._lock:
            case = self._get(case_id)
            case.setdefault("external", {})[system] = {k: v for k, v in data.items() if isinstance(v, (str, int, float, bool)) or v is None}
            label = data.get("number") or data.get("id") or ""
            self._timeline(case, "external", f"Linked {system} {label}".strip(), actor)
            return self._commit(case, "external")

    # --------------------------------------------------------- housekeeping
    def recover_interrupted(self) -> List[str]:
        """After a restart, cases left Investigating go back to Queued (their session is marked stopped)."""
        moved = []
        with self._lock:
            for case in self._cases.values():
                if case["status"] != "investigating":
                    continue
                for session in case.get("sessions", []):
                    if session.get("status") == "running":
                        session.update(status="stopped", ended_at=_now(), error="SamiGPT restarted during the session")
                case["status"] = "queued"
                case["status_detail"] = "Queued again after a restart"
                self._timeline(case, "status", "Status: Queued (restart)", "system", status="queued")
                self._commit(case, "status")
                moved.append(case["id"])
        return moved


def _find(items: List[Dict[str, Any]], item_id: str) -> Optional[Dict[str, Any]]:
    return next((i for i in items if i.get("id") == item_id), None)


def summarize(case: Dict[str, Any]) -> Dict[str, Any]:
    """The row shown in the queue."""
    final = effective_verdict(case)
    open_questions = sum(1 for q in case.get("questions", []) if q.get("status") == "open")
    servicenow = (case.get("external") or {}).get("servicenow") or {}
    last_session = (case.get("sessions") or [None])[-1]
    return {
        "id": case["id"],
        "title": case.get("title"),
        "severity": case.get("severity"),
        "severity_id": case.get("severity_id"),
        "source": case.get("source"),
        "alert_id": case.get("alert_id"),
        "alert_time": case.get("alert_time"),
        "entities": [{"type": e.get("type"), "value": e.get("value")} for e in (case.get("entities") or [])[:6]],
        "status": case["status"],
        "status_label": STATUS_LABELS.get(case["status"], case["status"]),
        "status_detail": case.get("status_detail"),
        "error": case.get("error"),
        "attempts": case.get("attempts", 0),
        "verdict": {
            "label": final["label"],
            "display": final.get("display"),
            "confidence": (case.get("verdict") or {}).get("confidence"),
            "by": "analyst" if case.get("analyst_verdict") else "agent",
        } if final else None,
        "agent_verdict": (case.get("verdict") or {}).get("label"),
        "analyst_reviewed": bool(case.get("analyst_verdict")),
        "open_questions": open_questions,
        "sessions": len(case.get("sessions") or []),
        "last_session_status": last_session.get("status") if last_session else None,
        "servicenow": servicenow.get("number"),
        "created_at": case.get("created_at"),
        "updated_at": case.get("updated_at"),
    }


def _search_text(row: Dict[str, Any]) -> str:
    parts = [row["id"], row.get("title") or "", row.get("alert_id") or "", row.get("source") or ""]
    parts += [str(e.get("value") or "") for e in row.get("entities") or []]
    return " ".join(parts).lower()


_store: Optional[CaseStore] = None
_store_lock = threading.Lock()


def get_store() -> CaseStore:
    global _store
    with _store_lock:
        if _store is None:
            _store = CaseStore()
        return _store


def reset_store(directory: Optional[Path] = None) -> CaseStore:
    """Replace the process-wide store (tests, or after the data folder changes)."""
    global _store
    with _store_lock:
        _store = CaseStore(directory)
        return _store
