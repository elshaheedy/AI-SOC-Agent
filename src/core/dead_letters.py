"""Dead-letter store: work that failed after retries, kept for a person to retry or discard.

Each letter records what failed (``kind``, ``source``, a reference such as an
approval request id), the error, and the payload needed to retry. Retrying
calls a handler registered for the kind; nothing is retried automatically.

Stored as one JSON file written atomically (``data/dead_letters.json`` by
default, ``SAMIGPT_DEAD_LETTERS_FILE`` to override), capped at
``MAX_LETTERS`` with the oldest resolved letters dropped first.
"""

from __future__ import annotations

import json
import os
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .fsutil import atomic_write_json
from .logging import get_logger

logger = get_logger("sami.dead_letters")

MAX_LETTERS = 2000
OPEN, RETRIED, DISCARDED = "open", "retried", "discarded"

RetryHandler = Callable[[Dict[str, Any]], Dict[str, Any]]
_handlers: Dict[str, RetryHandler] = {}


def register_retry_handler(kind: str, handler: RetryHandler) -> None:
    _handlers[kind] = handler


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _default_path() -> Path:
    explicit = os.environ.get("SAMIGPT_DEAD_LETTERS_FILE")
    if explicit:
        return Path(explicit)
    return Path(os.environ.get("SAMIGPT_DATA_DIR", "data")) / "dead_letters.json"


class DeadLetterStore:
    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = Path(path) if path else _default_path()
        self._lock = threading.RLock()

    def _load(self) -> List[Dict[str, Any]]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return []
        except (OSError, ValueError) as exc:
            logger.error("Dead-letter file %s unreadable: %s", self.path, exc)
            return []
        return [d for d in data if isinstance(d, dict)] if isinstance(data, list) else []

    def _save(self, letters: List[Dict[str, Any]]) -> None:
        if len(letters) > MAX_LETTERS:
            closed = [i for i, d in enumerate(letters) if d.get("status") != OPEN]
            drop = set(closed[: len(letters) - MAX_LETTERS])
            letters = [d for i, d in enumerate(letters) if i not in drop][-MAX_LETTERS:]
        self.path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_json(self.path, letters, mode=0o600)

    def record(self, kind: str, source: str, error: str, *, ref: Optional[str] = None,
               payload: Optional[Dict[str, Any]] = None, attempts: int = 1) -> Dict[str, Any]:
        """Add a letter, or bump the open one with the same kind and ref."""
        with self._lock:
            letters = self._load()
            if ref:
                for letter in letters:
                    if letter.get("kind") == kind and letter.get("ref") == ref and letter.get("status") == OPEN:
                        letter.update(error=str(error)[:2000], last_failed_at=_now(),
                                      failures=int(letter.get("failures", 1)) + 1)
                        if payload is not None:
                            letter["payload"] = payload
                        self._save(letters)
                        return letter
            letter = {
                "id": uuid.uuid4().hex[:12],
                "kind": kind,
                "source": source,
                "ref": ref,
                "error": str(error)[:2000],
                "payload": payload or {},
                "attempts": attempts,
                "failures": 1,
                "status": OPEN,
                "created_at": _now(),
                "last_failed_at": _now(),
                "history": [],
            }
            letters.append(letter)
            self._save(letters)
            logger.warning("Dead letter %s: %s from %s failed: %s", letter["id"], kind, source, letter["error"][:200])
            return letter

    def list(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        letters = self._load()
        if status:
            letters = [d for d in letters if d.get("status") == status]
        return sorted(letters, key=lambda d: d.get("last_failed_at") or "", reverse=True)

    def get(self, letter_id: str) -> Optional[Dict[str, Any]]:
        return next((d for d in self._load() if d.get("id") == letter_id), None)

    def counts(self) -> Dict[str, int]:
        out = {OPEN: 0, RETRIED: 0, DISCARDED: 0}
        for letter in self._load():
            out[letter.get("status", OPEN)] = out.get(letter.get("status", OPEN), 0) + 1
        return out

    def _update(self, letter_id: str, change: Callable[[Dict[str, Any]], None]) -> Dict[str, Any]:
        with self._lock:
            letters = self._load()
            for letter in letters:
                if letter.get("id") == letter_id:
                    change(letter)
                    self._save(letters)
                    return letter
        raise KeyError(letter_id)

    def discard(self, letter_id: str, actor: str = "analyst") -> Dict[str, Any]:
        def change(letter: Dict[str, Any]) -> None:
            letter["status"] = DISCARDED
            letter["history"].append({"at": _now(), "action": "discard", "actor": actor})

        return self._update(letter_id, change)

    def retry(self, letter_id: str, actor: str = "analyst") -> Dict[str, Any]:
        letter = self.get(letter_id)
        if letter is None:
            raise KeyError(letter_id)
        if letter.get("status") != OPEN:
            raise ValueError("Only open dead letters can be retried")
        handler = _handlers.get(letter.get("kind", ""))
        if handler is None:
            raise ValueError(f"No retry handler for {letter.get('kind')!r}")
        try:
            outcome = handler(letter)
            ok = bool(outcome.get("success", True)) if isinstance(outcome, dict) else True
            error = None if ok else str((outcome or {}).get("error") or "retry failed")
        except Exception as exc:  # report the failure on the letter
            outcome, ok, error = {"success": False, "error": str(exc)}, False, str(exc)

        def change(item: Dict[str, Any]) -> None:
            item["history"].append({"at": _now(), "action": "retry", "actor": actor, "ok": ok, "error": error})
            item["attempts"] = int(item.get("attempts", 1)) + 1
            if ok:
                item["status"] = RETRIED
            else:
                item["error"] = str(error)[:2000]
                item["last_failed_at"] = _now()

        updated = self._update(letter_id, change)
        return {"success": ok, "letter": updated, "outcome": outcome}


_store: Optional[DeadLetterStore] = None
_store_lock = threading.Lock()


def get_store() -> DeadLetterStore:
    global _store
    with _store_lock:
        if _store is None:
            _store = DeadLetterStore()
        return _store


def reset_store(path: Optional[Path] = None) -> DeadLetterStore:
    global _store
    with _store_lock:
        _store = DeadLetterStore(path) if path else None
    return get_store()


def _collect() -> None:
    from .metrics import dead_letters

    dead_letters.replace_all(({"status": k}, float(v)) for k, v in get_store().counts().items())


def _install_collector() -> None:
    from .metrics import REGISTRY

    REGISTRY.add_collector(_collect)


_install_collector()
