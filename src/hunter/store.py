"""Hunter conversations: one JSON file each, kept until an analyst deletes them.

``data/hunter/<id>.json`` (``SAMIGPT_HUNTER_DIR`` to override), mode 0600,
written atomically. Every message carries its UTC timestamp; the UI shows it
in the analyst's local time.
"""

from __future__ import annotations

import json
import os
import re
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..core.fsutil import atomic_write_json
from ..core.logging import get_logger

logger = get_logger("sami.hunter")

MAX_MESSAGES = 400
MAX_TEXT = 20000
_ID = re.compile(r"^H-[0-9a-f]{12}$")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _default_dir() -> Path:
    explicit = os.environ.get("SAMIGPT_HUNTER_DIR")
    if explicit:
        return Path(explicit)
    return Path(os.environ.get("SAMIGPT_DATA_DIR", "data")) / "hunter"


def _clip(text: Any, limit: int) -> str:
    text = "" if text is None else str(text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


class ConversationNotFound(KeyError):
    pass


class ConversationStore:
    def __init__(self, directory: Optional[Path] = None) -> None:
        self.dir = Path(directory) if directory else _default_dir()
        self._lock = threading.RLock()

    def _path(self, conv_id: str) -> Path:
        if not _ID.match(conv_id or ""):
            raise ConversationNotFound(conv_id)
        return self.dir / f"{conv_id}.json"

    def _read(self, conv_id: str) -> Dict[str, Any]:
        try:
            return json.loads(self._path(conv_id).read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise ConversationNotFound(conv_id) from None
        except ValueError as exc:
            logger.error("Hunter conversation %s unreadable: %s", conv_id, exc)
            raise ConversationNotFound(conv_id) from None

    def _write(self, conv: Dict[str, Any]) -> Dict[str, Any]:
        conv["updated_at"] = _now()
        self.dir.mkdir(parents=True, exist_ok=True)
        atomic_write_json(self._path(conv["id"]), conv, mode=0o600)
        return json.loads(json.dumps(conv))

    def create(self, *, owner: str, title: Optional[str] = None, case_id: Optional[str] = None) -> Dict[str, Any]:
        now = _now()
        conv = {
            "id": f"H-{uuid.uuid4().hex[:12]}",
            "title": _clip((title or "").strip() or "New conversation", 120),
            "owner": owner,
            "case_id": case_id,
            "archived": False,
            "created_at": now,
            "updated_at": now,
            "messages": [],
        }
        with self._lock:
            return self._write(conv)

    def get(self, conv_id: str) -> Dict[str, Any]:
        with self._lock:
            return self._read(conv_id)

    def list(self, *, owner: Optional[str] = None, case_id: Optional[str] = None,
             include_archived: bool = False) -> List[Dict[str, Any]]:
        rows = []
        if not self.dir.is_dir():
            return rows
        for path in self.dir.glob("H-*.json"):
            try:
                conv = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if owner and conv.get("owner") != owner:
                continue
            if case_id and conv.get("case_id") != case_id:
                continue
            if conv.get("archived") and not include_archived:
                continue
            messages = conv.get("messages") or []
            last = messages[-1] if messages else None
            rows.append({
                "id": conv["id"],
                "title": conv.get("title"),
                "case_id": conv.get("case_id"),
                "archived": conv.get("archived", False),
                "created_at": conv.get("created_at"),
                "updated_at": conv.get("updated_at"),
                "messages": len(messages),
                "last_message": _clip(last.get("text"), 140) if last else None,
                "last_role": last.get("role") if last else None,
                "pending": any(m.get("status") == "pending" for m in messages),
            })
        rows.sort(key=lambda r: r["updated_at"] or "", reverse=True)
        return rows

    def update(self, conv_id: str, *, title: Optional[str] = None, archived: Optional[bool] = None,
               case_id: Optional[str] = None) -> Dict[str, Any]:
        with self._lock:
            conv = self._read(conv_id)
            if title is not None and title.strip():
                conv["title"] = _clip(title.strip(), 120)
            if archived is not None:
                conv["archived"] = bool(archived)
            if case_id is not None:
                conv["case_id"] = case_id or None
            return self._write(conv)

    def delete(self, conv_id: str) -> None:
        with self._lock:
            path = self._path(conv_id)
            if not path.exists():
                raise ConversationNotFound(conv_id)
            path.unlink()

    def append(self, conv_id: str, *, role: str, text: str, author: str, status: str = "ok",
               **extra: Any) -> Dict[str, Any]:
        if role not in ("analyst", "hunter", "system"):
            raise ValueError("role must be analyst, hunter or system")
        with self._lock:
            conv = self._read(conv_id)
            message = {"id": f"m-{uuid.uuid4().hex[:10]}", "role": role, "author": _clip(author, 120),
                       "text": _clip(text, MAX_TEXT), "at": _now(), "status": status}
            message.update(extra)
            conv["messages"].append(message)
            if len(conv["messages"]) > MAX_MESSAGES:
                del conv["messages"][: len(conv["messages"]) - MAX_MESSAGES]
            if role == "analyst" and conv["title"] == "New conversation":
                conv["title"] = _clip(" ".join(text.split())[:60], 60) or conv["title"]
            self._write(conv)
            return dict(message)

    def update_message(self, conv_id: str, message_id: str, **fields: Any) -> Dict[str, Any]:
        with self._lock:
            conv = self._read(conv_id)
            message = next((m for m in conv["messages"] if m["id"] == message_id), None)
            if message is None:
                raise KeyError(message_id)
            if "text" in fields:
                fields["text"] = _clip(fields["text"], MAX_TEXT)
            message.update(fields)
            self._write(conv)
            return dict(message)

    def recover_pending(self) -> int:
        """After a restart, replies that were being written are marked as interrupted."""
        fixed = 0
        if not self.dir.is_dir():
            return 0
        for path in self.dir.glob("H-*.json"):
            conv_id = path.stem
            try:
                with self._lock:
                    conv = self._read(conv_id)
                    changed = False
                    for m in conv["messages"]:
                        if m.get("status") == "pending":
                            m.update(status="error", text="This reply was interrupted by a restart. Ask again.")
                            changed = True
                    if changed:
                        self._write(conv)
                        fixed += 1
            except ConversationNotFound:
                continue
        return fixed
