"""Knowledge store: facts about the environment, reviewed by analysts, used in prompts.

One JSON file (``data/knowledge.json``, ``SAMIGPT_KNOWLEDGE_FILE`` to
override), written atomically with mode 0600.

Statuses: ``proposed`` (by the agent; not used yet), ``approved`` (used in
prompts), ``rejected``, ``retired``. Facts an analyst types are approved at
once.
"""

from __future__ import annotations

import json
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set

from ..core.fsutil import atomic_write_json
from ..core.logging import get_logger

logger = get_logger("sami.knowledge")

ABOUT = ("splunk", "defender", "network", "identity", "assets", "email", "cloud", "process", "general")
ABOUT_LABELS = {
    "splunk": "Splunk", "defender": "Defender", "network": "Network", "identity": "Identity",
    "assets": "Assets", "email": "Email", "cloud": "Cloud", "process": "SOC process", "general": "General",
}
STATUSES = ("proposed", "approved", "rejected", "retired")
MAX_FACTS = 2000
MAX_FACT_CHARS = 500
PROMPT_MAX_FACTS = 25
PROMPT_MAX_CHARS = 3000

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_WORD = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{2,}")
_STOP = {"the", "and", "for", "are", "with", "from", "this", "that", "have", "not", "was", "all", "any",
         "into", "when", "they", "their", "alert", "alerts", "user", "users", "host", "hosts"}
# Which facts matter for an alert from each source.
_SOURCE_ABOUT = {
    "splunk": {"splunk"},
    "defender": {"defender"},
    "elastic": set(),
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _default_path() -> Path:
    explicit = os.environ.get("SAMIGPT_KNOWLEDGE_FILE")
    if explicit:
        return Path(explicit)
    return Path(os.environ.get("SAMIGPT_DATA_DIR", "data")) / "knowledge.json"


def clean_fact(text: Any) -> str:
    text = _CONTROL.sub(" ", str(text or ""))
    text = re.sub(r"\s+", " ", text).strip()
    if not text:
        raise ValueError("The fact is empty")
    if len(text) > MAX_FACT_CHARS:
        raise ValueError(f"Keep a fact under {MAX_FACT_CHARS} characters")
    return text


def _about(value: Any) -> str:
    about = str(value or "general").strip().lower()
    if about not in ABOUT:
        raise ValueError(f"about must be one of {', '.join(ABOUT)}")
    return about


def keywords(text: str) -> Set[str]:
    return {w.lower() for w in _WORD.findall(text or "") if w.lower() not in _STOP}


class KnowledgeStore:
    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = Path(path) if path else _default_path()
        self._lock = threading.RLock()

    # ---------------------------------------------------------------- io
    def _load(self) -> List[Dict[str, Any]]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return []
        except (OSError, ValueError) as exc:
            logger.error("Knowledge file %s unreadable: %s", self.path, exc)
            return []
        return [f for f in data if isinstance(f, dict) and f.get("id")] if isinstance(data, list) else []

    def _save(self, facts: List[Dict[str, Any]]) -> None:
        if len(facts) > MAX_FACTS:
            # Drop rejected and retired facts first, oldest first.
            dead = [i for i, f in enumerate(facts) if f.get("status") in ("rejected", "retired")]
            drop = set(dead[: len(facts) - MAX_FACTS])
            facts = [f for i, f in enumerate(facts) if i not in drop]
            if len(facts) > MAX_FACTS:
                raise ValueError("Knowledge is full: retire or delete facts first")
        atomic_write_json(self.path, facts, mode=0o600)

    @staticmethod
    def _next_id(facts: List[Dict[str, Any]]) -> str:
        highest = 0
        for f in facts:
            try:
                highest = max(highest, int(str(f["id"]).split("-")[1]))
            except (IndexError, ValueError):
                continue
        return f"K-{highest + 1}"

    # -------------------------------------------------------------- write
    def add(self, *, about: Any, fact: Any, actor: str, by_agent: bool = False,
            case_id: Optional[str] = None) -> Dict[str, Any]:
        """Add a fact. The agent's facts start as proposed; an analyst's are approved."""
        about = _about(about)
        text = clean_fact(fact)
        with self._lock:
            facts = self._load()
            norm = text.lower()
            for existing in facts:
                if existing["about"] == about and existing["fact"].lower() == norm and existing["status"] != "rejected":
                    if case_id and case_id not in existing.get("cases", []):
                        existing.setdefault("cases", []).append(case_id)
                        existing["cases"] = existing["cases"][-20:]
                        self._save(facts)
                    return dict(existing, duplicate=True)
            item = {
                "id": self._next_id(facts),
                "about": about,
                "fact": text,
                "status": "proposed" if by_agent else "approved",
                "source": "agent" if by_agent else "analyst",
                "created_by": actor,
                "created_at": _now(),
                "reviewed_by": None if by_agent else actor,
                "reviewed_at": None if by_agent else _now(),
                "cases": [case_id] if case_id else [],
                "uses": 0,
                "last_used_at": None,
                "updated_at": _now(),
            }
            facts.append(item)
            self._save(facts)
            return dict(item)

    def update(self, fact_id: str, *, actor: str, fact: Any = None, about: Any = None,
               status: Optional[str] = None) -> Dict[str, Any]:
        with self._lock:
            facts = self._load()
            item = next((f for f in facts if f["id"] == fact_id), None)
            if item is None:
                raise KeyError(fact_id)
            if fact is not None:
                item["fact"] = clean_fact(fact)
            if about is not None:
                item["about"] = _about(about)
            if status is not None:
                if status not in STATUSES:
                    raise ValueError(f"status must be one of {', '.join(STATUSES)}")
                if status != item["status"]:
                    item["status"] = status
                    item["reviewed_by"] = actor
                    item["reviewed_at"] = _now()
            item["updated_at"] = _now()
            self._save(facts)
            return dict(item)

    def delete(self, fact_id: str) -> None:
        with self._lock:
            facts = self._load()
            kept = [f for f in facts if f["id"] != fact_id]
            if len(kept) == len(facts):
                raise KeyError(fact_id)
            self._save(kept)

    # --------------------------------------------------------------- read
    def list(self, *, status: Optional[str] = None, about: Optional[str] = None, q: Optional[str] = None) -> Dict[str, Any]:
        facts = self._load()
        counts = {s: 0 for s in STATUSES}
        for f in facts:
            counts[f["status"]] = counts.get(f["status"], 0) + 1
        rows = facts
        if status:
            rows = [f for f in rows if f["status"] in set(status.split(","))]
        if about:
            rows = [f for f in rows if f["about"] == about]
        if q:
            needle = q.lower()
            rows = [f for f in rows if needle in f["fact"].lower()]
        rows = sorted(rows, key=lambda f: (f["status"] != "proposed", f.get("updated_at") or ""), reverse=False)
        uses = sum(int(f.get("uses") or 0) for f in facts)
        return {"facts": rows, "counts": counts, "total_uses": uses, "about": list(ABOUT), "about_labels": ABOUT_LABELS}

    def recall(self, query: str = "", about: Optional[str] = None, limit: int = 15) -> List[Dict[str, Any]]:
        """Approved facts ranked by keyword overlap with ``query`` (all of them for an empty query)."""
        words = keywords(query)
        scored = []
        for f in self._load():
            if f["status"] != "approved" or (about and f["about"] != about):
                continue
            overlap = len(words & keywords(f["fact"])) if words else 0
            if words and not overlap:
                continue
            scored.append((overlap, f.get("uses") or 0, f))
        scored.sort(key=lambda t: (t[0], t[1]), reverse=True)
        return [dict(id=f["id"], about=f["about"], fact=f["fact"]) for _, _, f in scored[: max(1, min(limit, 50))]]

    def relevant_for_case(self, case: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Approved facts for this alert: its source's facts, general ones, and any matching its entities or title."""
        source_about = _SOURCE_ABOUT.get(str(case.get("source") or ""), set())
        entity_words: Set[str] = set()
        for e in case.get("entities") or []:
            entity_words |= keywords(str(e.get("value") or ""))
            value = str(e.get("value") or "").lower()
            # FIN-WS-22 should match a fact about FIN-WS-* hosts.
            if "-" in value:
                entity_words.add(value.rsplit("-", 1)[0])
        entity_words |= keywords(str(case.get("title") or ""))
        picked = []
        for f in self._load():
            if f["status"] != "approved":
                continue
            fact_words = keywords(f["fact"]) | {w.rstrip("*") for w in keywords(f["fact"].replace("*", ""))}
            score = 0
            if f["about"] in source_about:
                score += 2
            if f["about"] in ("general", "process"):
                score += 1
            score += 3 * len(entity_words & fact_words)
            if any(w in f["fact"].lower() for w in entity_words if len(w) >= 4):
                score += 2
            if score:
                picked.append((score, f))
        picked.sort(key=lambda t: t[0], reverse=True)
        return [f for _, f in picked[:PROMPT_MAX_FACTS]]

    def prompt_block(self, case: Dict[str, Any], *, record_use: bool = True) -> str:
        facts = self.relevant_for_case(case)
        lines, size = [], 0
        for f in facts:
            line = f"- [{ABOUT_LABELS.get(f['about'], f['about'])}] {f['fact']}"
            if size + len(line) > PROMPT_MAX_CHARS:
                break
            lines.append(line)
            size += len(line) + 1
        if lines and record_use:
            self._mark_used([f["id"] for f in facts[: len(lines)]])
        return "\n".join(lines)

    def _mark_used(self, ids: Iterable[str]) -> None:
        wanted = set(ids)
        with self._lock:
            facts = self._load()
            now = _now()
            for f in facts:
                if f["id"] in wanted:
                    f["uses"] = int(f.get("uses") or 0) + 1
                    f["last_used_at"] = now
            try:
                self._save(facts)
            except Exception:  # usage counts are best effort
                logger.debug("Could not record knowledge use", exc_info=True)


_store: Optional[KnowledgeStore] = None
_store_lock = threading.Lock()


def get_knowledge() -> KnowledgeStore:
    global _store
    with _store_lock:
        if _store is None:
            _store = KnowledgeStore()
        return _store


def reset_knowledge(path: Optional[Path] = None) -> KnowledgeStore:
    global _store
    with _store_lock:
        _store = KnowledgeStore(path)
        return _store
