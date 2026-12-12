"""Case model: statuses, verdicts and the rules for moving between them.

A case is stored as a plain JSON dict so old files keep loading when fields
are added. This module holds the vocabulary and the validation; ``store``
holds persistence.

Status lifecycle (what the analyst sees on each alert in the queue)::

    queued -> investigating -> completed
                  |   ^   \\-> waiting_on_analyst -> investigating | completed
                  v   |
                error -> queued (retry)

Verdicts are True positive or False positive (plus "benign true positive" for
expected activity, and "needs review" when the agent cannot decide). The agent
proposes a verdict; an analyst confirms or overrides it.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional


class CaseStatus(str, Enum):
    QUEUED = "queued"
    INVESTIGATING = "investigating"
    WAITING_ON_ANALYST = "waiting_on_analyst"
    ERROR = "error"
    COMPLETED = "completed"


STATUSES = tuple(s.value for s in CaseStatus)

STATUS_LABELS = {
    "queued": "Queued",
    "investigating": "Investigating",
    "waiting_on_analyst": "Waiting on analyst",
    "error": "Error",
    "completed": "Completed",
}

_TRANSITIONS: Dict[str, frozenset] = {
    "queued": frozenset({"investigating", "completed", "error"}),
    "investigating": frozenset({"waiting_on_analyst", "completed", "error", "queued"}),
    "waiting_on_analyst": frozenset({"investigating", "completed", "queued"}),
    "error": frozenset({"queued", "completed"}),
    "completed": frozenset({"queued", "investigating"}),
}


class Verdict(str, Enum):
    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    BENIGN_TRUE_POSITIVE = "benign_true_positive"
    NEEDS_REVIEW = "needs_review"


VERDICTS = tuple(v.value for v in Verdict)

VERDICT_LABELS = {
    "true_positive": "True positive",
    "false_positive": "False positive",
    "benign_true_positive": "Benign true positive",
    "needs_review": "Needs review",
}

_VERDICT_ALIASES = {
    "tp": "true_positive",
    "true positive": "true_positive",
    "truepositive": "true_positive",
    "malicious": "true_positive",
    "fp": "false_positive",
    "false positive": "false_positive",
    "falsepositive": "false_positive",
    "benign": "benign_true_positive",
    "btp": "benign_true_positive",
    "benign true positive": "benign_true_positive",
    "expected": "benign_true_positive",
    "informationalexpectedactivity": "benign_true_positive",
    "unknown": "needs_review",
    "review": "needs_review",
    "needs review": "needs_review",
}

ANALYST = "analyst"
AGENT = "agent"

SEVERITIES = ("unknown", "informational", "low", "medium", "high", "critical", "fatal")


class InvalidTransition(ValueError):
    """Raised when a status change is not allowed from the current status."""


def can_transition(current: str, new: str) -> bool:
    return current == new or new in _TRANSITIONS.get(current, frozenset())


def check_transition(current: str, new: str) -> None:
    if new not in STATUSES:
        raise InvalidTransition(f"Unknown status {new!r}")
    if not can_transition(current, new):
        raise InvalidTransition(
            f"A case cannot move from {STATUS_LABELS.get(current, current)} to {STATUS_LABELS[new]}"
        )


def parse_verdict(value: Any) -> str:
    """Return a canonical verdict value or raise ``ValueError``."""
    text = str(value or "").strip().lower().replace("-", " ").replace("_", " ")
    canonical = text.replace(" ", "_")
    if canonical in VERDICTS:
        return canonical
    if text in _VERDICT_ALIASES:
        return _VERDICT_ALIASES[text]
    squashed = text.replace(" ", "")
    if squashed in _VERDICT_ALIASES:
        return _VERDICT_ALIASES[squashed]
    raise ValueError(f"Unknown verdict {value!r}; use one of {', '.join(VERDICTS)}")


def parse_confidence(value: Any) -> Optional[float]:
    """Accept 0-1 or 0-100 (``"94%"`` too); return 0-1 rounded to 2 places."""
    if value is None or value == "":
        return None
    if isinstance(value, str):
        value = value.strip().rstrip("%")
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise ValueError(f"Confidence must be a number, got {value!r}") from None
    if number != number or number < 0:  # NaN or negative
        raise ValueError("Confidence must be between 0 and 1 (or 0 and 100)")
    if number > 1:
        if number > 100:
            raise ValueError("Confidence must be between 0 and 1 (or 0 and 100)")
        number = number / 100.0
    return round(number, 2)


def effective_verdict(case: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The analyst's verdict when there is one, else the agent's."""
    return case.get("analyst_verdict") or case.get("verdict")


def clip(value: Any, limit: int) -> str:
    text = "" if value is None else str(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def clean_list(values: Any, limit: int = 20, item_chars: int = 500) -> List[str]:
    if not values:
        return []
    if isinstance(values, str):
        values = [values]
    out = []
    for item in list(values)[:limit]:
        text = clip(item, item_chars).strip()
        if text:
            out.append(text)
    return out
