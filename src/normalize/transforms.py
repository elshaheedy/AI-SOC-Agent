"""Value transforms used by mapping rules. Each returns ``None`` when it cannot convert."""

from __future__ import annotations

import math
import re
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from ..api.siem import AlertStatus, Severity

# --------------------------------------------------------------------------- #
# Time
# --------------------------------------------------------------------------- #

_EPOCH_MIN = 946684800  # 2000-01-01
_EPOCH_MAX = 4102444800  # 2100-01-01
_TEXT_FORMATS = (
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%d %H:%M:%S.%f%z",
    "%Y-%m-%d %H:%M:%S%z",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S",
    "%m/%d/%Y %H:%M:%S",  # Splunk default _time rendering
    "%m/%d/%Y %I:%M:%S %p",
    "%d/%b/%Y:%H:%M:%S %z",  # access logs
    "%b %d %Y %H:%M:%S",
)


def to_datetime(value: Any) -> Optional[datetime]:
    """Parse ISO 8601, epoch seconds/milliseconds/microseconds, and common log formats.

    Naive results are taken as UTC. Values outside 2000-2100 are rejected so a
    stray number (a PID, a port) is never mistaken for a timestamp.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        return _from_epoch(float(value))
    text = str(value).strip()
    if not text:
        return None
    if re.fullmatch(r"-?\d+(\.\d+)?", text):
        return _from_epoch(float(text))
    iso = text.replace("Z", "+00:00") if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(iso)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    for fmt in _TEXT_FORMATS:
        try:
            parsed = datetime.strptime(text, fmt)
        except ValueError:
            continue
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    return None


def _from_epoch(number: float) -> Optional[datetime]:
    if math.isnan(number) or math.isinf(number):
        return None
    for divisor in (1, 1_000, 1_000_000, 1_000_000_000):
        seconds = number / divisor
        if _EPOCH_MIN <= seconds <= _EPOCH_MAX:
            return datetime.fromtimestamp(seconds, tz=timezone.utc)
    return None


# --------------------------------------------------------------------------- #
# Severity
# --------------------------------------------------------------------------- #

_SEVERITY_WORDS: Dict[str, int] = {
    "unknown": 0,
    "info": 1,
    "informational": 1,
    "information": 1,
    "low": 2,
    "minor": 2,
    "medium": 3,
    "moderate": 3,
    "warning": 3,
    "high": 4,
    "major": 4,
    "important": 4,
    "critical": 5,
    "severe": 5,
    "urgent": 5,
    "fatal": 6,
    # Ticketing-style priorities (P1 is the most urgent).
    "p1": 5,
    "p2": 4,
    "p3": 3,
    "p4": 2,
    "p5": 1,
}


def severity_id(value: Any) -> Optional[int]:
    """Map a vendor severity to an OCSF severity_id (0-6).

    Accepts words (Splunk urgency, Elastic severity), OCSF ids, and 0-100 risk
    scores (Elastic risk_score, Splunk risk_score): 0-20 low, 21-46 low,
    47-72 medium, 73-98 high, 99+ critical, matching Elastic's bands.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, str):
        text = value.strip().lower()
        if not text:
            return None
        if text in _SEVERITY_WORDS:
            return _SEVERITY_WORDS[text]
        try:
            value = float(text)
        except ValueError:
            return None
    if isinstance(value, (int, float)):
        if math.isnan(value):
            return None
        if float(value).is_integer() and 0 <= value <= 6:
            return int(value)
        return risk_to_severity_id(float(value))
    return None


def risk_to_severity_id(score: float) -> Optional[int]:
    if score < 0 or score > 100:
        return None
    if score >= 99:
        return 5
    if score >= 73:
        return 4
    if score >= 47:
        return 3
    return 2


def severity_from_id(sid: int) -> Severity:
    if sid >= 5:
        return Severity.CRITICAL
    if sid == 4:
        return Severity.HIGH
    if sid == 3:
        return Severity.MEDIUM
    return Severity.LOW


# --------------------------------------------------------------------------- #
# Status
# --------------------------------------------------------------------------- #

_STATUS_WORDS: Dict[str, AlertStatus] = {
    "open": AlertStatus.OPEN,
    "new": AlertStatus.OPEN,
    "unassigned": AlertStatus.OPEN,
    "active": AlertStatus.OPEN,
    "acknowledged": AlertStatus.IN_PROGRESS,
    "in progress": AlertStatus.IN_PROGRESS,
    "in_progress": AlertStatus.IN_PROGRESS,
    "inprogress": AlertStatus.IN_PROGRESS,  # Microsoft Graph security alerts
    "pending": AlertStatus.IN_PROGRESS,
    "investigating": AlertStatus.IN_PROGRESS,
    "closed": AlertStatus.CLOSED,
    "resolved": AlertStatus.CLOSED,
    "suppressed": AlertStatus.SUPPRESSED,
    "muted": AlertStatus.SUPPRESSED,
}
# Splunk Enterprise Security numeric notable status codes.
_SPLUNK_STATUS_CODES = {
    0: AlertStatus.OPEN,  # Unassigned
    1: AlertStatus.OPEN,  # New
    2: AlertStatus.IN_PROGRESS,
    3: AlertStatus.IN_PROGRESS,  # Pending
    4: AlertStatus.CLOSED,  # Resolved
    5: AlertStatus.CLOSED,
}
# OCSF status_id for findings.
_OCSF_STATUS_IDS = {1: AlertStatus.OPEN, 2: AlertStatus.IN_PROGRESS, 3: AlertStatus.SUPPRESSED, 4: AlertStatus.CLOSED}


def status(value: Any) -> Optional[AlertStatus]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)) or (isinstance(value, str) and value.strip().isdigit()):
        return _SPLUNK_STATUS_CODES.get(int(float(value)))
    return _STATUS_WORDS.get(str(value).strip().lower())


def ocsf_status(value: Any) -> Optional[AlertStatus]:
    try:
        return _OCSF_STATUS_IDS.get(int(value))
    except (TypeError, ValueError):
        return status(value)


# --------------------------------------------------------------------------- #
# Simple transforms
# --------------------------------------------------------------------------- #


def text(value: Any) -> Optional[str]:
    if value is None or isinstance(value, (dict, list)):
        return None
    out = str(value).strip()
    return out or None


def number(value: Any) -> Optional[float]:
    if isinstance(value, bool) or value is None:
        return None
    try:
        out = float(value)
    except (TypeError, ValueError):
        return None
    return None if math.isnan(out) or math.isinf(out) else out


def split_csv(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    return [part.strip() for part in str(value).split(",") if part.strip()]


_MITRE_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def mitre_id(value: Any) -> Optional[str]:
    """Accept only ATT&CK technique ids (T1059, T1059.001); tags like 'identity' are dropped."""
    if value is None or isinstance(value, (dict, list, bool)):
        return None
    candidate = str(value).strip().upper()
    return candidate if _MITRE_ID.match(candidate) else None


TRANSFORMS: Dict[str, Callable[[Any], Any]] = {
    "mitre_id": mitre_id,
    "text": text,
    "number": number,
    "to_datetime": to_datetime,
    "severity": severity_id,
    "status": status,
    "ocsf_status": ocsf_status,
}
