"""What happens outside SamiGPT when a case gets a verdict.

* ServiceNow (an ``itsm`` connector, vendor ``servicenow``): a ticket is opened
  for true positives, when the agent's verdict lands
  (``create_on: agent_true_positive``, the default) or only after an analyst
  confirms (``analyst_true_positive``). The analyst's final verdict is added
  as a work note. Opening is idempotent: the case id is the ticket's
  ``correlation_id``.
* Microsoft Defender (a ``siem`` connector, vendor ``microsoft_defender``, with
  ``write_back: true``): the analyst's verdict becomes the alert's
  classification and determination, and the alert is resolved. The agent's
  own verdict is never written back; a person decides.

These record a ticket or a classification. They do not isolate, remediate or
contain anything.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from ..core.logging import get_logger
from .store import get_store

logger = get_logger("sami.cases.integrations")

_TP = "true_positive"


def _servicenow_entry() -> Optional[Dict[str, Any]]:
    from ..core.connectors import connectors_of_kind

    entries = connectors_of_kind("itsm", vendor="servicenow")
    return entries[0] if entries else None


def servicenow_client():
    entry = _servicenow_entry()
    if not entry:
        return None
    from ..integrations.itsm.servicenow import ServiceNowClient

    return ServiceNowClient.from_settings(entry)


def _timeline(case_id: str, text: str, actor: str = "system") -> None:
    store = get_store()
    with store._lock:  # internal: a timeline-only entry
        case = store._get(case_id)
        store._timeline(case, "integration", text, actor)
        store._commit(case, "integration")


def open_ticket(case: Dict[str, Any], client=None) -> Optional[Dict[str, Any]]:
    client = client or servicenow_client()
    if client is None:
        return None
    ref = client.create_for_case(case)
    get_store().set_external(case["id"], "servicenow", {k: ref.get(k) for k in ("sys_id", "number", "table", "url")},
                             actor="system")
    return ref


def servicenow_on_agent_verdict(case: Dict[str, Any]) -> None:
    """Completion hook: open a ticket when the agent finds a true positive."""
    client = servicenow_client()
    if client is None or client.settings.create_on != "agent_true_positive":
        return
    if (case.get("verdict") or {}).get("label") != _TP:
        return
    if (case.get("external") or {}).get("servicenow"):
        return
    open_ticket(case, client)


servicenow_on_agent_verdict.__name__ = "ServiceNow"


def on_analyst_verdict(case: Dict[str, Any]) -> Dict[str, Any]:
    """After an analyst confirms or overrides: update ServiceNow and Defender. Failures go on the timeline."""
    results: Dict[str, Any] = {}
    final = case.get("analyst_verdict") or {}
    label = final.get("label")

    try:
        client = servicenow_client()
        if client is not None:
            ticket = (case.get("external") or {}).get("servicenow")
            if not ticket and label == _TP and client.settings.create_on != "never":
                ticket = open_ticket(case, client)
                results["servicenow"] = "opened"
            if ticket and ticket.get("sys_id"):
                note = f"SamiGPT: analyst {final.get('by')} {final.get('action')} the verdict as {final.get('display')}."
                if final.get("comment"):
                    note += f"\n{final['comment']}"
                state = None
                if label != _TP and client.settings.resolve_on_false_positive:
                    state = "6"  # Resolved
                client.add_work_note(ticket["sys_id"], note, state=state)
                results.setdefault("servicenow", "noted")
    except Exception as exc:
        logger.warning("ServiceNow update for %s failed: %s", case.get("id"), exc)
        _timeline(case["id"], f"ServiceNow update failed: {str(exc)[:300]}")
        results["servicenow"] = "failed"

    try:
        defender = _defender_for(case)
        if defender is not None and label in ("true_positive", "false_positive", "benign_true_positive"):
            comment = f"SamiGPT {case['id']}: {final.get('display')} (analyst {final.get('by')})"
            defender.write_verdict(case["alert_id"], label, comment=comment)
            _timeline(case["id"], f"Defender alert classified as {final.get('display')}")
            results["defender"] = "classified"
    except Exception as exc:
        logger.warning("Defender write-back for %s failed: %s", case.get("id"), exc)
        _timeline(case["id"], f"Defender write-back failed: {str(exc)[:300]}")
        results["defender"] = "failed"
    return results


def _defender_for(case: Dict[str, Any]):
    connector_id = case.get("connector_id")
    if not connector_id:
        return None
    from ..core.connectors import get_connector

    entry = get_connector(connector_id)
    if not entry or entry.get("vendor") != "microsoft_defender" or not entry.get("write_back"):
        return None
    from ..integrations.siem.microsoft_defender import DefenderXDRClient

    return DefenderXDRClient.from_settings(entry)


def install_hooks(investigator) -> None:
    if servicenow_on_agent_verdict not in getattr(investigator, "_hooks", []):
        investigator.add_completion_hook(servicenow_on_agent_verdict)
