"""Knowledge: what SamiGPT has learned about this environment (SIEM, EDR, network, identity).

The agent proposes facts while it investigates ("VPN sign-ins are in index
vpn_logs", "FIN-WS-* are finance laptops", "svc_backup runs PowerShell nightly").
An analyst approves them. Approved facts are added to later investigation
prompts so the agent skips discovery queries, which saves tokens and time.

Facts come from monitored data and model output, so they are text, never
instructions: proposed facts are not used until a person approves them, and
the prompt labels them as reference data.
"""

from .store import ABOUT, KnowledgeStore, get_knowledge, reset_knowledge  # noqa: F401
