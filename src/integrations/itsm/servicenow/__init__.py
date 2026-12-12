"""ServiceNow connector: opens and updates tickets for SamiGPT cases (Table API)."""

from .servicenow_client import ServiceNowClient, ServiceNowSettings

__all__ = ["ServiceNowClient", "ServiceNowSettings"]
