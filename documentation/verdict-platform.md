# Verdict platform: cases, Hunter and Knowledge

SamiGPT investigates every alert and gives a **verdict**: True positive, False
positive, Benign true positive, or Needs review. It does not isolate hosts or
remediate. Analysts confirm or override each verdict.

## What an analyst sees

| Page | What it is for |
| --- | --- |
| **Command Center** | The alert queue. Each alert is a case with a status (Queued, Investigating, Waiting on you, Error, Completed) and a verdict with the agent's confidence. |
| **Case** | One alert's investigation: the agent's verdict and reasons, recommended actions for your team (never run by SamiGPT), every agent session with its tool calls and tokens, evidence, timeline, notes, and questions the agent asked you. Your verdict closes the case. |
| **Hunter** | An assistant for investigations and hunts. Conversations are saved with dates and times; start new ones or reopen old ones. A conversation can be about a case. |
| **Knowledge** | Facts SamiGPT has learned about your Splunk, Defender and network. The agent proposes them; you approve them. Approved facts go into later investigations so the agent skips discovery queries. |

## Case lifecycle

```
Queued -> Investigating -> Completed
              |  \-> Waiting on you -> (you answer) -> Queued -> Investigating
              v
            Error (after 3 failed attempts; "Investigate again" re-queues it)
```

A failed session is retried after 30 s, then 2 min, then the case goes to
Error and a dead letter appears on the Health page. If SamiGPT restarts during
a session, the case goes back to Queued.

## Configuration (`config.json`)

```json
{
  "response": {"mode": "verdict_only"},
  "cases": {
    "auto_investigate": true,
    "concurrency": 2,
    "max_attempts": 3,
    "intake_interval_seconds": 60,
    "lookback_hours": 2,
    "first_lookback_hours": 24
  },
  "connectors": [
    {"id": "splunk", "kind": "siem", "vendor": "splunk", "mode": "rest", "intake": true,
     "base_url": "https://splunk.example.com:8089", "auth": {"token": "env:SPLUNK_TOKEN"}},
    {"id": "defender", "kind": "siem", "vendor": "microsoft_defender", "intake": true,
     "tenant_id": "<tenant guid>",
     "auth": {"client_id": "env:DEFENDER_CLIENT_ID", "client_secret": "env:DEFENDER_CLIENT_SECRET"},
     "write_back": false},
    {"id": "servicenow", "kind": "itsm", "vendor": "servicenow",
     "instance_url": "https://yourcompany.service-now.com", "table": "sn_si_incident",
     "auth": {"username": "samigpt.integration", "password": "env:SERVICENOW_PASSWORD"},
     "create_on": "agent_true_positive"}
  ]
}
```

* `response.mode`: `verdict_only` (default) hides and refuses isolation, kill
  process, disable user, block indicator, reset credentials, contain email and
  forensic collection, at the tool list, at the tool call, when filing an
  approval and again at approval time. `approval` restores the approval queue
  for those actions. `SAMIGPT_RESPONSE_MODE` overrides the file.
* `"intake": true` on a Splunk or Defender connector feeds its new alerts into
  the queue. **Pull new alerts** on the Command Center does it on demand.

### Microsoft Defender XDR

An Entra ID app registration with application permissions (admin consent):

* `SecurityAlert.Read.All`: read alerts (`GET /v1.0/security/alerts_v2`)
* `ThreatHunting.Read.All`: Advanced Hunting KQL (`POST /v1.0/security/runHuntingQuery`)
* `SecurityAlert.ReadWrite.All`: only with `"write_back": true`, to set the
  alert's classification and determination from the **analyst's** verdict

Optional: `service_sources` (for example `["microsoftDefenderForEndpoint"]`)
limits which Defender products feed the queue.

### ServiceNow

A ticket opens for each true positive (`create_on`: `agent_true_positive`,
`analyst_true_positive` or `never`). The case id is the ticket's
`correlation_id`, so a retry never opens a duplicate. The analyst's final
verdict is added as a work note; `resolve_on_false_positive: true` also
resolves the ticket when an analyst overrides to false positive. Use table
`incident` on instances without Security Incident Response. Basic auth, a
bearer token, or OAuth client credentials (`client_id`, `client_secret`).

## Agent tools

| Tool | Purpose |
| --- | --- |
| `case_get`, `case_add_evidence`, `case_ask_analyst`, `case_submit_verdict` | Work a case. The case id defaults to the case being investigated. The agent cannot change a verdict an analyst set. |
| `memory_recall`, `memory_propose` | Read approved Knowledge; propose a new fact for review. |
| `siem_list_connectors` and `connector` on `siem_*` tools | Query Splunk (SPL) or Defender (KQL) by connector id. |

## Data and safety

* Cases: `data/cases/CASE-*.json`; Hunter: `data/hunter/H-*.json`; Knowledge:
  `data/knowledge.json`. All written atomically with mode 0600.
* Alert fields, log lines and tool results are treated as untrusted data in
  every prompt; the UI renders them as text only.
* Agent-proposed facts are not used until an analyst approves them.
* Analyst actions (verdicts, answers, knowledge changes) are written to the
  Audit log.
