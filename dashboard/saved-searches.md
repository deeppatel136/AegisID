# Saved Searches & DQL Queries (`dashboard/saved-searches.md`)

Save these searches in **Explore > Discover** so analysts can jump straight from any chart to the supporting documents.

| Saved Search Name | Index Pattern | DQL Query | Purpose |
| --- | --- | --- | --- |
| `AegisID - Identity Events (All)` | `wazuh-events-v5-system-activity` | `event.code:("4624" OR "4625" OR "4720" OR "4732" OR "4740")` | All raw identity events in scope |
| `AegisID - Failed Logons (4625)` | `wazuh-events-v5-system-activity` | `event.code:"4625"` | Drill-down for `AEG-01` / `AEG-02` failures |
| `AegisID - Successful Logons (4624)` | `wazuh-events-v5-system-activity` | `event.code:"4624"` | Verify `LogonType` (`2`, `3`, `5`, `7`, `10`) |
| `AegisID - Sysmon Process Create` | `wazuh-events-v5-system-activity` | `event.dataset:"sysmon" AND event.code:"1"` | Verify `AEG-06` and `DEMO-01` collection |
| `AegisID - Threat Findings (No Demo)` | `wazuh-findings-v5-system-activity` | `wazuh.rule.tags:"aegisid" AND NOT wazuh.rule.tags:"aegisid.demo"` | Clean KPI & evaluation query |
| `AegisID - Demo Findings Only` | `wazuh-findings-v5-system-activity` | `wazuh.rule.tags:"aegisid.demo"` | Separate `DEMO-01` verification view |
| `AegisID - AR Requests` | `wazuh-active-responses` | `wazuh.active_response.name:"aegisid-record-only"` | Queued Active Response dispatch audit |

## Important Reminder on Alerting Counts

In OpenSearch / Wazuh 5.0, Alerting monitor alerts (`AEG-01`, `AEG-02`) live in **Explore > Alerting > Alerts** (`.opensearch-alerting-alerts*`). Depending on RBAC permissions for your least-privilege `aegisid_viewer` role, that index may not be exposed as a standard Discover index pattern — use the built-in **Alerting > Alerts** view and document that limitation honestly if encountered.
