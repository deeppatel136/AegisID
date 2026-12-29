# Panel Definitions — `AegisID | Identity Monitoring`

Use actual WCS field names verified against your live `_mapping` (see [../docs/data-dictionary.md](../docs/data-dictionary.md)).

## Global Dashboard Filter Bar

- **Time range** (e.g., `Last 24 hours` / `Last 7 days`, displayed in `Asia/Kolkata`)
- **Endpoint**: `wazuh.agent.name`
- **Account alias**: `user.target.name`
- **Project ID tag**: `wazuh.rule.tags` (`aegisid.id.aeg-01` .. `aeg-06`, `aegisid.id.demo-01`)
- **Severity**: `wazuh.rule.level`
- **Exclude Demo/Synthetic Toggle** (default ON for threat metrics): `NOT wazuh.rule.tags:"aegisid.demo"`

## Top Row — KPI Metric Cards

| Panel Label | Viz Type | Index Pattern | Filter / Query | Aggregation | Caveat / Note |
| --- | --- | --- | --- | --- | --- |
| **Successful Interactive Logons** | Metric | `wazuh-events-v5-system-activity` | `event.code:"4624"` (filter interactive types `2, 7, 10` once live field verified!) | Count | Excludes background service `LogonType 5` once field confirmed (see issue `#41183`). |
| **Failed Sign-In Attempts** | Metric | `wazuh-events-v5-system-activity` | `event.code:"4625"` | Count | Raw events, NOT attack count! |
| **Repeated-Failure Alerts (AEG-01)** | Saved Search / Metric | Alerting UI (or `.opensearch-alerting-alerts*` if permitted) | Monitor name contains `AEG-01` | Count | If Alerting index cannot be charted directly, link to `Explore > Alerting > Alerts`. |
| **Administrator Group Adds (AEG-04)** | Metric | `wazuh-findings-v5-system-activity` | `wazuh.rule.tags:"aegisid.id.aeg-04"` | Count | High-priority review findings (`S-1-5-32-544` only). |
| **Queued AR Requests** | Metric | `wazuh-active-responses` | `wazuh.active_response.name:"aegisid-record-only"` | Count | Counts **queued requests**, NOT confirmed endpoint execution! |

## Middle Row — Trend & Breakdown Charts

| Panel Label | Viz Type | Index Pattern | X-Axis / Split | Y-Axis | Notes |
| --- | --- | --- | --- | --- | --- |
| **Sign-In Trends Over Time** | Line / Stacked Bar | `wazuh-events-v5-system-activity` | Date histogram `@timestamp` + Split by `event.code` (`4624`, `4625`) | Count | Spot failure spikes vs normal login rhythm. |
| **Failed Sign-Ins by Account** | Horizontal Bar | `wazuh-events-v5-system-activity` | Terms `user.target.name` (top 10) | Count of `4625` | Check missing/blank values separately (`missing` bucket). |
| **Logon Type Breakdown** | Donut / Bar | `wazuh-events-v5-system-activity` | Terms on verified `LogonType` field (`VERIFY ON LIVE VM`) | Count | Distinguishes human (`2`, `7`, `10`) vs service (`5`) vs network (`3`). |
| **Findings by Severity** | Vertical Bar | `wazuh-findings-v5-system-activity` | Terms `wazuh.rule.level` (`NOT wazuh.rule.tags:"aegisid.demo"`) | Count | Separates threat findings from `DEMO-01` informational rows. |

## Bottom Row — Investigation Table & Response View

### 1. AegisID Investigation Table (Saved Search embedded in Dashboard)
- **Index**: `wazuh-findings-v5-system-activity`
- **Columns**: `@timestamp` (`IST`), `wazuh.agent.name` (endpoint), `user.target.name` (mask before screenshot!), `source.ip` (when present), `wazuh.rule.tags` (project ID), `wazuh.rule.level` (severity), `event.id` (evidence reference / drill-down key).
- **Drill-down**: Filter **Explore > Discover** on `wazuh-events-v5-system-activity` with `wazuh.agent.name` + time ±10 minutes to inspect the exact supporting events.

### 2. Automated Response View
- **Built-in Wazuh view**: **Security operations > Incident Response > Responses** (`wazuh.active_response.name:aegisid-record-only`) shows request time, target agent, and action name.
- **Limitation & Confirmed Result View**: Wazuh's `wazuh-active-responses` stream does not store custom script rollback status or local write errors automatically. Always inspect the endpoint's protected `C:\AegisID-Responses\aegisid-responses.jsonl` for `action`, `status` (`recorded` / `duplicate_suppressed` / `write_error`), `reason`, and rollback status.
