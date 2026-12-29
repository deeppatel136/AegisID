# AegisID Architecture — Wazuh 5.0.0

## High-Level Layer Mapping

| Layer | Technology & Responsibility |
| --- | --- |
| **Frontend** | **Wazuh Dashboard** (OpenSearch Dashboards). Hosts `AegisID \| Identity Monitoring`, saved searches, filters, charts, tables, and RBAC views. |
| **Backend** | **Wazuh Manager** (agent communication, normalization engine to WCS, Active Response dispatch) and **Wazuh Indexer Security Analytics & Alerting** (Sigma rule detectors and scheduled monitors). |
| **Database / Search** | **Wazuh Indexer** (OpenSearch 3). Stores JSON documents in managed WCS data streams (`wazuh-events-v5-<category>`, `wazuh-findings-v5-<category>`, `wazuh-active-responses`). No SQL database required. |
| **Endpoint** | Windows 11 lab endpoint with Wazuh Agent, Windows Security Event Log, Advanced Audit Policy, and Microsoft Sysmon (minimal Event ID 1 config). |
| **Rules & Queries** | Wazuh 5.x Sigma rules (YAML), Wazuh Common Schema (WCS), OpenSearch Query DSL (JSON), per-bucket Painless triggers, and AegisID's PowerShell correlation helper. |
| **Response** | Wazuh Active Response monitor (`per_alert`) + Windows batch launcher + PowerShell record-only handler (plus disabled-by-default firewall example). |
| **Infrastructure** | Oracle VirtualBox, Ubuntu Server 24.04 LTS (all-in-one server), private Host-Only lab network, NAT only for package updates, VM snapshots. |

## Lab Topology & Data Flow Diagram

```mermaid
flowchart LR
    subgraph Host["Windows Host Laptop (Host-Only Lab Network)"]
        subgraph WinVM["Disposable Windows 11 Lab VM (LAB-WIN01)"]
            SEC["Windows Security Log\n(4624, 4625, 4720, 4732, 4740)"]
            SYS["Sysmon Operational\n(Event ID 1)"]
            AGT["Wazuh Agent 5.x\n+ ossec.conf"]
            ARBIN["Active Response Handler\n(record-only PS1 + CMD)"]
            ARLOG["Protected Incident Log\n(responses/output/*.jsonl)"]
        end

        subgraph UbuVM["Ubuntu Server 24.04 LTS (All-in-One Wazuh 5.0.0)"]
            MGR["Wazuh Manager\n(1517/TCP TLS, API 55000/TCP)"]
            NORM["Normalization Engine\n(Event -> WCS JSON)"]
            IDX["Wazuh Indexer (OpenSearch 3)\n(9200/TCP TLS)"]
            SA["Security Analytics\n(Sigma Rules + Detectors)"]
            ALT["Alerting Module\n(Per-Bucket & AR Monitors)"]
            DSH["Wazuh Dashboard\n(443/TCP HTTPS)"]
        end
    end

    ANALYST["Analyst Browser\n(Least-Privilege Viewer)"]

    SEC --> AGT
    SYS --> AGT
    AGT -- "1. TLS 1517/TCP" --> MGR
    MGR --> NORM
    NORM -- "2. TLS 9200/TCP" --> IDX
    IDX --> SA
    SA -- "3. Findings" --> IDX
    IDX --> ALT
    ALT -- "4. AR Queue (wazuh-active-responses)" --> MGR
    MGR -- "5. AR Dispatch (1517/TCP)" --> AGT
    AGT -- "6. STDIN JSON" --> ARBIN
    ARBIN -- "7. Local Record" --> ARLOG
    DSH -- "Query Findings/Events" --> IDX
    DSH -- "Agent Mgmt (55000/TCP)" --> MGR
    ANALYST -- "HTTPS 443/TCP (Host-Only)" --> DSH
```

## Sequence Diagram: Event to Confirmed Response

```mermaid
sequenceDiagram
    participant Win as Windows Endpoint (LAB-WIN01)
    participant Agt as Wazuh Agent (wazuh-agentd / execd)
    participant Mgr as Wazuh Manager (5.0.0)
    participant Idx as Wazuh Indexer (OpenSearch 3)
    participant Mon as Alerting AR Monitor (<=1m)
    participant AR as aegisid-record-response.ps1
    participant Dsh as Wazuh Dashboard

    Win->>Agt: Security 4732 (Admin group add) or Sysmon 1 (DEMO-01)
    Agt->>Mgr: Encrypted event over 1517/TCP (HTTPS/TLS)
    Mgr->>Idx: Normalized WCS JSON -> wazuh-events-v5-system-activity
    Idx->>Idx: Security Analytics detector runs custom Sigma rule
    Idx-->>Idx: Writes enriched finding -> wazuh-findings-v5-system-activity
    Mon->>Idx: Polls new findings (By interval: 1 minute)
    Mon->>Idx: Trigger matches (DocumentLevelTrigger, per_alert)
    Mon->>Idx: Queues AR request -> wazuh-active-responses
    Mgr->>Agt: Forwards queued AR command over 1517/TCP
    Agt->>AR: Launches CMD wrapper -> passes JSON via STDIN
    AR->>AR: Validates JSON, checks allowlist & dedup key
    AR-->>Win: Writes minimal JSONL incident record (confirmed result)
    Dsh->>Idx: Analyst inspects Finding, Alert, & AR Request
    Note over Dsh,AR: Queued request != confirmed execution.<br/>Always verify local JSONL record separately.
```

## Two Paths Explained Simply

### 1. Detection Path
1. **Collection**: Windows writes Security events (`4624`, `4625`, `4720`, `4732`, `4740`) and Sysmon Event `1`. The Wazuh agent reads them via `eventchannel`.
2. **Transport**: The agent sends events over TLS port `1517/TCP` to the Wazuh Manager (in Wazuh 5.x, `1517` replaces 4.x's `1514` and `1515`).
3. **Normalization**: The manager's new normalization engine (no Filebeat in 5.0!) transforms XML into **Wazuh Common Schema (WCS)** JSON and writes straight to `wazuh-events-v5-system-activity` on the Indexer.
4. **Detection**: A Security Analytics **Detector** runs custom Sigma rules on a schedule and writes matched **Findings** to `wazuh-findings-v5-system-activity`.
5. **Correlation**: Alerting **Per-Bucket Monitors** evaluate multiple findings over time windows (`AEG-01`, `AEG-02`). For strict ordered sequences on Windows, AegisID also includes a verified PowerShell correlation helper ([scripts/Invoke-AegisIdCorrelation.ps1](../scripts/Invoke-AegisIdCorrelation.ps1)).
6. **Presentation**: Wazuh Dashboard queries the Indexer over `9200/TCP` and displays KPIs, charts, and drill-down tables over `443/TCP`.

### 2. Response Path
1. **Match**: An **Active Response Monitor** (`DocumentLevelTrigger`, interval ≤ 60 seconds, `per_alert` scope) watches `wazuh-findings-v5-system-activity`.
2. **Queue**: Matching findings (`AEG-04` or `DEMO-01`) generate a request written to the `wazuh-active-responses` data stream.
3. **Forward**: The Wazuh Manager reads the queue and delivers the command to the target lab agent over `1517/TCP`.
4. **Execute**: On Windows, `wazuh-execd` runs `aegisid-ar-launcher.cmd`, which pipes STDIN JSON safely into `aegisid-record-response.ps1`.
5. **Confirm**: The script validates input, prevents duplicates, and writes a minimal JSONL record locally. A **queued request** in the dashboard does *not* guarantee execution succeeded — the local record confirms the actual outcome!

## Wazuh 5.x vs. Wazuh 4.x Note

If your existing lab already has **Wazuh 4.x**, **do not mix 4.x and 5.x configs or upgrade silently**. Key differences:
- **Ports**: 4.x uses `1514/TCP` (events) + `1515/TCP` (enrollment); 5.x uses `1517/TCP` for both.
- **Rules**: 4.x uses XML rules in `/var/ossec/etc/rules/local_rules.xml`; 5.x uses YAML Sigma rules in Indexer Content Manager (`Draft` -> `Test` -> `Custom` spaces).
- **Pipeline**: 4.x uses `analysisd` + Filebeat -> `wazuh-alerts-*`; 5.x removes Filebeat and writes directly to `wazuh-events-v5-<category>` and `wazuh-findings-v5-<category>`.
- **Active Response**: 4.x configures `<active-response>` in manager `ossec.conf`; 5.x configures Active Responses in `Explore > Active Responses` and triggers them with Alerting Active Response monitors.

## Role-Based Access Control (RBAC) Plan

Use built-in Wazuh authentication. Create a least-privilege viewer account for live classroom/viva demos so you do not browse as `admin`:

| Role / User | View Events & Findings | Edit Sigma Rules / Detectors | Configure Active Response | Manage Users / Agents |
| --- | --- | --- | --- | --- |
| `admin` (setup only) | Yes | Yes | Yes | Yes |
| `aegisid_analyst` (optional) | Yes | Draft/Test only (if permitted) | No | Read-only |
| `aegisid_viewer` (demo user) | Yes (read-only) | No | No | No |

> Verify exact built-in role mappings in Wazuh Dashboard > **Security** / **User administration** after installation; role names may vary by patch release.
