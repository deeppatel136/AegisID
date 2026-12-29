# AegisID: Identity Attack Detection and Automated Response System

**B.Tech Information Technology — Final-Year Project Report Draft**

> **Transparency Notice:** This draft is **ready for academic review and formatting** with your college template (title page, certificate, guide signature). All **offline** metrics and script outputs reported below are **real verified executions** (run on both Linux PowerShell `7.7.1` and Windows 11 PowerShell `5.1.26100.10248`). Any **live VirtualBox / Wazuh 5.0.0** screenshots, Event `4624` live observations, and end-to-end latencies are explicitly marked **`[PENDING LIVE LAB]`** — no live results have been fabricated.

---

## Abstract

Organizations depend on Windows identity event logs to separate normal user sign-ins from credential guessing, unauthorized account creation, and privilege escalation. However, raw logs contain substantial benign noise—such as background service logons (Event `4624` Logon Type `5`), routine group enumerations (`4798`), and Credential Manager reads (`5379`)—making naive alerting noisy and automatic blocking risky.

**AegisID** is an open-source Identity Attack Detection and Automated Response System designed for **Wazuh 5.0.0** (OpenSearch 3 indexer, Wazuh Common Schema data streams, Security Analytics Sigma rules, Alerting monitors, Dashboard, and Active Response). Alongside Wazuh's platform capabilities, AegisID contributes original engineering: a minimal privacy-preserving Windows auditing and Sysmon XML baseline; custom Sigma rules (`AEG-03`–`AEG-06`, `DEMO-01`) mapped to MITRE ATT&CK; multi-event correlation monitors (`AEG-01`, `AEG-02`) paired with a strict-ordering PowerShell correlation engine supporting WCS adaptation, persistent checkpointing, deduplication, and UTC-to-IST display conversion; a dashboard specification (`AegisID | Identity Monitoring`); a safe stateless record-only Active Response handler with a disabled-by-default firewall containment extension; and an automated 14-scenario offline test suite passing **15/15** checks on both **Linux PowerShell 7.7.1** and **Windows PowerShell 5.1.26100.10248** (with **9/9** Active Response self-tests passing and **6** live Wazuh checks honestly marked `PENDING`).

---

## Chapter 1: Introduction

### 1.1 Background
Identity-based intrusions rarely start with complex exploits; they frequently abuse authentication prompts, valid credentials, local administrator group membership, or unusual script launches. Monitoring Windows Security and Sysmon logs through a Security Information and Event Management (SIEM) platform enables analysts to inspect evidence systematically instead of reacting blindly.

### 1.2 Problem Statement
1. **Misinterpreting routine events**: Event `4624` fires for background services (`Logon Type 5`) and network file shares (`Type 3`), not solely human logins. Events `4798` and `5379` occur routinely during everyday Windows operation.
2. **Unsafe automated response**: Blocking IP addresses when a source IP is missing, loopback (`127.0.0.1`), or shared risks locking out administrators or breaking remote management.
3. **Weak auditability**: Treating a queued Active Response request as confirmed execution hides script failures, permission errors, and duplicate runs.

### 1.3 Objectives
- Target **Wazuh 5.0.0** on a private VirtualBox Host-Only lab (`Ubuntu Server 24.04 LTS` + Windows 11 lab endpoint).
- Define 6 identity detection scenarios (`AEG-01`–`AEG-06`) plus 1 harmless demo trigger (`DEMO-01`) excluded from threat metrics.
- Build original correlation, safe response, validation, and testing components runnable offline before live lab deployment.
- Evaluate deterministic scenario coverage, benign false positives, duplicate suppression, and fail-safe response guards transparently.

---

## Chapter 2: Literature Review & Technology Choices

### 2.1 Wazuh 5.0.0 Platform Capabilities vs. Original AegisID Work

| Layer | Provided by Wazuh 5.0.0 | Original AegisID Engineering |
| --- | --- | --- |
| Log Shipping & TLS | Wazuh Agent (`1517/TCP`) & Manager | Windows `auditpol` guide, minimal Sysmon XML, `ossec.conf` snippet |
| Storage & Search | Wazuh Indexer (OpenSearch 3) & WCS | Windows-to-WCS data dictionary (`docs/data-dictionary.md`) |
| Single-Event Detection | Security Analytics Sigma engine | Custom rules `AEG-03`–`AEG-06`, `DEMO-01` & MITRE mapping |
| Correlation | Alerting Per-Bucket Monitors | `AEG-01` & `AEG-02` JSON definitions + strict-ordering PowerShell helper (`Invoke-AegisIdCorrelation.ps1`) |
| Visualization | Wazuh Dashboard | `AegisID \| Identity Monitoring` design, KPIs & drill-down queries |
| Response | Active Response monitor & `wazuh-execd` | Safe STDIN JSON record-only handler, `.cmd` launcher, dedup, disabled-by-default firewall example |
| Verification | — | 14-scenario test runner, AR self-test, 5-min offline demo script, sanitization scanner, report & viva pack |

### 2.2 Why Wazuh 5.0.0 and OpenSearch 3 (No SQL Database)
- **Wazuh 5.0.0** (released 15 Dec 2026) adopts the **Wazuh Common Schema (WCS)**, **Sigma YAML** rules, direct Manager-to-Indexer ingestion (removing Filebeat), consolidated agent port **`1517/TCP`** (replacing 4.x's `1514`/`1515`), and Alerting-driven Active Response monitors.
- **OpenSearch 3** stores semi-structured JSON documents in managed data streams (`wazuh-events-v5-system-activity`, `wazuh-findings-v5-system-activity`, `wazuh-active-responses`), optimizing time-range filtering and aggregations without a separate SQL database.
- **Scope discipline**: No custom React website, Django API, MySQL database, paid cloud service, or AI model is added to the core project.

### 2.3 Notable Wazuh 5.0.0 Compatibility Findings
1. **GitHub `wazuh/wazuh-indexer-security-analytics#438`**: `event.code` is mapped as `keyword` (string). Numeric Sigma modifiers (`gt`, `gte`, `lt`, `lte`) perform lexicographic string comparison. AegisID always uses exact string equality (`"4625"`, `"4732"`, `"4740"`, `"1"`).
2. **GitHub `wazuh/wazuh#41183`**: Pre-release reports noted Windows normalization dropping `LogonType` on Event `4625`. AegisID documents this field as `VERIFY ON LIVE VM` in `docs/data-dictionary.md`.

---

## Chapter 3: System Architecture & Lab Design

```mermaid
flowchart LR
    subgraph Win["Windows Lab Endpoint (LAB-WIN01)"]
        SEC["Security Log\n(4624, 4625, 4720, 4732, 4740)"]
        SYS["Sysmon Event 1\n(Minimal XML)"]
        AGT["Wazuh Agent 5.x"]
        AR["aegisid-record-response.ps1\n(via CMD launcher)"]
        LOG["Protected JSONL\n(Confirmed Outcome)"]
    end
    subgraph Ubu["Ubuntu 24.04 LTS (All-in-One Wazuh 5.0.0)"]
        MGR["Wazuh Manager\n(1517/TCP, API 55000)"]
        IDX["Wazuh Indexer\n(OpenSearch 3, 9200/TCP)"]
        DSH["Wazuh Dashboard\n(443/TCP HTTPS)"]
    end
    SEC --> AGT
    SYS --> AGT
    AGT -- "TLS 1517/TCP" --> MGR
    MGR -- "WCS JSON" --> IDX
    IDX -- "AR Queue" --> MGR
    MGR -- "AR Dispatch" --> AGT
    AGT -- "STDIN JSON" --> AR
    AR --> LOG
    DSH --> IDX
```

### 3.1 Measured Host Hardware Readiness (Redacted)
Measured using `scripts/Inspect-WindowsLabReadOnly.ps1` on the student's laptop:
- **OS & PowerShell**: Windows 11 Home Single Language (Build `26300`), Windows PowerShell `5.1.26100.10248`
- **Compute & Memory**: `15.7 GB` RAM, `12` logical processors, Task Manager Virtualization = `Enabled`
- **Storage**: `C:` = `17.6 GB` free (unsuitable for VMs); **`D:` = `184.4 GB` free** (recommended location for `D:\VirtualBox VMs\`)
- **Hypervisor**: Oracle VirtualBox `7.2.20` (`1` existing non-Wazuh VM untouched)
- **Existing Wazuh/Sysmon on host**: Not installed (clean target for Wazuh `5.0.0`)

### 3.2 Network Security & Ports
- **Host-Only private network** for `443/TCP` (Dashboard), `1517/TCP` (Agents), and optional `22/TCP` (SSH).
- **Internal localhost only** for `9200/TCP` (Indexer API) and `55000/TCP` (Manager API).
- **NAT adapter** used strictly temporarily for package installation and updates.

---

## Chapter 4: Implementation

### 4.1 Detection Scenarios (`AEG-01`–`AEG-06` + `DEMO-01`)

| Project ID | Event Source | Core Condition | Severity | MITRE ATT&CK |
| --- | --- | --- | --- | --- |
| `AEG-01` | Security `4625` | ≥ 5 distinct failures in 5m (same host, domain, user, reliable source IP) | Medium | `T1110` |
| `AEG-02` | `4625` → `4624` | Matching `4624` **strictly after 5th failure** within +10m; excludes Type `5` service logons | High | `T1110`, `T1078` |
| `AEG-03` | Security `4720` | User account created (actor vs target separated) | Medium | `T1136.001` |
| `AEG-04` | Security `4732` | Member added to built-in Administrators SID `S-1-5-32-544` only | High | `T1098` |
| `AEG-05` | Security `4740` | Account locked out (local SAM vs AD PDC Emulator documented) | Medium | `T1110` |
| `AEG-06` | Sysmon `1` | PowerShell launched from unusual parent (normal launches excluded) | High | `T1059.001` |
| `DEMO-01` | Sysmon `1` | Notepad opens `AegisID-Demo.txt` (excluded from threat KPIs via `aegisid.demo`) | Informational | None |

### 4.2 Strict-Ordering Correlation Helper & WCS Adapter
Because a single Painless bucket aggregation over `min`/`max(@timestamp)` cannot prove that a `4624` followed specifically the **5th** failure in strict order, AegisID implements `scripts/Invoke-AegisIdCorrelation.ps1`:
- Accepts both synthetic JSONL fixtures and WCS-shaped events (`-InputFormat Wcs`).
- Deduplicates by `(endpoint, channel, record_id)` using a UTF-8 no-BOM persistent checkpoint file.
- Sorts incoming batches by UTC event time (handling delayed/out-of-order deliveries).
- Routes missing, loopback (`127.0.0.1`, `::1`), and unspecified (`0.0.0.0`, `::`) source IPs into a lower-confidence `lower-local-only` path marked unsuitable for containment.
- Converts UTC timestamps to `Asia/Kolkata` (`IST`, `+05:30`) for analyst display.

### 4.3 Safe Automated Response
- **Default**: Stateless **record-only** handler (`responses/aegisid-record-response.ps1`) triggered via `responses/aegisid-ar-launcher.cmd` (passes `-ExecutionPolicy Bypass` only for that single process; never weakens system policy).
- **Safeguards**: Reads JSON via STDIN (never executes event text), uses fixed paths, masks accounts (`st***1`), suppresses duplicates, protects output directory ACLs, prevents feedback loops, and distinguishes **queued requests** from **confirmed local execution**.
- **Optional extension**: `responses/aegisid-firewall-containment.example.ps1` is **disabled by default** and refuses to act without explicit approval, snapshot confirmation, disposable VM name match, single test IP match, and protected-CIDR verification.

### 4.4 Cross-Platform Bugs Caught & Fixed During Testing
1. **PowerShell 7.7 `PSEnumerableBinder` exception** on `@($list)` inside `[ordered]@{}` → fixed with explicit `.ToArray()`.
2. **Windows PowerShell 5.1 CLI quote-stripping** on `-InputJson '{"command":...}'` → fixed by piping JSON over **STDIN** (matching Wazuh 5.0.0's real runtime contract).
3. **Windows PowerShell 5.1 checkpoint UTF-8 BOM / property extraction** → fixed with `[System.IO.File]::WriteAllText`/`ReadAllText` (UTF-8 no-BOM) and explicit property extraction.

---

## Chapter 5: Testing, Evaluation & False-Positive Investigation

### 5.1 Offline Verification Results (Measured — Real Script Execution)
Verified on **both** Linux PowerShell `7.7.1` AND the student's Windows 11 PowerShell `5.1.26100.10248`:

| Metric | Denominator / Basis | Offline Result | Live Wazuh 5.0.0 Lab |
| --- | --- | --- | --- |
| Static syntax validation (`validate_repo.py`) | 15 YAML/JSON/XML/JSONL files | **15 / 15 valid** (`0` errors) | N/A |
| Bash syntax check (`bash -n`) | `inspect-ubuntu-lab.sh`, `deploy-wazuh5-rules.sh` | **2 / 2 valid** (`0` errors) | N/A |
| Active Response self-test (`self-test.ps1`) | 9 assertions | **9 / 9 PASS** (Win PS 5.1 & Linux pwsh 7.7) | `PENDING` |
| Offline test suite (`Run-AegisIdTests.ps1`) | 15 scenario assertions (T01–T14 + T04b) | **15 / 15 PASS** (Win PS 5.1 & Linux pwsh 7.7) | `PENDING` |
| Defined scenario coverage (`AEG-01`–`AEG-06`) | 6 scenarios | **6 / 6** detected offline | `PENDING` |
| Benign false positives | 6 negative groups | **0 / 6** false alerts offline | `PENDING` |
| Duplicate suppression (checkpoint replay) | 38 replayed events | **0** extra alerts (`38/38` skipped) | `PENDING` |
| Secret/IP redaction (`Check-Sanitization.ps1`) | Entire repo (60+ files) | **0 flags** | N/A |

*(No machine-learning "model accuracy" score is reported because AegisID is a deterministic rule-and-correlation system.)*

### 5.2 Worked Example (`09:00`–`09:06 UTC` = `14:30`–`14:36 IST`)
Five synthetic `4625` failures (`record_id` `101`–`105`) for `LAB\student01` from `192.0.2.10` (`logon_type: 3`) raise one **`AEG-01` (Medium)** at `09:04Z`. A matching `4624` (`record_id` `106`, `logon_type: 3`) at `09:06Z` raises one **`AEG-02` (High)**. Changing `106`'s target user to `other_user` (`T04b`) leaves **only `AEG-01` (`AEG-02 = 0`)**. Full synthetic report: [sample-incident-report-synthetic.md](sample-incident-report-synthetic.md).

### 5.3 False-Positive Investigation Case Study (`OFFLINE/SYNTHETIC`)
- **Scenario**: `T05` (`student_late`, `192.0.2.20`) triggers `AEG-01` after 5 failed logons (`10:01`–`10:05Z`), accompanied by a `4624` **before** the failures (`10:00Z`), a **background service logon** (`logon_type: 5` at `10:07Z`), and a **late success** (`10:16Z`, beyond +10 min).
- **Root-Cause Analysis**: Naive unordered counting would wrongly raise a High-severity `AEG-02` compromise-review alert on a service account startup or unrelated earlier login.
- **Outcome**: AegisID properly raised `AEG-01` only (`AEG-02 = 0`), preserving analyst focus while documenting uncertainty (*typos or stale cached credentials remain plausible causes*).

### 5.4 Live Lab Evidence Placeholders
- `[PENDING LIVE LAB]` — Screenshot of Event Viewer `4624` `Logon Type` (Checkpoint C1)
- `[PENDING LIVE LAB]` — Ubuntu 24.04 + Wazuh 5.0.0 services healthy & Windows agent active on `1517/TCP`
- `[PENDING LIVE LAB]` — End-to-end event → finding → AR request → confirmed JSONL latency table
- `[PENDING LIVE LAB]` — Verified `AegisID | Identity Monitoring` dashboard screenshot (using `aegisid_viewer`)

---

## Chapter 6: Ethics, Limitations & Future Work

- **Ethics & Safety**: Zero brute-force traffic, credential dumping, intentional lockouts, or public-target scanning. All committed fixtures use anonymous identifiers (`student01`, `LAB-WIN01`) and RFC 5737 documentation IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`).
- **Limitations**: Live Wazuh 5.0.0 VM ingestion, `LogonType` preservation (`#41183`), and dashboard `.ndjson` export remain pending until VirtualBox setup is executed. Domain-controller lockouts (`4740` on PDC Emulator) are modeled via fixtures rather than a live AD lab.
- **Future Work**: Deploy Ubuntu Server 24.04 + Wazuh 5.0.0 on `D:\VirtualBox VMs\`; verify live WCS field mappings; export sanitized dashboard saved objects; optionally integrate an Active Directory lab, Kali Linux purple-team testing in an isolated subnet, and Shuffle SOAR orchestration.

---

## Chapter 7: Conclusion & References

AegisID demonstrates that identity monitoring becomes practical, explainable, and safe when combined with strict event ordering, explicit uncertainty labels, least-privilege views, and guarded automation.

### Verified Official References
1. Wazuh 5.0.0 Release Notes — https://documentation.wazuh.com/current/release-notes/release-5-0-0.html
2. Wazuh 5.0.0 Quickstart — https://documentation.wazuh.com/current/quickstart.html
3. Wazuh Architecture & Required Ports — https://documentation.wazuh.com/current/getting-started/architecture.html
4. Wazuh Event Categories & Data Streams — https://documentation.wazuh.com/current/user-manual/wazuh-indexer/wazuh-common-schema.html
5. Wazuh Sigma Rules — https://documentation.wazuh.com/current/user-manual/wazuh-indexer/wazuh-sigma-rules.html
6. Wazuh Detection Workflow & Per-Bucket Monitor — https://documentation.wazuh.com/current/user-manual/data-analysis/detection-workflow.html
7. Wazuh Alerting Module — https://documentation.wazuh.com/current/user-manual/wazuh-indexer/modules/alerting.html
8. Wazuh Active Response Configuration & Scripts — https://documentation.wazuh.com/current/user-manual/capabilities/active-response/configuration.html
9. Custom Active Response Scripts — https://documentation.wazuh.com/current/user-manual/capabilities/active-response/custom-active-response-scripts.html
10. Microsoft Sysmon — https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
11. MITRE ATT&CK Enterprise — https://attack.mitre.org/techniques/enterprise/
