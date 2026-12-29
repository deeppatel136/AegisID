---
marp: true
theme: default
paginate: true
---

# AegisID
## Identity Attack Detection & Automated Response System on Wazuh 5.0.0
B.Tech Information Technology — Final-Year Project

*Speaker note (0:00–0:20): Introduce the goal: one dashboard, clear evidence explaining WHY an alert fired, and safe, verified automated response.*

---

# 2. The Problem With Raw Windows Logs
- Not every `4624` logon is a human (`Logon Type 5` = background service, `Type 3` = network share).
- Routine events (`4798`, `5379`) create constant noise.
- Treating every `4625` failure as an attack causes alert fatigue & unsafe auto-blocking.
- Missing or loopback IPs (`127.0.0.1`, `::1`) must **never** be blocked.

*Speaker note (0:20–0:50): Show why context and uncertainty matter more than blindly counting failures.*

---

# 3. Wazuh Platform vs. Original AegisID Work
| Provided by Wazuh 5.0.0 | Built by AegisID |
| --- | --- |
| Agent (`1517/TCP`), Manager, OpenSearch 3 | Auditing baseline + minimal Sysmon XML |
| WCS data streams & Sigma engine | Custom rules `AEG-03`–`AEG-06`, `DEMO-01` |
| Alerting monitor framework | `AEG-01`/`AEG-02` + strict-ordering PS1 engine |
| Dashboard & AR dispatch | Record-only AR handler, launcher, 14-scenario tests |

*Speaker note (0:50–1:20): Be transparent — credit Wazuh for the SIEM platform and highlight our original engineering.*

---

# 4. Architecture & Network Isolation
- **Detection**: Windows (`4624`/`4625`/`4720`/`4732`/`4740` + Sysmon `1`) → `1517/TCP TLS` → Wazuh Manager → OpenSearch 3 (`wazuh-events-v5-system-activity`).
- **Response**: AR Monitor (`≤1m`, `per_alert`) → `wazuh-active-responses` queue → Agent → STDIN JSON handler → local confirmed JSONL record.
- **Safety**: Host-Only private lab network; `9200` & `55000` stay internal localhost; NAT for updates only.

*Speaker note (1:20–1:55): Highlight the Wazuh 5.0 shift from 1514/1515 to 1517/TCP and direct Manager-to-Indexer ingestion.*

---

# 5. Collection & Privacy-by-Design
- **Event 4624 Logon Types**: `2` Interactive, `3` Network, `5` Service, `7` Unlock, `10` RDP.
- **Actor vs Target**: `SubjectUserName` (who did it) ≠ `TargetUserName` (who was changed).
- **Minimal Sysmon XML**: Event ID `1` only for PowerShell, `AegisID-Demo.txt`, and `whoami.exe` — avoids leaking sensitive command lines.
- **Timezones**: Stored in **UTC**, displayed in **Asia/Kolkata (IST)**.

*Speaker note (1:55–2:25): Emphasize why minimal Sysmon reduces both storage and privacy risk.*

---

# 6. Detection Scenarios (`AEG-01`–`AEG-06` + `DEMO-01`)
- `AEG-01` (Medium, `T1110`): 5 distinct `4625` in 5m.
- `AEG-02` (High, `T1110`/`T1078`): Matching `4624` **strictly after** 5th failure within +10m.
- `AEG-03` (Medium, `T1136.001`): Account created (`4720`).
- `AEG-04` (High, `T1098`): Added to Administrators SID `S-1-5-32-544` only (`4732`).
- `AEG-05` (Medium, `T1110`): Account lockout (`4740`).
- `AEG-06` (High, `T1059.001`): Unusual parent launching PowerShell (Sysmon `1`).
- `DEMO-01` (Info): Notepad opening `AegisID-Demo.txt` — excluded from threat KPIs.

*Speaker note (2:25–3:00): Mention Wazuh 5.0 issue #438 (`event.code` is string) and #41183 (`LogonType` live check).*

---

# 7. Worked Correlation Example (`09:00`–`09:06 UTC`)
- `101`–`105` (`09:00`–`09:04Z` / `14:30`–`14:34 IST`): 5× `4625` for `student01` (`192.0.2.10`) → **`AEG-01`**.
- `106` (`09:06Z` / `14:36 IST`): Matching `4624` (`logon_type: 3`) → **`AEG-02`**.
- **Negative test (`T04b`)**: Change `106` to `other_user` → **only `AEG-01`** remains (`AEG-02 = 0`).
- **Missing IP (`T08`)**: Routed to `lower-local-only`, containment blocked.

*Speaker note (3:00–3:30): Explain why unordered counting fails on benign service logons or earlier successes.*

---

# 8. Safe Automated Response
- Default: **stateless record-only** (`aegisid-record-response.ps1` via `.cmd` launcher).
- Never executes event text; never weakens global PowerShell `ExecutionPolicy`.
- Deduplicates events; distinguishes **queued request** from **confirmed execution**.
- Optional Windows Firewall containment is **disabled by default** (disposable VM + approval + snapshot + rollback only).

*Speaker note (3:30–4:00): Walk through why queued ≠ executed and how infinite loops are prevented.*

---

# 9. Verified Offline Results (Honest Status)
- **Windows 11 PS 5.1 & Linux pwsh 7.7**: `15/15` offline tests **PASS**; `9/9` AR self-tests **PASS**.
- **Static checks**: `15/15` YAML/JSON/XML/JSONL valid; `2/2` Bash scripts valid; `0` sanitization flags.
- **Scenario coverage (offline)**: `6/6` threats, `1/1` demo, `0/6` benign false positives, `38/38` duplicates skipped.
- **Live Wazuh 5.0.0 VM checks**: **`PENDING`** (hardware verified: 15.7 GB RAM, 12 CPUs, 184.4 GB free on `D:`).

*Speaker note (4:00–4:35): Run `Run-OfflineDemo.ps1` live right here for examiners!*

---

# 10. Limitations, Ethics & Future Work
- **Ethics**: Synthetic RFC 5737 data only; no brute-force or offensive payloads; zero secrets in Git.
- **Current limitation**: Live VirtualBox Wazuh 5.0.0 ingestion & dashboard export pending.
- **Future work**: Complete live VM lab on `D:\VirtualBox VMs\`, Active Directory PDC `4740` monitoring, optional Shuffle SOAR.
- **Repo**: `https://github.com/deeppatel136/AegisID`

*Speaker note (4:35–5:00): Thank examiners and invite viva questions.*
