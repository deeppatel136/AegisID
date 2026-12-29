# 30-Day Learning Plan & Daily Notes (1–2 Hours/Day)

This schedule turns AegisID from a confusing toolset into concepts you can explain confidently in your viva. Adapt dates to your hardware and college deadlines.

| Days | Milestone | Key Concepts & Hinglish Memory Hook | Evidence Produced |
| --- | --- | --- | --- |
| **1–3** | Foundations & Hardware Check | Authentication (*kaun ho?*), Authorization (*kya allow hai?*), Audit Logs (*CCTV recording*). Open Event Viewer `4624` and read `Logon Type`. | Checkpoint C1 + C2 + C3 redacted output |
| **4–6** | Private Lab Network & Ubuntu | Host-Only network (*private room, bahar se koi nahi aa sakta*) + NAT only for updates + VM snapshots (*game save point*). | Snapshot `S0-Clean-Ubuntu` |
| **7–10** | Wazuh 5.0.0 Install & Agent | Manager, Indexer, Dashboard roles. Why `1517/TCP` replaces `1514`/`1515`. Health checks & RBAC viewer user. | Snapshot `S1-Wazuh-5.0-Installed`, `S2-Agent-Enrolled` |
| **11–13** | Collection & WCS Mapping | `auditpol`, Sysmon Event `1`, avoiding command-line leaks, WCS (`wazuh-events-v5-system-activity`). Trace `whoami.exe` end-to-end. | Updated `docs/data-dictionary.md` (live fields verified) |
| **14–19** | Detections (`AEG-01`–`AEG-06`, `DEMO-01`) | Draft -> Test -> Custom spaces. Single-event Sigma rules vs per-bucket correlation monitors. Why `event.code` is string (`#438`). | Verified rules & monitor screenshots |
| **20–22** | Dashboard & Drill-Down | Building `AegisID \| Identity Monitoring`, checking chart totals vs Discover counts, keeping `DEMO-01`/synthetic out of threat metrics. | Dashboard screenshots + manual count check |
| **23–25** | Safe Automated Response | Queued request vs confirmed execution. Stateless record-only default, allowlisting, loop prevention, CMD launcher without weakening ExecutionPolicy. | `DEMO-01` JSONL record + failure-mode test |
| **26–28** | Test Matrix & False-Positive Study | Run all 14 checks, compare offline vs live results, document a real/simulated benign false positive, measure latency. | Completed `tests/test-matrix.csv` & `reports/evaluation-and-metrics.md` |
| **29–30** | Sanitize, Report & Viva Rehearsal | Run `Check-Sanitization.ps1`, practice 5-minute live demo + offline backup demo, rehearse 20 viva Q&As. | Final Git repo + PDF report + slides |

## Daily Log Template (Copy Below Each Day)

- **Date**: `YYYY-MM-DD`
- **Day / Milestone**:
- **What I ran / built**:
- **One thing I verified**:
- **One error I hit & how I fixed it**:
- **How I would explain today's step in 2 sentences (viva practice)**:
