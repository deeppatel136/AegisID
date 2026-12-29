# AegisID Progress Tracker

Last updated: **2026-12-29** (workspace scaffolding session)

## Status Legend

- **Generated**: File created with real contents in the workspace.
- **Syntax-checked**: Parsed cleanly (PowerShell AST, YAML, JSON, XML).
- **Offline-tested**: Executed against synthetic fixtures / self-tests in this Linux workspace (`pwsh 7.7.1`, `python3`).
- **Lab-verified**: Confirmed live on the student's Windows + Ubuntu VirtualBox lab.
- **PENDING**: Waiting for student laptop/VM check or live Wazuh installation.

## Component Status

| Component | Status | Notes / Evidence |
| --- | --- | --- |
| Official Wazuh 5.0.0 docs check | **Verified (online docs)** | Confirmed Wazuh 5.0.0 released 2026-12-15; ports, WCS streams, Sigma format, AR STDIN JSON, and known issues #41183 & #438 logged. |
| Repository docs (`docs/`, `README.md`, `SECURITY.md`) | **Generated** | Complete beginner-friendly English docs; Hinglish mentor cues delivered in chat and `docs/learning-notes.md`. |
| Windows auditing & Sysmon configs (`config/`) | **Generated + Syntax-checked** | Minimal Sysmon XML & `ossec.conf` snippet ready; live apply is PENDING. |
| Sigma detection rules (`detections/rules/`) | **Generated + Syntax-checked** | `AEG-03`..`AEG-06` + `DEMO-01` YAML; Content Manager live validation & WCS field check PENDING. |
| Alerting & Active Response monitors (`detections/monitors/`) | **Generated + Syntax-checked** | `AEG-01`, `AEG-02`, and `AR` JSON definitions; live OpenSearch verification PENDING. |
| Active Response handler (`responses/`) | **Generated + Syntax-checked + Offline-tested** | `responses/self-test.ps1` passed **9/9** checks (`pwsh 7.7.1`). Live Wazuh dispatch PENDING. |
| Correlation helper (`scripts/Invoke-AegisIdCorrelation.ps1`) | **Generated + Syntax-checked + Offline-tested** | Fixed PS 7.7 `PSEnumerableBinder` array conversion bug caught during execution. Live WCS verification PENDING. |
| 14-scenario offline test suite (`tests/`) | **Generated + Offline-tested** | `tests/Run-AegisIdTests.ps1` passed **15/15** offline checks (incl. `T04b`); **6** live checks remain `PENDING` in `tests/test-matrix.csv`. |
| Sanitization & static validators (`scripts/`) | **Generated + Offline-tested** | `validate_repo.py` (**15/15** files, 0 errors), `bash -n inspect-ubuntu-lab.sh` (0 errors), `Check-Sanitization.ps1` (**0** flags). |
| Dashboard specs (`dashboard/`) | **Generated** | Manual recreation guide, panel definitions, queries. Live `.ndjson` export is PENDING (never fabricated). |
| Reports, slides, demo script, 20 viva Q&As (`reports/`) | **Generated** | Resume bullets and live metrics kept honestly labeled as offline / planned until live run. |

## Student Lab Checkpoints (Unverified Until Redacted Output Returned)

| Checkpoint | Status | What Is Needed |
| --- | --- | --- |
| C1: Event Viewer 4624 Logon Type | **PENDING** | Open Event Viewer > Windows Logs > Security, filter `4624`, report the `Logon Type` number and what triggered it (no usernames/SIDs/IPs). |
| C2: Laptop hardware & virtualization inventory | **PENDING** | Run read-only PowerShell check (`scripts/Inspect-WindowsLabReadOnly.ps1` or commands in chat) for RAM, free disk, logical CPUs, virtualization, Windows edition, existing VMs. |
| C3: Existing Wazuh check | **PENDING** | Confirm whether Wazuh 4.x or 5.x is already installed anywhere (VM or Windows agent). |
| C4: VirtualBox Ubuntu 24.04 + Host-Only network + snapshots | **PENDING** | After C2 confirms capacity. |
| C5: Wazuh 5.0.0 all-in-one install & health check | **PENDING** | After C4. |
| C6: Windows Agent enrollment (`1517/TCP`) | **PENDING** | After C5. |
| C7: Sysmon Event 1 & live WCS field verification | **PENDING** | Verify actual `event.code`, `LogonType` (issue #41183), SID fields, and `wazuh-events-v5-system-activity` mapping. |
| C8: Live detection & dashboard verification | **PENDING** | Promote Draft -> Test -> Custom rules, create detectors & monitors, build dashboard, capture redacted screenshots. |
| C9: Live Active Response (`DEMO-01` & `AEG-04`) | **PENDING** | Confirm queued request in `Incident Response > Responses` AND confirmed script output file. |
| C10: Final evaluation, false-positive review & viva rehearsal | **PENDING** | Populate live columns in `tests/test-matrix.csv` and `reports/evaluation-and-metrics.md`. |

## Blockers

- None for offline work.
- Live lab tasks are blocked on **C1 (Event 4624 Logon Type)**, **C2 (Hardware inventory)**, and **C3 (Existing Wazuh status)**.

## Next Action

Complete **Checkpoint C1** (Event 4624 Logon Type) and **Checkpoint C2/C3** (read-only laptop hardware & existing Wazuh check) and share only the redacted summary values.
