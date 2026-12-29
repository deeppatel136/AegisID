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
| Active Response handler (`responses/`) | **Generated + Syntax-checked + Offline-tested (Win PS 5.1 & Linux pwsh 7.7)** | `responses/self-test.ps1` passed **9/9** on **both** Linux `pwsh 7.7.1` and student's Windows PowerShell `5.1.26100.10248`. Live Wazuh dispatch PENDING. |
| Correlation helper (`scripts/Invoke-AegisIdCorrelation.ps1`) | **Generated + Syntax-checked + Offline-tested (Win PS 5.1 & Linux pwsh 7.7)** | Fixed PS 7.7 `PSEnumerableBinder` array bug and PS 5.1 UTF-8/checkpoint bug; verified `Loaded=38, SkippedDup=38` on student laptop. Live WCS verification PENDING. |
| 14-scenario offline test suite (`tests/`) | **Generated + Offline-tested (Win PS 5.1 & Linux pwsh 7.7)** | `tests/Run-AegisIdTests.ps1` passed **15/15** offline checks on **both** Linux `pwsh 7.7.1` and student's Windows PowerShell `5.1.26100.10248`; **6** live checks remain `PENDING` in `tests/test-matrix.csv`. |
| Sanitization & static validators (`scripts/`) | **Generated + Offline-tested** | `validate_repo.py` (**15/15** files, 0 errors), `bash -n inspect-ubuntu-lab.sh` & `deploy-wazuh5-rules.sh` (0 errors), `Check-Sanitization.ps1` (**0** flags). |
| Offline viva demo & preflight (`scripts/`) | **Generated + Offline-tested** | `scripts/Run-OfflineDemo.ps1` runs full 5-step synthetic walkthrough cleanly; `scripts/deploy-wazuh5-rules.sh` read-only Wazuh 5.0 preflight helper ready. |
| Offline run evidence (`evidence/offline-runs/`) | **Generated (real offline captures)** | Real script outputs clearly labeled `OFFLINE SYNTHETIC` (NOT live Wazuh screenshots). |
| Dashboard specs (`dashboard/`) | **Generated** | Manual recreation guide, panel definitions, queries. Live `.ndjson` export is PENDING (never fabricated). |
| Reports, complete draft, 10-slide deck & 20 viva Q&As (`reports/`) | **Generated** | Includes full [final-project-report-draft.md](reports/final-project-report-draft.md) and [slides-10-deck.md](reports/slides-10-deck.md); live metrics kept honestly `PENDING`. |

## Student Lab Checkpoints (Unverified Until Redacted Output Returned)

| Checkpoint | Status | What Is Needed |
| --- | --- | --- |
| C1: Event Viewer 4624 Logon Type | **PENDING** | Open Event Viewer > Windows Logs > Security, filter `4624`, report the `Logon Type` number (`2`, `3`, `5`, `7`, or `10`) and what triggered it (no usernames/SIDs/IPs). |
| C2: Laptop hardware & virtualization inventory | **Lab-verified** | Windows 11 Home SL (Build 26300), PS `5.1.26100.10248`, `15.7 GB` RAM, `12` CPUs, `C:` `17.6 GB` free (avoid!), **`D:` `184.4 GB` free** (use `D:`!), VirtualBox `7.2.20`, Task Manager Virtualization = **`Enabled`** (WMI showed `False` likely due to Hyper-V/VBS). |
| C3: Existing Wazuh check | **Lab-verified** | Host laptop has Wazuh Agent & Sysmon `NOT INSTALLED`; existing 1 VirtualBox VM reported as non-Wazuh (will leave untouched and create a fresh VM on `D:\`). |
| C4: VirtualBox Ubuntu 24.04 + Host-Only network + snapshots | **IN PROGRESS** | Download Ubuntu Server 24.04 LTS ISO to `D:\ISOs\`, create `AegisID-Ubuntu-SIEM` in `D:\VirtualBox VMs\` (`4 vCPU`, `8 GB RAM`, `120 GB` dynamic VDI, Adapter 1 Host-Only, Adapter 2 NAT). |
| C5: Wazuh 5.0.0 all-in-one install & health check | **PENDING** | After C4 snapshot `S0-Clean-Ubuntu`. |
| C6: Windows Agent enrollment (`1517/TCP`) | **PENDING** | After C5. |
| C7: Sysmon Event 1 & live WCS field verification | **PENDING** | Verify actual `event.code`, `LogonType` (issue #41183), SID fields, and `wazuh-events-v5-system-activity` mapping. |
| C8: Live detection & dashboard verification | **PENDING** | Promote Draft -> Test -> Custom rules, create detectors & monitors, build dashboard, capture redacted screenshots. |
| C9: Live Active Response (`DEMO-01` & `AEG-04`) | **PENDING** | Confirm queued request in `Incident Response > Responses` AND confirmed script output file. |
| C10: Final evaluation, false-positive review & viva rehearsal | **PENDING** | Populate live columns in `tests/test-matrix.csv` and `reports/evaluation-and-metrics.md`. |

## Blockers

- None for offline work (**all 15/15 tests + 9/9 AR self-tests PASS natively on Windows PowerShell 5.1!**).
- Pending: **C1 (`4624` Logon Type)** and **C4 (Ubuntu Server 24.04 VM setup + Snapshot `S0-Clean-Ubuntu`)**.

## Next Action

Create `AegisID-Ubuntu-SIEM` on **`D:\VirtualBox VMs\`** with Host-Only + NAT networking, install Ubuntu Server 24.04 LTS, take snapshot `S0-Clean-Ubuntu`, and share **Event 4624 Logon Type** (C1) + the VM's Host-Only IP check result.
