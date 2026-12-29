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
| C1: Event Viewer 4624 Logon Type | **PENDING** | Open Event Viewer > Windows Logs > Security, filter `4624`, report the `Logon Type` number and what triggered it (no usernames/SIDs/IPs). Non-admin shell could not read Security log. |
| C2: Laptop hardware & virtualization inventory | **Lab-verified (follow-up check)** | Windows 11 Home SL (Build 26300), PS `5.1.26100.10248`, `15.7 GB` RAM, `12` CPUs, `C:` `17.6 GB` free (too small for VM), **`D:` `184.4 GB` free** (use `D:` for VMs!), VirtualBox `7.2.20` (1 existing VM). **Verify `HW Virt Enabled: False`** (BIOS VT-x/AMD-V vs Hyper-V/Core Isolation). |
| C3: Existing Wazuh check | **Lab-verified (host)** | Host laptop has Wazuh Agent `NOT INSTALLED` and Sysmon `NOT INSTALLED`. Confirm existing 1 VirtualBox VM does not run Wazuh 4.x. |
| C4: VirtualBox Ubuntu 24.04 + Host-Only network + snapshots | **PENDING** | Store VM on **`D:\`**, confirm virtualization works first. |
| C5: Wazuh 5.0.0 all-in-one install & health check | **PENDING** | After C4. |
| C6: Windows Agent enrollment (`1517/TCP`) | **PENDING** | After C5. |
| C7: Sysmon Event 1 & live WCS field verification | **PENDING** | Verify actual `event.code`, `LogonType` (issue #41183), SID fields, and `wazuh-events-v5-system-activity` mapping. |
| C8: Live detection & dashboard verification | **PENDING** | Promote Draft -> Test -> Custom rules, create detectors & monitors, build dashboard, capture redacted screenshots. |
| C9: Live Active Response (`DEMO-01` & `AEG-04`) | **PENDING** | Confirm queued request in `Incident Response > Responses` AND confirmed script output file. |
| C10: Final evaluation, false-positive review & viva rehearsal | **PENDING** | Populate live columns in `tests/test-matrix.csv` and `reports/evaluation-and-metrics.md`. |

## Blockers

- **Windows PowerShell 5.1 fixes pushed**: Switched JSON test passing from `-InputJson` argv to STDIN (avoids PS 5.1 quote stripping) and hardened checkpoint JSON UTF-8 no-BOM I/O. Waiting for student `git pull` + re-run confirmation.
- Live lab blocked on **C1 (Event 4624 Logon Type)**, verifying **`HW Virt Enabled: False`** (Hyper-V/BIOS), and confirming whether the **1 existing VirtualBox VM** already has Wazuh.

## Next Action

1. Pull latest fixes (`git pull`) and re-run `self-test.ps1` + `Run-AegisIdTests.ps1` in Windows CMD/PowerShell.
2. Check Event `4624` `Logon Type` (C1) and confirm whether VirtualBox virtualization works (and what OS the 1 existing VM runs).
