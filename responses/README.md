# AegisID Automated Response (`responses/`)

## Safety Design Principles

1. **Record-only by default**: When a verified `AEG-04` (Administrators group add) or `DEMO-01` (harmless Notepad demo) finding triggers Active Response, the handler writes a **minimal local JSONL incident record** for analyst review.
2. **Never execute event text**: All values from Wazuh's STDIN JSON are treated strictly as untrusted data strings, sanitized and truncated before recording.
3. **Fixed executable & output paths**: The launcher uses absolute fixed Windows paths; it never reads paths from the incoming event.
4. **No system-wide policy weakening**: `aegisid-ar-launcher.cmd` passes `-ExecutionPolicy Bypass` only for that single `powershell.exe` process — never change the machine's global policy.
5. **Loop prevention**: Do **not** add `C:\AegisID-Responses\aegisid-responses.jsonl` as a Windows Security/Sysmon log source feeding back into the `AEG-04`/`DEMO-01` detector!
6. **Duplicate prevention**: Uses a deterministic deduplication key (`project_id|endpoint|event_ref|masked_target`) tracked inside a companion state file (`.seen-keys.txt`).
7. **Queued request != confirmed result**: Wazuh records queued AR requests in `wazuh-active-responses`. Confirmed execution is proven separately by the local JSONL record produced by `aegisid-record-response.ps1`.
8. **Optional firewall containment is DISABLED BY DEFAULT**: See [aegisid-firewall-containment.example.ps1](aegisid-firewall-containment.example.ps1). Never enable on a daily-use laptop.

## Files

- [aegisid-record-response.ps1](aegisid-record-response.ps1) — Wazuh 5.0.0 STDIN JSON stateless handler (supports `-DryRun`, `-OutputDir`, `-InputJson`, and safe error handling).
- [aegisid-ar-launcher.cmd](aegisid-ar-launcher.cmd) — Windows wrapper placed in `C:\Program Files (x86)\ossec-agent\active-response\bin\`.
- [aegisid-firewall-containment.example.ps1](aegisid-firewall-containment.example.ps1) — Disabled-by-default containment decision & rollback helper (disposable VM only).
- [response-config.example.json](response-config.example.json) — Default settings and protected destination list.
- [self-test.ps1](self-test.ps1) — Safe local self-test covering valid `DEMO-01`, `AEG-04`, duplicate suppression, invalid JSON, missing IP, protected IP, and denied write simulation.

## Installing on the Disposable Windows Lab VM (`LAB-WIN01`)

1. Take VirtualBox snapshot `S3-Pre-Response-Test`.
2. Create the protected output directory (elevated PowerShell):
   ```powershell
   New-Item -ItemType Directory -Force -Path C:\AegisID-Responses | Out-Null
   icacls C:\AegisID-Responses /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "Users:(OI)(CI)R"
   ```
   (Grants write only to `SYSTEM` and `Administrators`, and read-only view to standard users/analysts.)
3. Copy `aegisid-ar-launcher.cmd` and `aegisid-record-response.ps1` to `C:\Program Files (x86)\ossec-agent\active-response\bin\`.
4. Run the self-test offline (no live agent change needed):
   ```powershell
   pwsh -NoProfile -ExecutionPolicy Bypass -File .\responses\self-test.ps1
   ```
5. Register `aegisid-record-only` in Wazuh Dashboard (`Explore > Active Responses`) using Executable `aegisid-ar-launcher.cmd`, Location `Local` (or `Defined agent` for test VM), Type `Stateless`.

## Uninstall / Cleanup

See [../docs/backup-rollback.md](../docs/backup-rollback.md#5-remove-aegisid-active-response-handler).
