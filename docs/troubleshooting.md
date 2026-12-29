# Troubleshooting Guide — Wazuh 5.0.0 & AegisID

## Quick Triage Order (Follow Top-to-Bottom)

1. **Source**: Is the event visible in Windows Event Viewer (`Security` or `Microsoft-Windows-Sysmon/Operational`)?
2. **Agent**: Is `WazuhSvc` running and connected on `1517/TCP`? Does `ossec.log` show any errors?
3. **Network / Time**: Can the Windows VM reach `<UBUNTU_HOST_ONLY_IP>:1517`? Are both clocks within a few seconds of each other?
4. **Manager -> Indexer**: Are `wazuh-manager` and `wazuh-indexer` healthy? Does the event appear in `wazuh-events-v5-system-activity`?
5. **Detector & Rule**: Is the custom integration promoted from `Draft` -> `Test` -> `Custom`? Is a detector running on `wazuh-events-v5-system-activity`?
6. **Monitor & Active Response**: Is the AR monitor set to `By interval` ≤ 1 minute, `per_alert` scope, and `wazuh-findings-v5-*` index? Did the event happen *after* the monitor was created?

## Common Errors & Fixes

| Symptom | Likely Cause | Fix / Check |
| --- | --- | --- |
| Rule rejected with `400 Bad Request` | `logsource.product` does not match the exact Draft space integration title, OR unknown WCS field name. | Confirm exact integration title and check `_mapping` in OpenSearch. |
| `event.code` range rule never matches `4625` | **Known issue `wazuh-indexer-security-analytics#438`**: `event.code` is a `keyword` (string). | Always use exact string equality (`"4625"`), never `gt`/`gte`/`lt`/`lte`. |
| `LogonType` missing on decoded `4625` | **Known issue `wazuh/wazuh#41183`**: pre-release normalization dropped `LogonType` on 4625. | Inspect one live `4625` JSON document. Fall back to `event.original` regex parsing or the PowerShell correlation helper if needed. |
| Agent fails to enroll / connect | Firewall blocking `1517/TCP`, wrong manager IP, or using old 4.x ports `1514`/`1515`. | Check `Test-NetConnection <UBUNTU_IP> -Port 1517` on Windows and `sudo ufw status` on Ubuntu. |
| `Active response not queued` (HTTP 400) | `Location: Local` requires `wazuh.agent.id` on the finding document. | Confirm the finding contains `wazuh.agent.id`, or use `Defined agent` for the test VM only. |
| AR monitor creates Alert but script never runs (API-created monitor) | Missing `message_template`. | Set `message_template` to `{{ctx.alerts.0.related_doc_ids}}` (Dashboard sets this automatically). |
| AR script skipped with `WARNING: ... is the manager or in the allowlist` | `source.ip` is loopback (`127.0.0.1`, `::1`), `0.0.0.0`, manager IP, or in `<allowlist>`. | Expected safety behavior! Do not disable allowlisting. |
| Dashboard shows old or zero data | Raw events expired, or time picker is in wrong range/timezone, or `wazuh-events-v5-*` vs `wazuh-findings-v5-*` mixed up. | Check Dashboard time picker (`Asia/Kolkata` vs `UTC`) and confirm index pattern. |
| PowerShell script blocked by ExecutionPolicy | System policy restricts `.ps1`. | **Never** run `Set-ExecutionPolicy Unrestricted`. Use the launcher (`aegisid-ar-launcher.cmd`) which passes `-ExecutionPolicy Bypass` only for that single process. |

## Undo / Safe Recovery

When in doubt, **stop** and revert to your clean VirtualBox snapshot (`S1-Wazuh-5.0-Installed` or `S2-Agent-Enrolled`) before making further edits.
