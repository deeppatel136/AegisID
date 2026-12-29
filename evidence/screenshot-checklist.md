# Screenshot Checklist (For Final Report & Viva)

Capture each screenshot only from the **live lab** (label any offline terminal capture clearly as `OFFLINE TEST`):

1. `01-event-viewer-4624.png` — Event Viewer showing `4624` `Logon Type` (redact user/computer/SID).
2. `02-virtualbox-network.png` — Host-Only adapter settings confirming private lab isolation.
3. `03-wazuh-services-healthy.png` — `systemctl status` showing `wazuh-indexer`, `wazuh-manager`, `wazuh-dashboard` active.
4. `04-agent-active.png` — Windows agent Active on port `1517/TCP`.
5. `05-sysmon-whoami-discover.png` — Harmless `whoami.exe` event traced into `wazuh-events-v5-system-activity`.
6. `06-ruleset-custom-promoted.png` — `aegisid-windows-identity` promoted to `Custom` space.
7. `07-dashboard-overview.png` — `AegisID | Identity Monitoring` opened with least-privilege `aegisid_viewer`.
8. `08-ar-queued-vs-confirmed.png` — Side-by-side: `Incident Response > Responses` (queued) and redacted `aegisid-responses.jsonl` (confirmed `DEMO-01`).
9. `09-offline-tests-pass.png` — Terminal output of `Run-AegisIdTests.ps1` passing all offline checks.
10. `10-sanitization-pass.png` — Terminal output of `Check-Sanitization.ps1`.
