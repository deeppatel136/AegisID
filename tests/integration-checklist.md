# Live Lab Integration Checklist

Mark each item `[x]` **only** after observing real redacted evidence in your VirtualBox lab. Never pre-check offline!

- [ ] **C1**: Event Viewer `4624` inspected; `Logon Type` identified (`2`, `3`, `5`, `7`, or `10`).
- [ ] **C2**: Laptop RAM, free disk, logical CPUs, virtualization status, Windows edition, and existing VMs recorded in `docs/versions.md`.
- [ ] **C3**: Existing Wazuh version checked (`none`, `4.x`, or `5.x`).
- [ ] **C4**: Private Host-Only network configured, NAT temporary, time sync confirmed, snapshot `S0-Clean-Ubuntu` taken.
- [ ] **C5**: Wazuh `5.0.0` services healthy (`wazuh-indexer`, `wazuh-manager`, `wazuh-dashboard`); snapshot `S1-Wazuh-5.0-Installed` taken.
- [ ] **C6**: Windows agent `5.0.0` enrolled on `1517/TCP`; Active status verified; snapshot `S2-Agent-Enrolled` taken.
- [ ] **C7**: `auditpol` backed up; minimal Sysmon XML installed; `ossec.conf` updated; `whoami.exe` traced from Event Viewer -> Discover.
- [ ] **C8**: Live WCS `_mapping` inspected; `docs/data-dictionary.md` updated for `event.code`, `LogonType` (issue `#41183`), `group.id` (`4732`), and `process.parent.executable` (Sysmon `1`).
- [ ] **C9**: Custom integration promoted `Draft` -> `Test` -> `Custom`; Log test passed; Detector active.
- [ ] **C10**: `AegisID | Identity Monitoring` dashboard built using least-privilege `aegisid_viewer`; KPI counts reconciled manually against Discover.
- [ ] **C11**: `DEMO-01` (`notepad.exe AegisID-Demo.txt`) verified **both** in `Incident Response > Responses` (queued) **and** in `C:\AegisID-Responses\aegisid-responses.jsonl` (confirmed execution).
- [ ] **C12**: Benign false positive documented with root cause, decision, and tuning note.
- [ ] **C13**: Sanitized `.ndjson` dashboard export saved (optional after live verify) and `Check-Sanitization.ps1` passed before Git push.
