# Presentation Outline (10 Slides) & 5-Minute Demo Script

## 10-Slide Deck Outline with Speaking Notes

1. **Slide 1 — Title: AegisID**
   - *Visual*: Project title, subtitle (*Identity Attack Detection & Automated Response on Wazuh 5.0.0*), team names, guide.
   - *Notes*: Introduce the core promise: open one dashboard, explain *why* an alert fired, and verify what safe action followed.
2. **Slide 2 — The Problem**
   - *Visual*: Raw log noise (`4624` Type 5, `4798`, `5379`) vs real identity risk.
   - *Notes*: Explain why blindly counting failed logins or blocking every IP breaks systems.
3. **Slide 3 — Wazuh Platform vs. Original AegisID Work**
   - *Visual*: Two-column credit table from `README.md`.
   - *Notes*: Be completely transparent with examiners about what Wazuh provides and what we engineered.
4. **Slide 4 — Architecture & Network Isolation**
   - *Visual*: Mermaid diagram from `docs/architecture.md` + `1517/TCP` Host-Only note.
   - *Notes*: Trace both the Detection Path and the Response Path.
5. **Slide 5 — Data Collection & WCS Schema**
   - *Visual*: `Logon Type` table (`2`, `3`, `5`, `7`, `10`) + minimal Sysmon Event `1`.
   - *Notes*: Highlight privacy-by-design (minimal command lines, actor vs target separation).
6. **Slide 6 — Detection Scenarios (`AEG-01`–`AEG-06` + `DEMO-01`)**
   - *Visual*: Summary matrix with MITRE ATT&CK IDs and severities.
   - *Notes*: Mention Draft->Test->Custom promotion and Wazuh 5.0.0 issue `#438` (`event.code` is string).
7. **Slide 7 — Strict Correlation & Uncertainty Handling**
   - *Visual*: `09:00`–`09:06 UTC` worked timeline (`101`–`106`) vs `other_user` negative test.
   - *Notes*: Explain why missing/loopback IPs route to lower-confidence local-only mode with NO blocking.
8. **Slide 8 — Safe Automated Response**
   - *Visual*: Queued request (`wazuh-active-responses`) vs confirmed local JSONL record.
   - *Notes*: Emphasize record-only default, deduplication, no ExecutionPolicy weakening, and disabled-by-default firewall example.
9. **Slide 9 — Testing & Honest Evaluation**
   - *Visual*: Summary of `tests/test-matrix.csv` (offline PASS vs live status — never mix!).
   - *Notes*: Share false-positive check and state denominators cleanly.
10. **Slide 10 — Limitations, Ethics & Future Work**
    - *Visual*: Key lessons learned + roadmap (AD PDC, Shuffle SOAR).
    - *Notes*: Thank examiners and invite questions.

## 5-Minute Live Demonstration Script

- **0:00–0:45**: Show VirtualBox Host-Only isolation & healthy services + log into Wazuh Dashboard as least-privilege `aegisid_viewer`.
- **0:45–1:45**: Open `AegisID | Identity Monitoring`. Point out top KPIs and show `NOT wazuh.rule.tags:aegisid.demo` filter keeping `DEMO-01` out of threat counts.
- **1:45–2:45**: Drill into a `4624` event and read `Logon Type` (explaining human vs service).
- **2:45–4:00**: Trigger harmless **`DEMO-01`** on `LAB-WIN01` (`notepad.exe C:\Lab\AegisID-Demo.txt`). Show the finding arriving, the queued request in `Incident Response > Responses`, and the **confirmed** redacted JSONL record on the VM.
- **4:00–5:00**: Show `Run-AegisIdTests.ps1` passing the 14 offline scenarios (including `AEG-02` ordering and fail-safe AR rejection).

## Labeled Offline Backup Demo (If Live VM Has Issues)

Clearly announce: *"This is our labeled OFFLINE backup demonstration using synthetic fixtures."*
1. Run `pwsh -NoProfile -ExecutionPolicy Bypass -File .\tests\Run-AegisIdTests.ps1`.
2. Run `pwsh -NoProfile -ExecutionPolicy Bypass -File .\responses\self-test.ps1`.
3. Walk through `reports/sample-incident-report-synthetic.md` showing `09:00`–`09:06 UTC` (`14:30`–`14:36 IST`).
