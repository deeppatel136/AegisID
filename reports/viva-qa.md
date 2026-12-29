# 20 Viva Questions & Easy Answers — AegisID

1. **Why did you choose Wazuh instead of building a SIEM from scratch?**
   - *Answer*: Building reliable log shipping, TLS encryption, indexing, and RBAC takes years. Wazuh 5.0.0 gives a proven open-source SIEM foundation so we could focus our engineering time on identity detections, strict correlation, safe Active Response, testing, and false-positive analysis.
   - *Hinglish*: *Wazuh ne humko solid engine aur storage diya; humne uspe original detection logic, correlation, safe response aur tests banaye.*
2. **What did you build yourself vs. what does Wazuh provide?**
   - *Answer*: Wazuh provides the agent, manager, OpenSearch 3 indexer, Sigma evaluator, Alerting engine, and dashboard UI. We built the Windows auditing & minimal Sysmon config, custom Sigma rules (`AEG-03`–`AEG-06`, `DEMO-01`), monitor definitions, strict-ordering PowerShell correlation helper, record-only Active Response handler & launcher, 14-scenario test suite, data dictionary, dashboard design, and sanitization checker.
3. **Why Wazuh 5.0.0 instead of Wazuh 4.x?**
   - *Answer*: For a fresh install, 5.0.0 (released Dec 2026) is the current release with Wazuh Common Schema (WCS), YAML Sigma rules, direct manager-to-indexer ingestion (no Filebeat), consolidated agent port `1517/TCP`, and Alerting-driven Active Response monitors.
4. **Why is there no SQL database like MySQL in your project?**
   - *Answer*: Security logs are semi-structured, high-volume JSON documents searched by time and text fields. Wazuh Indexer (OpenSearch 3) stores them in managed data streams (`wazuh-events-v5-*`, `wazuh-findings-v5-*`) optimized for time-range filtering and aggregations.
5. **What is the difference between an Event, a Finding, a Monitor Alert, an Incident, and a Response Result?**
   - *Answer*: An **Event** is one raw normalized log line. A **Finding** is an event that matched a Sigma rule. A **Monitor Alert** is triggered by an Alerting monitor (e.g., threshold over time). An **Incident** is an analyst-tracked case combining evidence. A **Response Result** is what the endpoint script actually executed and logged.
6. **Why does Windows Event 4624 alone NOT prove a human signed in?**
   - *Answer*: Because `4624` fires for background services (`Logon Type 5`) and network share access (`Type 3`) too. Human interactive sign-ins are typically `Type 2` (console), `7` (unlock), or `10` (RDP).
7. **Why do you treat Event 4798 and 5379 carefully?**
   - *Answer*: Both happen constantly during normal Windows use (group enumeration and Credential Manager reads). Alone, they are informational noise, not attacks.
8. **How do you distinguish actor from target account in Event 4720 or 4732?**
   - *Answer*: `SubjectUserName` (`user.name`) is the **actor** who made the change; `TargetUserName` / `MemberName` (`user.target.name`) is the **account being created or added**. Mixing them up investigates the wrong person.
9. **Why does AEG-04 check SID `S-1-5-32-544` instead of just the English word "Administrators"?**
   - *Answer*: Built-in group names can be localized on non-English Windows installations, while the well-known SID `S-1-5-32-544` always identifies the built-in local Administrators group.
10. **Why isn't an unordered count of 4625 and 4624 enough for AEG-02?**
    - *Answer*: If a user logged in successfully *first* and then mistyped their password 5 times later, that is NOT a "failures followed by success" sequence. Our PowerShell helper verifies the matching `4624` occurred **strictly after the 5th failure** and within 10 minutes.
11. **What happens if a failed login event has no source IP, or `127.0.0.1`?**
    - *Answer*: It is routed to a separately labeled `lower-local-only` confidence path and is strictly marked **unsuitable for automated blocking**.
12. **Why is automated response record-only by default instead of automatically blocking IPs or disabling accounts?**
    - *Answer*: False positives (typos, stale cached passwords, shared NAT IPs) can lock out real users or sever management access. Safe SIEM engineering proves detection accuracy and safeguards first; containment is disabled by default and restricted to disposable VMs.
13. **What is the difference between a queued Active Response and a confirmed execution?**
    - *Answer*: `wazuh-active-responses` only proves the Indexer **requested** the action. Confirmed execution requires checking the endpoint's local record file (`aegisid-responses.jsonl`) showing `status: recorded` (or any `write_error`).
14. **Why do you use a `.cmd` launcher instead of running `Set-ExecutionPolicy Unrestricted`?**
    - *Answer*: Weakening the system-wide execution policy lowers security for every script on the machine. The `.cmd` launcher passes `-ExecutionPolicy Bypass` strictly for that single Active Response process.
15. **How do you prevent Active Response from triggering an infinite loop?**
    - *Answer*: The local output directory (`C:\AegisID-Responses\`) is NOT fed back as a monitored Security/Sysmon log source, and each event uses a deterministic deduplication key.
16. **Why did you keep `DEMO-01` separate from threat metrics?**
    - *Answer*: Opening `AegisID-Demo.txt` in Notepad is a harmless functional test, not a cyberattack. Tagging it `aegisid.demo` lets us exclude it from threat KPIs and false-positive calculations.
17. **What Wazuh 5.0.0 gotchas did you discover while reading docs/issues?**
    - *Answer*: Two key ones: `event.code` is a keyword string (so numeric Sigma operators like `gt`/`gte` fail lexicographically — issue `#438`), and pre-release issue `#41183` noted `LogonType` being dropped on normalized `4625` events, which we explicitly flag to verify on the live VM.
18. **Why do you store timestamps in UTC but display `Asia/Kolkata`?**
    - *Answer*: UTC avoids daylight-saving and cross-VM clock ambiguity during correlation; `Asia/Kolkata` (`+05:30`) makes timelines readable for Indian analysts during investigation and presentation.
19. **Where is Windows Event 4740 (account lockout) recorded?**
    - *Answer*: On the local machine's Security log for local accounts, and on the Active Directory **PDC Emulator** Domain Controller for domain accounts.
20. **How do you protect privacy and secrets when publishing AegisID on GitHub?**
    - *Answer*: `.gitignore` blocks `.evtx`, keys, passwords, and VM images; all fixtures use anonymous accounts (`student01`) and RFC 5737 IPs (`192.0.2.x`); and `scripts/Check-Sanitization.ps1` scans before pushing.
