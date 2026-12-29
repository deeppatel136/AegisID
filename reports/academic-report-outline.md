# B.Tech IT Final-Year Project Report Outline — AegisID

1. **Title Page & Certificate** (Institution format, team members, guide name)
2. **Abstract** — Reuse [abstract-and-scope.md](abstract-and-scope.md)
3. **Chapter 1: Introduction**
   - 1.1 Background (Identity attacks & Windows event logs)
   - 1.2 Problem Statement (noise, service logons, unsafe auto-blocking)
   - 1.3 Objectives & Scope (what is in scope vs future work)
4. **Chapter 2: Literature Review & Technology Selection**
   - 2.1 Why Wazuh 5.0.0 vs building a SIEM from scratch vs Wazuh 4.x
   - 2.2 OpenSearch 3 & WCS Data Streams vs relational SQL databases
   - 2.3 Sigma YAML standard vs vendor-locked rules
   - 2.4 Credit table: Wazuh platform capabilities vs original AegisID engineering
5. **Chapter 3: System Architecture & Lab Design**
   - 3.1 Layer Table (Frontend, Backend, Database, Endpoint, Response)
   - 3.2 Mermaid Architecture & Sequence Diagrams (from `docs/architecture.md`)
   - 3.3 Private Host-Only Networking, TLS & Required Ports (`1517/TCP`, `443/TCP`, internal `9200`/`55000`)
   - 3.4 Data Dictionary & Privacy-Preserving Collection (minimal Sysmon XML)
6. **Chapter 4: Implementation**
   - 4.1 Windows Auditing & `Logon Type` Analysis (`2`, `3`, `5`, `7`, `10`)
   - 4.2 Custom Sigma Rules (`AEG-03`–`AEG-06`, `DEMO-01`) & Draft->Test->Custom workflow
   - 4.3 Multi-Event Correlation (`AEG-01` & `AEG-02`): Native monitors + strict-ordering PowerShell helper
   - 4.4 `AegisID | Identity Monitoring` Dashboard & RBAC Least-Privilege Viewer
   - 4.5 Safe Record-Only Active Response Handler & Disabled-by-Default Firewall Example
   - 4.6 Wazuh 5.0.0 Known Issues Encountered (`#41183` & `#438`)
7. **Chapter 5: Testing, Evaluation & False-Positive Analysis**
   - 5.1 14-Scenario Test Plan & Worked Example (`09:00`–`09:06 UTC`)
   - 5.2 Offline Test Results vs Live Lab Results (`tests/test-matrix.csv`)
   - 5.3 Latency & Performance Measurements
   - 5.4 False-Positive Investigation Case Study
8. **Chapter 6: Limitations, Ethics & Future Work**
   - 6.1 Safe lab ethics (no offensive attacks, no public targeting, secret redaction)
   - 6.2 Limitations (standalone vs AD domain, `AEG-02` native bucket ordering limit, manual dashboard export until live)
   - 6.3 Future Work (Active Directory PDC monitoring, Kali purple-team lab, Shuffle SOAR integration)
9. **Chapter 7: Conclusion & References**
   - Official Wazuh 5.0.0, Microsoft Learn, Sysmon, and MITRE ATT&CK references from `docs/versions.md`.
