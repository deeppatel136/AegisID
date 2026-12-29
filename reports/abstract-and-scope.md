# AegisID — Abstract & Project Scope (B.Tech IT Final-Year Project)

## Abstract

Modern organizations rely on Windows identity events to distinguish routine user work from credential abuse and unauthorized privilege changes. However, raw security logs contain high-volume background activity — such as service logons (`4624` Logon Type `5`), group enumerations (`4798`), and cached credential reads (`5379`) — which can overwhelm inexperienced analysts and cause unsafe false-positive blocking.

**AegisID** is an open-source **Identity Attack Detection and Automated Response System** built on **Wazuh 5.0.0** (using its OpenSearch 3-based Indexer, Wazuh Common Schema data streams, Security Analytics Sigma rules, Alerting monitors, Dashboard, and Active Response framework). The project pairs Wazuh's platform capabilities with original student-engineered components: (1) a minimal, privacy-conscious Windows auditing and Sysmon collection baseline; (2) custom detection rules (`AEG-03`–`AEG-06`, `DEMO-01`) mapped to MITRE ATT&CK; (3) multi-event correlation logic (`AEG-01` and `AEG-02`) backed by a strict-ordering PowerShell correlation engine that handles duplicate records, delayed deliveries, missing/loopback IPs, and UTC-to-IST display conversion; (4) an analyst dashboard specification (`AegisID | Identity Monitoring`); (5) a safe, stateless, record-only Active Response handler with deduplication and a disabled-by-default firewall containment example; and (6) a 14-scenario reproducible offline test suite with honest separation between offline and live lab results.

## Problem Statement

1. **Alert Fatigue & Context Loss**: Treating every failed login (`4625`) as an attack or every `4624` as a human sign-in generates false positives and hides genuine sequences.
2. **Unsafe Automation**: Blindly blocking IP addresses on missing, loopback, or unverified events can lock out legitimate administrators or break management connectivity.
3. **Opaque Evidence**: Students and junior analysts often struggle to trace a single event end-to-end from Windows Event Viewer through normalization, detection, correlation, and confirmed response execution.

## Objectives

- Deploy a private, isolated VirtualBox lab running Ubuntu Server 24.04 LTS (Wazuh 5.0.0 all-in-one) and a Windows 11 lab endpoint.
- Clearly distinguish human interactive sign-ins (`Logon Type 2, 7, 10`), network auth (`3`), and routine background services (`5`).
- Implement 6 identity detection scenarios (`AEG-01`–`AEG-06`) plus 1 harmless demo path (`DEMO-01`) excluded from threat metrics.
- Demonstrate safe record-only automated response and verify actual execution separately from queued requests.
- Evaluate detection coverage, benign false positives, and end-to-end latency using transparent denominators (offline vs. live reported separately).

## Limitations & Scope Boundaries

- No custom web app, React/Django backend, MySQL DB, paid cloud service, or AI/LLM model is added to the core system.
- Active Directory domain controller lockouts (`4740`) are documented and tested via synthetic fixtures unless a domain lab is added later.
- Firewall containment is strictly disabled by default and restricted to disposable test VMs.
- Kali Linux and Shuffle SOAR are out of core scope (listed as future work).
