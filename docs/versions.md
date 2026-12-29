# Software Versions Inventory

Record the **exact** versions verified in official documentation and installed in your lab. Replace `PENDING` only after running the verification command on the target machine.

| Component | Target / Official Baseline | Exact Installed Version | Verification Status | Verification Command |
| --- | --- | --- | --- | --- |
| **Wazuh Manager** | `5.0.0` (released 2026-12-15) | `PENDING` | Doc-verified only | `/var/ossec/bin/wazuh-manager-control info` |
| **Wazuh Indexer** | `5.0.0` (OpenSearch 3 based) | `PENDING` | Doc-verified only | `curl -sk -u admin https://<IP>:9200` |
| **Wazuh Dashboard** | `5.0.0` | `PENDING` | Doc-verified only | `dpkg -l \| grep wazuh-dashboard` |
| **Wazuh Agent (Windows)** | `5.0.0` (keep aligned with server) | `PENDING` | Doc-verified only | `(Get-Item 'C:\Program Files (x86)\ossec-agent\wazuh-agent.exe').VersionInfo.ProductVersion` |
| **Ubuntu Server** | `24.04 LTS` (64-bit x86_64) | `PENDING` | Supported by 5.0.0 quickstart | `lsb_release -a` |
| **VirtualBox** | Latest supported 7.x | `7.2.20r175154` | Host-verified (1 existing VM) | `VBoxManage --version` |
| **Windows Host Laptop** | Windows 11 | `Windows 11 Home SL (Build 26300)` | Host-verified (15.7 GB RAM, 12 CPUs, C: 17.6 GB free, D: 184.4 GB free; `VirtualizationFirmwareEnabled=False` to check!) | `Inspect-WindowsLabReadOnly.ps1` |
| **Windows Lab VM** | Windows 11 Evaluation/Licensed | `PENDING` | Pending virtualization & RAM decision | `winver` |
| **Microsoft Sysmon** | Latest from Sysinternals | `NOT INSTALLED` | Host-verified | `Sysmon64.exe -c` |
| **PowerShell (Host/VM)** | 5.1 (built-in) and/or 7.x | `5.1.26100.10248` | Host-verified | `$PSVersionTable.PSVersion` |
| **Offline Dev Test Runner** | PowerShell `7.7.1` (Linux x64) | `7.7.1` | Verified in workspace | `pwsh --version` |
| **Offline Validator** | Python `3.12` + `PyYAML` | `3.12` | Verified in workspace | `python3 --version` |

## Official Documentation Checked (2026-12-29)

- Wazuh 5.0.0 Release Notes: https://documentation.wazuh.com/current/release-notes/release-5-0-0.html
- Wazuh 5.0.0 Quickstart: https://documentation.wazuh.com/current/quickstart.html
- Wazuh 5.0.0 Architecture & Ports: https://documentation.wazuh.com/current/getting-started/architecture.html
- Event Categories & Data Streams: https://documentation.wazuh.com/current/user-manual/wazuh-indexer/wazuh-common-schema.html
- Wazuh Sigma Rules: https://documentation.wazuh.com/current/user-manual/wazuh-indexer/wazuh-sigma-rules.html
- Detection Workflow & Per-Bucket Monitor: https://documentation.wazuh.com/current/user-manual/data-analysis/detection-workflow.html
- Alerting Module: https://documentation.wazuh.com/current/user-manual/wazuh-indexer/modules/alerting.html
- Active Response Configuration: https://documentation.wazuh.com/current/user-manual/capabilities/active-response/configuration.html
- Custom Active Response Scripts: https://documentation.wazuh.com/current/user-manual/capabilities/active-response/custom-active-response-scripts.html
- Collecting Logs from Operating Systems: https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/configuring-log-collection/configuration.html
- Microsoft Sysmon: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- MITRE ATT&CK Enterprise: https://attack.mitre.org/techniques/enterprise/

## Notable Wazuh 5.0.0 Known Issues Checked

Track these when testing live on `5.0.0`:
1. **GitHub `wazuh/wazuh#41183`**: Pre-release reports noted Windows normalization dropping `LogonType` on Event `4625` (and certain UAC fields). **Action**: Inspect a live normalized `4625` document in `wazuh-events-v5-system-activity` before relying on `logon_type` inside 5.0 Sigma rules.
2. **GitHub `wazuh/wazuh-indexer-security-analytics#438`**: `event.code` is mapped as `keyword` (string). Using numeric Sigma modifiers (`gt`, `gte`, `lt`, `lte`) compares lexicographically instead of numerically. **Action**: Always match `event.code` with exact string values (e.g., `"4625"`, `"4732"`).
