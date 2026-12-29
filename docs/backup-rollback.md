# Backup & Rollback Guide

Never make a risky lab change without a way back. Follow this checklist before every major milestone.

## 1. VirtualBox Snapshots (Preferred Rollback)

| Snapshot Name | VM | Taken Right After |
| --- | --- | --- |
| `S0-Clean-Ubuntu` | Ubuntu 24.04 | OS updates, Host-Only network, time sync |
| `S1-Wazuh-5.0-Installed` | Ubuntu 24.04 | Wazuh 5.0.0 all-in-one healthy |
| `S2-Agent-Enrolled` | Windows Lab VM | Wazuh Agent enrolled, before auditing/Sysmon edits |
| `S3-Pre-Response-Test` | Windows Lab VM | Before enabling Active Response or optional firewall tests |

## 2. Windows Audit Policy Backup & Restore (Elevated PowerShell)

**Backup before changing anything:**
```powershell
New-Item -ItemType Directory -Force -Path C:\AegisID-Backup | Out-Null
auditpol /backup /file:C:\AegisID-Backup\auditpol-backup.csv
```

**Restore original settings:**
```powershell
auditpol /restore /file:C:\AegisID-Backup\auditpol-backup.csv
```

## 3. Wazuh Agent `ossec.conf` Backup & Restore (Elevated PowerShell)

**Backup:**
```powershell
Copy-Item "C:\Program Files (x86)\ossec-agent\ossec.conf" "C:\AegisID-Backup\ossec.conf.bak" -Force
```

**Restore:**
```powershell
Copy-Item "C:\AegisID-Backup\ossec.conf.bak" "C:\Program Files (x86)\ossec-agent\ossec.conf" -Force
Restart-Service -Name WazuhSvc
```

## 4. Uninstall Sysmon (Windows Lab VM Only)

```powershell
& "C:\Tools\Sysmon\Sysmon64.exe" -u force
```

## 5. Remove AegisID Active Response Handler

1. In Wazuh Dashboard (`Explore > Alerting > Monitors`), **disable or delete** the AegisID Active Response monitor first.
2. Delete the Active Response entry in `Explore > Active Responses`.
3. On the Windows lab VM (elevated PowerShell):
   ```powershell
   Remove-Item "C:\Program Files (x86)\ossec-agent\active-response\bin\aegisid-ar-launcher.cmd" -ErrorAction SilentlyContinue
   Remove-Item "C:\Program Files (x86)\ossec-agent\active-response\bin\aegisid-record-response.ps1" -ErrorAction SilentlyContinue
   ```
4. Preserve or remove `C:\AegisID-Responses\` after exporting sanitized evidence.

## 6. Manual Rollback for Optional Windows Firewall Rule (Disposable VM Only)

If the optional disabled-by-default firewall example was ever explicitly enabled during an authorized test:

```powershell
Get-NetFirewallRule -DisplayName "AEGISID-TEMP-BLOCK-*" | Remove-NetFirewallRule
```

Verify removal:
```powershell
Get-NetFirewallRule -DisplayName "AEGISID-TEMP-BLOCK-*"
```
Expected output: empty (no rules returned).

## 7. Local Ubuntu Wazuh Config Backup

Before editing Wazuh server configs, save a timestamped copy locally (do **not** commit to Git):
```bash
sudo tar -czf /root/wazuh-config-backup-$(date +%F).tar.gz /etc/wazuh-indexer /etc/wazuh-dashboard /var/ossec/etc 2>/dev/null
```
(In Wazuh 5.0, verify exact manager config path if `/var/ossec/etc/wazuh-manager.conf` is relocated on your build.)
