# Windows Auditing & Event Viewer Guide

## 1. Read-Only Event Viewer Check (Checkpoint C1)

No software installation or admin change is needed for this step:

1. Press `Win + R`, type `eventvwr.msc`, and press Enter.
2. Open **Windows Logs > Security**. (If access is denied, reopen Event Viewer as Administrator.)
3. In the right panel, click **Filter Current Log...**.
4. Enter `4624` in the `<All Event IDs>` box and click **OK**.
5. Click the most recent `4624` event. In the **General** tab, scroll to **New Logon** and read **`Logon Type`** (usually `2`, `3`, `5`, `7`, or `10`).
6. Do **not** share usernames, computer names, SIDs, or IP addresses — only the **Logon Type** number, approximate time, and what you think caused it (e.g., unlocking screen vs background service).

If no `4624` events appear:
- Check the left tree selected **Windows Logs > Security** (not Application or System).
- Check **Time range** in Filter Current Log (set to `Any time` or `Last 7 days`).
- Check permissions (standard non-admin accounts cannot read Security log).
- Check current Audit Policy (below) — do **not** force failed logins!

## 2. Inspect Current Audit Policy (Read-Only, Elevated PowerShell)

```powershell
auditpol /get /category:*
```

Check specifically for these subcategories:
- **Logon** (covers `4624`, `4625`)
- **Account Lockout** (covers `4740`)
- **User Account Management** (covers `4720`)
- **Security Group Management** (covers `4732`)

## 3. Back Up Audit Policy Before Any Change

```powershell
New-Item -ItemType Directory -Force -Path C:\AegisID-Backup | Out-Null
auditpol /backup /file:C:\AegisID-Backup\auditpol-backup.csv
```

## 4. Enable Minimal Required Auditing (Lab VM Only)

Run **only** after taking backup (and snapshot `S2-Agent-Enrolled` on the lab VM):

```powershell
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Account Lockout" /success:enable /failure:enable
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable
auditpol /set /subcategory:"Security Group Management" /success:enable /failure:enable
```

Verify:
```powershell
auditpol /get /subcategory:"Logon","Account Lockout","User Account Management","Security Group Management"
```

## 5. Undo / Restore Original Settings

```powershell
auditpol /restore /file:C:\AegisID-Backup\auditpol-backup.csv
```

## 6. Microsoft Sysmon Installation (Minimal Reviewed Config)

1. Download Sysmon from Microsoft Learn: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
2. Extract to `C:\Tools\Sysmon\`.
3. Install with AegisID's minimal Event ID 1 config ([sysmon-aegisid-minimal.xml](sysmon-aegisid-minimal.xml)):
   ```powershell
   & "C:\Tools\Sysmon\Sysmon64.exe" -accepteula -i "C:\Tools\Sysmon\sysmon-aegisid-minimal.xml"
   ```
   (On ARM64 Windows VMs, use `Sysmon64a.exe`.)
4. Verify:
   ```powershell
   Get-Service Sysmon64
   & "C:\Tools\Sysmon\Sysmon64.exe" -c
   ```
5. Check Event Viewer: **Applications and Services Logs > Microsoft > Windows > Sysmon > Operational**.
