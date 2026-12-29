<#
.SYNOPSIS
    Read-only Windows laptop/VM hardware, virtualization, Event 4624, and Wazuh check.
    Outputs a REDACTED summary safe to share during mentoring checkpoints C1-C3.
    Does NOT collect credentials, tokens, usernames, SIDs, or private IP addresses.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "SilentlyContinue"
Write-Host "=== AegisID Read-Only Windows Lab Inventory (Redacted) ===" -ForegroundColor Cyan

# 1. OS & Hardware
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$ramGb = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
$virtEnabled = $cpu.VirtualizationFirmwareEnabled

Write-Host "Windows Edition : $($os.Caption) (Build $($os.BuildNumber))"
Write-Host "PowerShell Ver  : $($PSVersionTable.PSVersion)"
Write-Host "Installed RAM   : $ramGb GB"
Write-Host "Logical CPUs    : $($cs.NumberOfLogicalProcessors)"
Write-Host "HW Virt Enabled : $virtEnabled"

# 2. Free disk per local filesystem drive (no volume labels)
Get-PSDrive -PSProvider FileSystem | Where-Object { $null -ne $_.Free } | ForEach-Object {
    $freeGb = [math]::Round($_.Free / 1GB, 1)
    Write-Host "Drive $($_.Name): Free Space = $freeGb GB"
}

# 3. VirtualBox check
$vbox = Get-Command VBoxManage -ErrorAction SilentlyContinue
if (-not $vbox -and (Test-Path "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe")) {
    $vboxPath = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
}
elseif ($vbox) {
    $vboxPath = $vbox.Source
}
else {
    $vboxPath = ""
}
if ($vboxPath) {
    Write-Host "VirtualBox Ver  : $(& $vboxPath --version)"
    Write-Host "Existing VMs    : $(@(& $vboxPath list vms).Count) VM(s) registered"
}
else {
    Write-Host "VirtualBox Ver  : NOT FOUND in default path"
}

# 4. Existing Wazuh agent check
$wazuhSvc = Get-Service -Name WazuhSvc -ErrorAction SilentlyContinue
if ($wazuhSvc) {
    $exePath = "C:\Program Files (x86)\ossec-agent\wazuh-agent.exe"
    $ver = if (Test-Path $exePath) { (Get-Item $exePath).VersionInfo.ProductVersion } else { "unknown" }
    Write-Host "Wazuh Agent Svc : $($wazuhSvc.Status) (Version: $ver)"
}
else {
    Write-Host "Wazuh Agent Svc : NOT INSTALLED"
}

# 5. Sysmon check
$sysmonSvc = Get-Service -Name Sysmon64,Sysmon -ErrorAction SilentlyContinue | Select-Object -First 1
if ($sysmonSvc) {
    Write-Host "Sysmon Service  : $($sysmonSvc.Name) = $($sysmonSvc.Status)"
}
else {
    Write-Host "Sysmon Service  : NOT INSTALLED"
}

# 6. Latest Event 4624 Logon Type (requires elevated shell to read Security log)
try {
    $evt = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624 } -MaxEvents 1 -ErrorAction Stop
    $xml = [xml]$evt.ToXml()
    $lt = ($xml.Event.EventData.Data | Where-Object { $_.Name -eq 'LogonType' }).'#text'
    Write-Host "Latest 4624     : TimeUTC=$($evt.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')) | LogonType=$lt (usernames/SIDs/IPs omitted)"
}
catch {
    Write-Host "Latest 4624     : UNABLE TO READ (run PowerShell as Administrator or check auditing)"
}

Write-Host "=== Done (No changes made) ===" -ForegroundColor Cyan
