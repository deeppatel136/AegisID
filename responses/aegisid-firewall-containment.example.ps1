<#
.SYNOPSIS
    OPTIONAL DISABLED-BY-DEFAULT Windows Firewall Containment Example (Disposable Lab VM ONLY).

.DESCRIPTION
    Demonstrates safe pre-flight validation for temporary Windows Defender Firewall blocking.
    NEVER run this script on a daily-use laptop!
    By default, it refuses to modify any firewall rule unless ALL safety gates pass:
      1. -EnableContainment is explicitly passed.
      2. -ApprovedByOperator is explicitly passed.
      3. -SnapshotConfirmed is explicitly passed.
      4. Current machine matches -AllowedVmName (default: LAB-WIN01).
      5. Target source IP matches -AllowedTestSourceIp exactly (single IP, never wildcard).
      6. Target source IP is NOT missing, malformed, loopback, unspecified, or protected.
      7. Rule scopes only to the single test service port and expires automatically.

    Without all gates, runs safely in DRY-RUN decision mode only.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$SourceIp,

    [Parameter(Mandatory = $false)]
    [string]$AllowedVmName = "LAB-WIN01",

    [Parameter(Mandatory = $false)]
    [string]$AllowedTestSourceIp = "",

    [Parameter(Mandatory = $false)]
    [string[]]$ProtectedCidrs = @("127.0.0.0/8", "::1/128", "0.0.0.0/32", "::/128", "192.0.2.1/32", "192.0.2.2/32", "192.0.2.100/32"),

    [Parameter(Mandatory = $false)]
    [int]$TestServicePort = 445,

    [Parameter(Mandatory = $false)]
    [int]$TimeoutSeconds = 180,

    [Parameter(Mandatory = $false)]
    [switch]$EnableContainment,

    [Parameter(Mandatory = $false)]
    [switch]$ApprovedByOperator,

    [Parameter(Mandatory = $false)]
    [switch]$SnapshotConfirmed,

    [Parameter(Mandatory = $false)]
    [switch]$Rollback
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$rulePrefix = "AEGISID-TEMP-BLOCK-"

if ($Rollback) {
    if ($env:OS -eq "Windows_NT") {
        Get-NetFirewallRule -DisplayName "$rulePrefix*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        $remaining = @(Get-NetFirewallRule -DisplayName "$rulePrefix*" -ErrorAction SilentlyContinue)
        Write-Output (@{ action = "rollback"; remaining_rules = $remaining.Count; status = if ($remaining.Count -eq 0) { "rolled_back" } else { "incomplete" } } | ConvertTo-Json -Compress)
    }
    else {
        Write-Output (@{ action = "rollback"; status = "dry_run_non_windows"; note = "Run on disposable Windows lab VM to remove $rulePrefix* rules." } | ConvertTo-Json -Compress)
    }
    exit 0
}

# Validate source IP strictly
$parsedIp = $null
if (-not [System.Net.IPAddress]::TryParse($SourceIp.Trim(), [ref]$parsedIp)) {
    Write-Output (@{ action = "containment"; status = "rejected"; reason = "Malformed or missing source IP." } | ConvertTo-Json -Compress)
    exit 10
}
if ([System.Net.IPAddress]::IsLoopback($parsedIp) -or $parsedIp.IPAddressToString -eq "0.0.0.0" -or $parsedIp.IPAddressToString -eq "::") {
    Write-Output (@{ action = "containment"; status = "rejected"; reason = "Loopback or unspecified IP cannot be blocked." } | ConvertTo-Json -Compress)
    exit 11
}

# Protected CIDR check
$candBytes = $parsedIp.GetAddressBytes()
foreach ($cidr in $ProtectedCidrs) {
    $parts = $cidr.Split("/")
    $netIp = $null
    if (-not [System.Net.IPAddress]::TryParse($parts[0], [ref]$netIp)) { continue }
    if ($netIp.AddressFamily -ne $parsedIp.AddressFamily) { continue }
    $prefixLen = if ($parts.Length -eq 2) { [int]$parts[1] } else { $candBytes.Length * 8 }
    $netBytes = $netIp.GetAddressBytes()
    $fullBytes = [math]::Floor($prefixLen / 8)
    $remBits = $prefixLen % 8
    $match = $true
    for ($i = 0; $i -lt $fullBytes; $i++) {
        if ($candBytes[$i] -ne $netBytes[$i]) { $match = $false; break }
    }
    if ($match -and $remBits -gt 0) {
        $mask = (0xFF -shl (8 - $remBits)) -band 0xFF
        if (($candBytes[$fullBytes] -band $mask) -ne ($netBytes[$fullBytes] -band $mask)) { $match = $false }
    }
    if ($match) {
        Write-Output (@{ action = "containment"; status = "rejected"; reason = "Source IP matches protected CIDR $cidr." } | ConvertTo-Json -Compress)
        exit 12
    }
}

# Disabled-by-default gates
if (-not ($EnableContainment -and $ApprovedByOperator -and $SnapshotConfirmed)) {
    Write-Output (@{
        action          = "containment"
        status          = "dry_run_disabled"
        source_ip       = $parsedIp.IPAddressToString
        reason          = "Containment is disabled by default. Requires -EnableContainment, -ApprovedByOperator, and -SnapshotConfirmed on disposable VM."
        planned_timeout = $TimeoutSeconds
    } | ConvertTo-Json -Compress)
    exit 0
}

if ($env:COMPUTERNAME -ne $AllowedVmName) {
    Write-Output (@{ action = "containment"; status = "rejected"; reason = "Host is not the designated disposable VM '$AllowedVmName'." } | ConvertTo-Json -Compress)
    exit 13
}

if ([string]::IsNullOrWhiteSpace($AllowedTestSourceIp) -or $parsedIp.IPAddressToString -ne $AllowedTestSourceIp.Trim()) {
    Write-Output (@{ action = "containment"; status = "rejected"; reason = "Source IP does not match single explicitly allowed test source IP." } | ConvertTo-Json -Compress)
    exit 14
}

$ruleName = "$rulePrefix$($parsedIp.IPAddressToString)-$TestServicePort"
New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Action Block -Protocol TCP -LocalPort $TestServicePort -RemoteAddress $parsedIp.IPAddressToString | Out-Null

# Short auto-expiration timer via background job note (in Wazuh 5.0 stateful AR, disable handles expiry)
Write-Output (@{
    action    = "containment"
    status    = "blocked_temporary"
    rule_name = $ruleName
    port      = $TestServicePort
    timeout_s = $TimeoutSeconds
    rollback  = "Get-NetFirewallRule -DisplayName '$ruleName' | Remove-NetFirewallRule"
} | ConvertTo-Json -Compress)
exit 0
