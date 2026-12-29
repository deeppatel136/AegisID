<#
.SYNOPSIS
    AegisID Record-Only Active Response Handler for Wazuh 5.0.0.

.DESCRIPTION
    Reads a Wazuh 5.0.0 Active Response JSON payload from STDIN (or -InputJson for tests),
    validates structure and eligibility (AEG-04 and DEMO-01), prevents duplicate records,
    masks account identifiers, rejects unsafe/untrusted execution patterns, and writes a
    minimal JSONL incident record to a protected local directory.

    NEVER executes text from incoming events as a command.
    Compatible with Windows PowerShell 5.1 and PowerShell 7+.

.PARAMETER InputJson
    Optional JSON string for offline self-tests. If omitted, reads from STDIN.

.PARAMETER OutputDir
    Fixed destination directory for incident records (default: C:\AegisID-Responses on Windows).

.PARAMETER DryRun
    Validate and emit the record object without writing files to disk.

.PARAMETER ConfigPath
    Optional path to response-config.example.json for protected CIDR checks.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$InputJson = "",

    [Parameter(Mandatory = $false)]
    [string]$OutputDir = "",

    [Parameter(Mandatory = $false)]
    [switch]$DryRun,

    [Parameter(Mandatory = $false)]
    [string]$ConfigPath = "",

    [Parameter(Mandatory = $false)]
    [switch]$EvaluateContainmentDecision
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Fixed default directory (never derived from incoming event JSON)
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    if ($env:OS -eq "Windows_NT") {
        $OutputDir = "C:\AegisID-Responses"
    }
    else {
        $OutputDir = Join-Path (Join-Path $PSScriptRoot "output") "local"
    }
}

function ConvertTo-MaskedAccount {
    param([string]$Account)
    if ([string]::IsNullOrWhiteSpace($Account) -or $Account -eq "-" -or $Account -eq "N/A") {
        return "UNKNOWN"
    }
    $clean = $Account.Trim()
    # Keep max length bounded and strip control characters
    $clean = ($clean -replace "[\x00-\x1F\x7F]", "")
    if ($clean.Length -le 2) {
        return ("*" * $clean.Length)
    }
    $prefix = $clean.Substring(0, 2)
    $suffix = $clean.Substring($clean.Length - 1, 1)
    return ("{0}***{1}" -f $prefix, $suffix)
}

function Get-NestedValue {
    param(
        [object]$Object,
        [string[]]$Path
    )
    $cur = $Object
    foreach ($segment in $Path) {
        if ($null -eq $cur) {
            return $null
        }
        if ($cur -is [System.Collections.IDictionary]) {
            if ($cur.Contains($segment)) {
                $cur = $cur[$segment]
            }
            else {
                return $null
            }
        }
        else {
            $prop = $cur.PSObject.Properties[$segment]
            if ($null -ne $prop) {
                $cur = $prop.Value
            }
            else {
                return $null
            }
        }
    }
    return $cur
}

function Test-IsUnsafeOrPlaceholderIp {
    param([string]$Ip)
    if ([string]::IsNullOrWhiteSpace($Ip) -or $Ip -eq "-" -or $Ip -eq "N/A") {
        return $true
    }
    $trimmed = $Ip.Trim()
    $parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($trimmed, [ref]$parsed)) {
        return $true
    }
    $ipStr = $parsed.IPAddressToString
    if ([System.Net.IPAddress]::IsLoopback($parsed)) {
        return $true
    }
    if ($ipStr -eq "0.0.0.0" -or $ipStr -eq "::") {
        return $true
    }
    return $false
}

function Test-IpInProtectedList {
    param(
        [string]$Ip,
        [string[]]$ProtectedCidrs
    )
    if (Test-IsUnsafeOrPlaceholderIp -Ip $Ip) {
        return $true
    }
    $candidate = [System.Net.IPAddress]::Parse($Ip.Trim())
    $candBytes = $candidate.GetAddressBytes()

    foreach ($cidr in $ProtectedCidrs) {
        if ([string]::IsNullOrWhiteSpace($cidr)) { continue }
        $parts = $cidr.Split("/")
        $netIp = $null
        if (-not [System.Net.IPAddress]::TryParse($parts[0], [ref]$netIp)) { continue }
        if ($netIp.AddressFamily -ne $candidate.AddressFamily) { continue }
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
            if (($candBytes[$fullBytes] -band $mask) -ne ($netBytes[$fullBytes] -band $mask)) {
                $match = $false
            }
        }
        if ($match) { return $true }
    }
    return $false
}

function Resolve-ProjectId {
    param([object]$Payload)
    $explicitId = Get-NestedValue -Object $Payload -Path @("aegisid", "project_id")
    if (-not [string]::IsNullOrWhiteSpace([string]$explicitId)) {
        return ([string]$explicitId).ToUpperInvariant()
    }
    $tags = Get-NestedValue -Object $Payload -Path @("wazuh", "rule", "tags")
    if ($null -ne $tags) {
        foreach ($tag in @($tags)) {
            $t = ([string]$tag).ToLowerInvariant()
            if ($t -eq "aegisid.id.aeg-04") { return "AEG-04" }
            if ($t -eq "aegisid.id.demo-01") { return "DEMO-01" }
        }
    }
    $title = [string](Get-NestedValue -Object $Payload -Path @("wazuh", "rule", "title"))
    if ($title -match "AEG-04") { return "AEG-04" }
    if ($title -match "DEMO-01") { return "DEMO-01" }

    # Safe fallback check on demo file marker only if Notepad + Sysmon event 1
    $evtCode = [string](Get-NestedValue -Object $Payload -Path @("event", "code"))
    $exe = [string](Get-NestedValue -Object $Payload -Path @("process", "executable"))
    $cmdLine = [string](Get-NestedValue -Object $Payload -Path @("process", "command_line"))
    if ($evtCode -eq "1" -and $exe -match "\\notepad\.exe$" -and $cmdLine -match "AegisID-Demo\.txt") {
        return "DEMO-01"
    }
    return ""
}

function Write-ResultObject {
    param(
        [hashtable]$Record,
        [int]$ExitCode
    )
    $json = ($Record | ConvertTo-Json -Compress -Depth 6)
    Write-Output $json
    exit $ExitCode
}

$nowUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")

# 1. Read payload safely (from parameter for tests, otherwise bounded STDIN)
if ([string]::IsNullOrEmpty($InputJson)) {
    try {
        $InputJson = [Console]::In.ReadToEnd()
    }
    catch {
        Write-ResultObject -ExitCode 10 -Record @{
            time_utc   = $nowUtc
            project_id = "UNKNOWN"
            action     = "record-only"
            status     = "error"
            reason     = "Failed to read STDIN payload."
        }
    }
}

$InputJson = $InputJson.Trim().TrimStart([char]0xFEFF)
if ([string]::IsNullOrWhiteSpace($InputJson) -or $InputJson.Length -gt 262144) {
    Write-ResultObject -ExitCode 11 -Record @{
        time_utc   = $nowUtc
        project_id = "UNKNOWN"
        action     = "record-only"
        status     = "rejected"
        reason     = "Empty or oversized JSON payload (max 256 KB)."
    }
}

# 2. Parse JSON safely
try {
    $payload = $InputJson | ConvertFrom-Json -ErrorAction Stop
}
catch {
    Write-ResultObject -ExitCode 12 -Record @{
        time_utc   = $nowUtc
        project_id = "UNKNOWN"
        action     = "record-only"
        status     = "rejected"
        reason     = "Invalid JSON input received."
    }
}

# 3. Validate Wazuh 5.0 command field
$command = [string](Get-NestedValue -Object $payload -Path @("command"))
if ($command -ne "enable") {
    Write-ResultObject -ExitCode 13 -Record @{
        time_utc   = $nowUtc
        project_id = "UNKNOWN"
        action     = "record-only"
        status     = "skipped"
        reason     = "Unsupported command '$command' (stateless record-only handler accepts 'enable' only)."
    }
}

# 4. Identify eligible AegisID project ID
$projectId = Resolve-ProjectId -Payload $payload
$eligibleIds = @("AEG-04", "DEMO-01")
if ($eligibleIds -notcontains $projectId) {
    Write-ResultObject -ExitCode 14 -Record @{
        time_utc   = $nowUtc
        project_id = if ($projectId) { $projectId } else { "UNMAPPED" }
        action     = "record-only"
        status     = "skipped"
        reason     = "Event is not eligible for AegisID record-only response (only AEG-04 and DEMO-01)."
    }
}

# 5. Extract safe, redacted metadata (never execute any string)
$endpointRaw = [string](Get-NestedValue -Object $payload -Path @("wazuh", "agent", "name"))
if ([string]::IsNullOrWhiteSpace($endpointRaw)) { $endpointRaw = "UNKNOWN-ENDPOINT" }
$endpointAlias = ($endpointRaw -replace "[^A-Za-z0-9._-]", "_")
if ($endpointAlias.Length -gt 64) { $endpointAlias = $endpointAlias.Substring(0, 64) }

$eventRef = [string](Get-NestedValue -Object $payload -Path @("event", "id"))
if ([string]::IsNullOrWhiteSpace($eventRef)) {
    $eventRef = [string](Get-NestedValue -Object $payload -Path @("wazuh", "event", "id"))
}
if ([string]::IsNullOrWhiteSpace($eventRef)) {
    $eventRef = [string](Get-NestedValue -Object $payload -Path @("record_id"))
}
if ([string]::IsNullOrWhiteSpace($eventRef)) {
    $eventRef = "MISSING-REF"
}

$targetRaw = [string](Get-NestedValue -Object $payload -Path @("user", "target", "name"))
if ([string]::IsNullOrWhiteSpace($targetRaw)) {
    $targetRaw = [string](Get-NestedValue -Object $payload -Path @("user", "name"))
}
$maskedTarget = ConvertTo-MaskedAccount -Account $targetRaw

$sourceIpRaw = [string](Get-NestedValue -Object $payload -Path @("source", "ip"))
$sourceSafe = -not (Test-IsUnsafeOrPlaceholderIp -Ip $sourceIpRaw)

# Load protected CIDRs (with safe built-in defaults)
$protectedCidrs = @("127.0.0.0/8", "::1/128", "0.0.0.0/32", "::/128", "192.0.2.1/32", "192.0.2.2/32", "192.0.2.100/32")
if (-not [string]::IsNullOrWhiteSpace($ConfigPath) -and (Test-Path -LiteralPath $ConfigPath)) {
    try {
        $cfg = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
        $cfgCidrs = Get-NestedValue -Object $cfg -Path @("protected_cidrs")
        if ($null -ne $cfgCidrs) {
            $protectedCidrs = @($cfgCidrs)
        }
    }
    catch {
        # Keep built-in safe defaults if config cannot be parsed
    }
}

$containmentEligible = $false
$containmentReason = "Record-only default; firewall containment disabled."
if ($EvaluateContainmentDecision) {
    if (-not $sourceSafe) {
        $containmentReason = "Blocked decision rejected: missing, loopback, placeholder, or invalid source IP."
    }
    elseif (Test-IpInProtectedList -Ip $sourceIpRaw -ProtectedCidrs $protectedCidrs) {
        $containmentReason = "Blocked decision rejected: source IP is in protected/management allowlist."
    }
    else {
        $containmentEligible = $false
        $containmentReason = "Dry-run only: containment remains disabled by default; manual approval & disposable VM required."
    }
}

$isDemo = ($projectId -eq "DEMO-01")
$dedupKey = ("{0}|{1}|{2}|{3}" -f $projectId, $endpointAlias, $eventRef, $maskedTarget)

$record = [ordered]@{
    time_utc              = $nowUtc
    project_id            = $projectId
    demo_only             = $isDemo
    event_ref             = $eventRef
    endpoint_alias        = $endpointAlias
    masked_target         = $maskedTarget
    source_ip_present     = $sourceSafe
    action                = if ($DryRun) { "record-only-dry-run" } else { "record-only" }
    status                = if ($DryRun) { "dry_run_ok" } else { "recorded" }
    containment_allowed   = $containmentEligible
    reason                = if ($EvaluateContainmentDecision) { $containmentReason } elseif ($isDemo) { "Harmless DEMO-01 verification record." } else { "AEG-04 Administrators group membership addition logged for analyst review." }
    dedup_key             = $dedupKey
}

if ($DryRun) {
    Write-ResultObject -ExitCode 0 -Record $record
}

# 6. Persist atomically with deduplication and controlled error handling
try {
    if (-not (Test-Path -LiteralPath $OutputDir)) {
        New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
    }
    $recordFile = Join-Path $OutputDir "aegisid-responses.jsonl"
    $stateFile = Join-Path $OutputDir ".seen-keys.txt"

    if (Test-Path -LiteralPath $stateFile) {
        $existingKeys = @(Get-Content -LiteralPath $stateFile -ErrorAction Stop)
        if ($existingKeys -contains $dedupKey) {
            $record["status"] = "duplicate_suppressed"
            $record["reason"] = "Duplicate event reference already recorded."
            Write-ResultObject -ExitCode 0 -Record $record
        }
    }

    $line = ($record | ConvertTo-Json -Compress -Depth 6) + [Environment]::NewLine
    [System.IO.File]::AppendAllText($recordFile, $line, [System.Text.UTF8Encoding]::new($false))
    [System.IO.File]::AppendAllText($stateFile, $dedupKey + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))

    Write-ResultObject -ExitCode 0 -Record $record
}
catch {
    Write-ResultObject -ExitCode 20 -Record @{
        time_utc       = $nowUtc
        project_id     = $projectId
        event_ref      = $eventRef
        endpoint_alias = $endpointAlias
        action         = "record-only"
        status         = "write_error"
        reason         = "Failed to write response record: $($_.Exception.Message)"
    }
}
