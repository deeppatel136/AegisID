<#
.SYNOPSIS
    AegisID Detection & Strict-Ordering Correlation Engine (PowerShell 5.1 & 7+ compatible).

.DESCRIPTION
    Evaluates normalized identity events from either:
      - Synthetic JSONL test contract (default), OR
      - Wazuh Common Schema (WCS) JSONL documents via an explicit adapter (-InputFormat Auto/Wcs).

    Implements:
      - AEG-01: >= 5 distinct Security 4625 failures within 5 minutes (same endpoint, domain,
                target account, and reliable source IP when present). Medium severity.
      - AEG-02: Matching Security 4624 occurs STRICTLY AFTER the 5th failure and within the
                following 10 minutes (excludes service logon type 5; never merges two
                different known source IPs). High severity review alert (not confirmed compromise).
      - AEG-03: Security 4720 user account created (actor vs target separated). Medium.
      - AEG-04: Security 4732 member added ONLY to built-in Administrators (S-1-5-32-544). High.
      - AEG-05: Security 4740 account lockout. Medium.
      - AEG-06: Sysmon Event 1 PowerShell launched from unusual parent process. High.
      - DEMO-01: Sysmon Event 1 Notepad opening AegisID-Demo.txt. Informational, demo_only=true.

    Handles:
      - Deduplication by (endpoint, channel, record_id) across overlapping/restarted runs.
      - Persistent JSON checkpoint state (-CheckpointPath).
      - Out-of-order / late events within the replay batch (sorts by UTC event time).
      - Missing / loopback / placeholder IPs routed to a lower-confidence local-only path
        and marked unsuitable for containment.
      - UTC internal storage with Asia/Kolkata (+05:30) display string.

.EXAMPLE
    pwsh -NoProfile -File .\scripts\Invoke-AegisIdCorrelation.ps1 -InputPath .\tests\fixtures\synthetic-events.jsonl
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$InputPath,

    [Parameter(Mandatory = $false)]
    [ValidateSet("Auto", "Synthetic", "Wcs")]
    [string]$InputFormat = "Auto",

    [Parameter(Mandatory = $false)]
    [string]$CheckpointPath = "",

    [Parameter(Mandatory = $false)]
    [string]$OutputPath = "",

    [Parameter(Mandatory = $false)]
    [int]$FailureThreshold = 5,

    [Parameter(Mandatory = $false)]
    [int]$FailureWindowMinutes = 5,

    [Parameter(Mandatory = $false)]
    [int]$FollowupWindowMinutes = 10,

    [Parameter(Mandatory = $false)]
    [switch]$EmitJson
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$adminGroupSid = "S-1-5-32-544"
$unusualParents = @(
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
    "wscript.exe", "cscript.exe", "mshta.exe", "aegisid-synthetic-parent.exe"
)
$excludedServiceLogonTypes = @(5)

function Get-Prop {
    param([object]$Obj, [string[]]$Path)
    $cur = $Obj
    foreach ($p in $Path) {
        if ($null -eq $cur) { return $null }
        if ($cur -is [System.Collections.IDictionary]) {
            if ($cur.Contains($p)) { $cur = $cur[$p] } else { return $null }
        }
        else {
            $prop = $cur.PSObject.Properties[$p]
            if ($null -ne $prop) { $cur = $prop.Value } else { return $null }
        }
    }
    return $cur
}

function ConvertTo-IstString {
    param([datetimeoffset]$UtcTime)
    $ist = $UtcTime.ToOffset([timespan]::FromMinutes(330))
    return $ist.ToString("yyyy-MM-dd HH:mm:ss 'IST'")
}

function Test-ReliableSourceIp {
    param([string]$Ip)
    if ([string]::IsNullOrWhiteSpace($Ip) -or $Ip -eq "-" -or $Ip -eq "N/A") {
        return $false
    }
    $parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($Ip.Trim(), [ref]$parsed)) {
        return $false
    }
    if ([System.Net.IPAddress]::IsLoopback($parsed)) {
        return $false
    }
    $s = $parsed.IPAddressToString
    if ($s -eq "0.0.0.0" -or $s -eq "::") {
        return $false
    }
    return $true
}

function Get-NormalizedAccount {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name) -or $Name.Trim() -eq "-" -or $Name.Trim() -eq "N/A") {
        return ""
    }
    return $Name.Trim().ToLowerInvariant()
}

function Get-BaseExeName {
    param([string]$ExePath)
    if ([string]::IsNullOrWhiteSpace($ExePath)) { return "" }
    $norm = $ExePath.Trim().Replace("/", "\")
    $parts = $norm.Split("\")
    return $parts[$parts.Length - 1].ToLowerInvariant()
}

function ConvertFrom-EventRecord {
    param([object]$Raw, [string]$Format)

    $isWcs = $false
    if ($Format -eq "Wcs") {
        $isWcs = $true
    }
    elseif ($Format -eq "Auto") {
        if ($null -ne (Get-Prop $Raw @("event", "code")) -or $null -ne (Get-Prop $Raw @("wazuh", "agent"))) {
            $isWcs = $true
        }
    }

    if ($isWcs) {
        $timeRaw = [string](Get-Prop $Raw @("event", "start"))
        if ([string]::IsNullOrWhiteSpace($timeRaw)) { $timeRaw = [string](Get-Prop $Raw @("@timestamp")) }
        $evtCode = [int]([string](Get-Prop $Raw @("event", "code")))
        $endpoint = [string](Get-Prop $Raw @("wazuh", "agent", "name"))
        $channel = [string](Get-Prop $Raw @("event", "dataset"))
        if ([string]::IsNullOrWhiteSpace($channel)) { $channel = "wcs" }
        $recordId = [string](Get-Prop $Raw @("event", "id"))
        if ([string]::IsNullOrWhiteSpace($recordId)) { $recordId = [string](Get-Prop $Raw @("wazuh", "event", "id")) }
        $domain = [string](Get-Prop $Raw @("user", "target", "domain"))
        if ([string]::IsNullOrWhiteSpace($domain)) { $domain = [string](Get-Prop $Raw @("user", "domain")) }
        $targetUser = [string](Get-Prop $Raw @("user", "target", "name"))
        if ([string]::IsNullOrWhiteSpace($targetUser)) { $targetUser = [string](Get-Prop $Raw @("user", "name")) }
        $actorUser = [string](Get-Prop $Raw @("user", "name"))
        $sourceIp = [string](Get-Prop $Raw @("source", "ip"))
        $logonTypeRaw = Get-Prop $Raw @("winlog", "logon_type")
        $logonType = if ($null -ne $logonTypeRaw -and "$logonTypeRaw" -match "^\d+$") { [int]"$logonTypeRaw" } else { -1 }
        $groupSid = [string](Get-Prop $Raw @("group", "id"))
        $memberSid = [string](Get-Prop $Raw @("user", "target", "id"))
        $image = [string](Get-Prop $Raw @("process", "executable"))
        $parentImage = [string](Get-Prop $Raw @("process", "parent", "executable"))
        $cmdLine = [string](Get-Prop $Raw @("process", "command_line"))
        $synthetic = [bool](Get-Prop $Raw @("synthetic"))
        $testCase = [string](Get-Prop $Raw @("test_case"))
    }
    else {
        $timeRaw = [string](Get-Prop $Raw @("time_utc"))
        $evtCode = [int](Get-Prop $Raw @("event_id"))
        $endpoint = [string](Get-Prop $Raw @("endpoint"))
        $channel = [string](Get-Prop $Raw @("channel"))
        $recordId = [string](Get-Prop $Raw @("record_id"))
        $domain = [string](Get-Prop $Raw @("domain"))
        $targetUser = [string](Get-Prop $Raw @("target_user"))
        $actorUser = [string](Get-Prop $Raw @("actor_user"))
        $sourceIp = [string](Get-Prop $Raw @("source_ip"))
        $logonTypeRaw = Get-Prop $Raw @("logon_type")
        $logonType = if ($null -ne $logonTypeRaw -and "$logonTypeRaw" -match "^\d+$") { [int]"$logonTypeRaw" } else { -1 }
        $groupSid = [string](Get-Prop $Raw @("target_group_sid"))
        $memberSid = [string](Get-Prop $Raw @("member_sid"))
        $image = [string](Get-Prop $Raw @("process_image"))
        $parentImage = [string](Get-Prop $Raw @("parent_image"))
        $cmdLine = [string](Get-Prop $Raw @("command_line"))
        $synthetic = [bool](Get-Prop $Raw @("synthetic"))
        $testCase = [string](Get-Prop $Raw @("test_case"))
    }

    if ([string]::IsNullOrWhiteSpace($timeRaw)) { return $null }
    $dto = [datetimeoffset]::Parse($timeRaw, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal).ToUniversalTime()

    return [PSCustomObject]@{
        time_utc         = $dto
        time_utc_str     = $dto.ToString("yyyy-MM-ddTHH:mm:ssZ")
        time_ist_str     = (ConvertTo-IstString -UtcTime $dto)
        endpoint         = if ($endpoint) { $endpoint.Trim() } else { "" }
        channel          = if ($channel) { $channel.Trim() } else { "" }
        record_id        = if ($recordId) { $recordId.Trim() } else { "" }
        event_id         = $evtCode
        domain           = if ($domain) { $domain.Trim().ToUpperInvariant() } else { "LOCAL" }
        target_user      = Get-NormalizedAccount -Name $targetUser
        actor_user       = Get-NormalizedAccount -Name $actorUser
        source_ip        = if ($sourceIp) { $sourceIp.Trim() } else { "" }
        ip_reliable      = (Test-ReliableSourceIp -Ip $sourceIp)
        logon_type       = $logonType
        target_group_sid = if ($groupSid) { $groupSid.Trim().ToUpperInvariant() } else { "" }
        member_sid       = if ($memberSid) { $memberSid.Trim() } else { "" }
        process_image    = if ($image) { $image.Trim() } else { "" }
        parent_image     = if ($parentImage) { $parentImage.Trim() } else { "" }
        command_line     = if ($cmdLine) { $cmdLine.Trim() } else { "" }
        synthetic        = $synthetic
        test_case        = $testCase
        dedup_id         = ("{0}|{1}|{2}" -f $endpoint.Trim().ToUpperInvariant(), $channel.Trim().ToLowerInvariant(), $recordId.Trim())
        source_format    = if ($isWcs) { "wcs" } else { "synthetic" }
    }
}

# Load persistent checkpoint if provided
$seenEventIds = New-Object 'System.Collections.Generic.HashSet[string]'
$emittedAlertKeys = New-Object 'System.Collections.Generic.HashSet[string]'
$openEpisodes = @{}
$skippedInvalid = 0
$skippedDuplicates = 0

$checkpointLoadedSeen = 0
if (-not [string]::IsNullOrWhiteSpace($CheckpointPath) -and (Test-Path -LiteralPath $CheckpointPath)) {
    $cpRaw = [System.IO.File]::ReadAllText($CheckpointPath, [System.Text.UTF8Encoding]::new($false)).Trim().TrimStart([char]0xFEFF)
    if (-not [string]::IsNullOrWhiteSpace($cpRaw)) {
        $cp = $cpRaw | ConvertFrom-Json
        $seenProp = $cp.PSObject.Properties["seen_event_ids"]
        if ($null -ne $seenProp -and $null -ne $seenProp.Value) {
            foreach ($id in @($seenProp.Value)) {
                if (-not [string]::IsNullOrWhiteSpace([string]$id)) {
                    [void]$seenEventIds.Add([string]$id)
                    $checkpointLoadedSeen++
                }
            }
        }
        $akProp = $cp.PSObject.Properties["emitted_alert_keys"]
        if ($null -ne $akProp -and $null -ne $akProp.Value) {
            foreach ($ak in @($akProp.Value)) {
                if (-not [string]::IsNullOrWhiteSpace([string]$ak)) {
                    [void]$emittedAlertKeys.Add([string]$ak)
                }
            }
        }
    }
}

if (-not (Test-Path -LiteralPath $InputPath)) {
    Write-Error "Input file not found: $InputPath"
    exit 2
}

# Parse and deduplicate incoming JSONL
$events = New-Object 'System.Collections.Generic.List[object]'
foreach ($line in (Get-Content -LiteralPath $InputPath)) {
    if ([string]::IsNullOrWhiteSpace($line)) { continue }
    $rawObj = $null
    try {
        $rawObj = $line | ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        $skippedInvalid++
        continue
    }
    $norm = ConvertFrom-EventRecord -Raw $rawObj -Format $InputFormat
    if ($null -eq $norm -or [string]::IsNullOrWhiteSpace($norm.endpoint) -or [string]::IsNullOrWhiteSpace($norm.record_id)) {
        $skippedInvalid++
        continue
    }
    if (-not $seenEventIds.Add($norm.dedup_id)) {
        $skippedDuplicates++
        continue
    }
    $events.Add($norm)
}

# Sort deterministically by UTC event time (handles late / out-of-order deliveries in batch)
$sortedEvents = @($events | Sort-Object -Property time_utc, record_id)

$alerts = New-Object 'System.Collections.Generic.List[object]'
$failureWindows = @{}   # key -> List of failure events
$activeEpisodes = @{}   # key -> episode object waiting for follow-up 4624

function Add-AlertOnce {
    param([System.Collections.IDictionary]$AlertObj, [string]$AlertKey)
    if ($emittedAlertKeys.Add($AlertKey)) {
        $AlertObj["alert_key"] = $AlertKey
        $alerts.Add([PSCustomObject]$AlertObj)
    }
}

foreach ($ev in $sortedEvents) {
    # --- AEG-01 & AEG-02: Failed Logons (4625) -> Optional Matching Success (4624) ---
    if ($ev.event_id -eq 4625 -and $ev.channel.ToLowerInvariant() -in @("security", "windows", "wcs", "sysmon")) {
        # Never merge missing/blank target accounts into one identity
        if ([string]::IsNullOrWhiteSpace($ev.target_user)) { continue }
        # Skip routine service logons if explicitly labeled
        if ($excludedServiceLogonTypes -contains $ev.logon_type) { continue }

        $ipKey = if ($ev.ip_reliable) { $ev.source_ip } else { "NO_RELIABLE_IP" }
        $corrKey = ("{0}|{1}|{2}|{3}" -f $ev.endpoint.ToUpperInvariant(), $ev.domain, $ev.target_user, $ipKey)
        $confidence = if ($ev.ip_reliable) { "normal" } else { "lower-local-only" }

        if (-not $failureWindows.ContainsKey($corrKey)) {
            $failureWindows[$corrKey] = New-Object 'System.Collections.Generic.List[object]'
        }
        $buf = $failureWindows[$corrKey]
        $cutoff = $ev.time_utc.AddMinutes(-$FailureWindowMinutes)
        # Keep only failures within sliding window [t - FailureWindowMinutes, t]
        $kept = New-Object 'System.Collections.Generic.List[object]'
        foreach ($old in $buf) {
            if ($old.time_utc -ge $cutoff) { $kept.Add($old) }
        }
        $kept.Add($ev)
        $failureWindows[$corrKey] = $kept

        if ($kept.Count -eq $FailureThreshold) {
            $fifthTime = $ev.time_utc
            $evidenceIds = @($kept | ForEach-Object { $_.record_id })
            $episodeKey = ("AEG-01|{0}|{1}" -f $corrKey, $ev.record_id)
            $containmentNote = if ($ev.ip_reliable) { "eligible_for_review_only" } else { "no_containment_missing_or_unreliable_ip" }

            Add-AlertOnce -AlertKey $episodeKey -AlertObj ([ordered]@{
                project_id          = "AEG-01"
                severity            = "medium"
                time_utc            = $ev.time_utc_str
                time_ist            = $ev.time_ist_str
                endpoint            = $ev.endpoint
                domain              = $ev.domain
                target_user         = $ev.target_user
                actor_user          = $ev.actor_user
                source_ip           = if ($ev.ip_reliable) { $ev.source_ip } else { $null }
                confidence          = $confidence
                containment_policy  = $containmentNote
                demo_only           = $false
                synthetic           = $ev.synthetic
                evidence_record_ids = $evidenceIds
                explanation         = "Five distinct failed logons within $FailureWindowMinutes minutes. Possible typos, stale credentials, or guessing; not confirmed attack."
            })

            # Open an AEG-02 watch episode starting strictly AFTER the 5th failure
            $activeEpisodes[$corrKey] = [ordered]@{
                fifth_failure_time  = $fifthTime
                expires_at          = $fifthTime.AddMinutes($FollowupWindowMinutes)
                failure_record_ids  = $evidenceIds
                failure_logon_types = @($kept | ForEach-Object { $_.logon_type })
                episode_id          = $ev.record_id
                confidence          = $confidence
                ip_reliable         = $ev.ip_reliable
                source_ip           = if ($ev.ip_reliable) { $ev.source_ip } else { $null }
            }
        }
    }
    elseif ($ev.event_id -eq 4624) {
        if ([string]::IsNullOrWhiteSpace($ev.target_user)) { continue }
        # Exclude routine background service logons (Logon Type 5)
        if ($excludedServiceLogonTypes -contains $ev.logon_type) { continue }

        $ipKey = if ($ev.ip_reliable) { $ev.source_ip } else { "NO_RELIABLE_IP" }
        $corrKey = ("{0}|{1}|{2}|{3}" -f $ev.endpoint.ToUpperInvariant(), $ev.domain, $ev.target_user, $ipKey)

        if ($activeEpisodes.ContainsKey($corrKey)) {
            $ep = $activeEpisodes[$corrKey]
            # Strictly AFTER the 5th failure and within +FollowupWindowMinutes
            if ($ev.time_utc -gt $ep.fifth_failure_time -and $ev.time_utc -le $ep.expires_at) {
                $aeg02Key = ("AEG-02|{0}|{1}|{2}" -f $corrKey, $ep.episode_id, $ev.record_id)
                $orderedEvidence = @($ep.failure_record_ids) + @($ev.record_id)
                $containmentNote = if ($ep.ip_reliable) { "eligible_for_review_only" } else { "no_containment_missing_or_unreliable_ip" }

                Add-AlertOnce -AlertKey $aeg02Key -AlertObj ([ordered]@{
                    project_id          = "AEG-02"
                    severity            = "high"
                    time_utc            = $ev.time_utc_str
                    time_ist            = $ev.time_ist_str
                    endpoint            = $ev.endpoint
                    domain              = $ev.domain
                    target_user         = $ev.target_user
                    actor_user          = $ev.actor_user
                    source_ip           = $ep.source_ip
                    logon_type          = $ev.logon_type
                    confidence          = $ep.confidence
                    containment_policy  = $containmentNote
                    demo_only           = $false
                    synthetic           = $ev.synthetic
                    evidence_record_ids = $orderedEvidence
                    explanation         = "Matching successful logon (4624) occurred strictly after 5th failure within $FollowupWindowMinutes minutes. High-priority analyst review required; NOT confirmed compromise."
                })
                # Consume episode to avoid duplicate AEG-02 alerts for the same burst
                $activeEpisodes.Remove($corrKey)
                $failureWindows.Remove($corrKey)
            }
            elseif ($ev.time_utc -gt $ep.expires_at) {
                $activeEpisodes.Remove($corrKey)
            }
        }
    }
    # --- AEG-03: Local User Account Created (4720) ---
    elseif ($ev.event_id -eq 4720) {
        $key = ("AEG-03|{0}|{1}" -f $ev.endpoint.ToUpperInvariant(), $ev.record_id)
        Add-AlertOnce -AlertKey $key -AlertObj ([ordered]@{
            project_id          = "AEG-03"
            severity            = "medium"
            time_utc            = $ev.time_utc_str
            time_ist            = $ev.time_ist_str
            endpoint            = $ev.endpoint
            domain              = $ev.domain
            actor_user          = $ev.actor_user
            target_user         = $ev.target_user
            source_ip           = if ($ev.ip_reliable) { $ev.source_ip } else { $null }
            containment_policy  = "no_containment_review_change"
            demo_only           = $false
            synthetic           = $ev.synthetic
            evidence_record_ids = @($ev.record_id)
            explanation         = "User account created (4720). Review actor vs newly created target against approved changes."
        })
    }
    # --- AEG-04: Administrators Group Member Added (4732, S-1-5-32-544 ONLY) ---
    elseif ($ev.event_id -eq 4732 -and $ev.target_group_sid -eq $adminGroupSid) {
        $key = ("AEG-04|{0}|{1}" -f $ev.endpoint.ToUpperInvariant(), $ev.record_id)
        Add-AlertOnce -AlertKey $key -AlertObj ([ordered]@{
            project_id          = "AEG-04"
            severity            = "high"
            time_utc            = $ev.time_utc_str
            time_ist            = $ev.time_ist_str
            endpoint            = $ev.endpoint
            domain              = $ev.domain
            actor_user          = $ev.actor_user
            target_user         = $ev.target_user
            target_group_sid    = $ev.target_group_sid
            member_sid          = $ev.member_sid
            source_ip           = if ($ev.ip_reliable) { $ev.source_ip } else { $null }
            containment_policy  = "record_only_active_response"
            demo_only           = $false
            synthetic           = $ev.synthetic
            evidence_record_ids = @($ev.record_id)
            explanation         = "Member added to built-in Administrators group ($adminGroupSid). Triggers record-only Active Response."
        })
    }
    # --- AEG-05: Account Lockout (4740) ---
    elseif ($ev.event_id -eq 4740) {
        $key = ("AEG-05|{0}|{1}" -f $ev.endpoint.ToUpperInvariant(), $ev.record_id)
        Add-AlertOnce -AlertKey $key -AlertObj ([ordered]@{
            project_id          = "AEG-05"
            severity            = "medium"
            time_utc            = $ev.time_utc_str
            time_ist            = $ev.time_ist_str
            endpoint            = $ev.endpoint
            domain              = $ev.domain
            target_user         = $ev.target_user
            source_ip           = if ($ev.ip_reliable) { $ev.source_ip } else { $null }
            containment_policy  = "no_containment_review_lockout"
            demo_only           = $false
            synthetic           = $ev.synthetic
            evidence_record_ids = @($ev.record_id)
            explanation         = "Account locked out (4740). Recorded on local SAM host for local accounts or PDC Emulator DC for domain accounts."
        })
    }
    # --- Sysmon Event 1: AEG-06 & DEMO-01 ---
    elseif ($ev.event_id -eq 1 -and $ev.channel.ToLowerInvariant() -match "sysmon") {
        $procName = Get-BaseExeName -ExePath $ev.process_image
        $parentName = Get-BaseExeName -ExePath $ev.parent_image

        if (($procName -eq "powershell.exe" -or $procName -eq "pwsh.exe") -and ($unusualParents -contains $parentName)) {
            $key = ("AEG-06|{0}|{1}" -f $ev.endpoint.ToUpperInvariant(), $ev.record_id)
            Add-AlertOnce -AlertKey $key -AlertObj ([ordered]@{
                project_id          = "AEG-06"
                severity            = "high"
                time_utc            = $ev.time_utc_str
                time_ist            = $ev.time_ist_str
                endpoint            = $ev.endpoint
                target_user         = $ev.target_user
                process_name        = $procName
                parent_name         = $parentName
                source_ip           = $null
                containment_policy  = "no_containment_analyst_review"
                demo_only           = $false
                synthetic           = $ev.synthetic
                evidence_record_ids = @($ev.record_id)
                explanation         = "PowerShell launched from unusual parent '$parentName'. Analyst review required."
            })
        }
        elseif ($procName -eq "notepad.exe" -and $ev.command_line -match "AegisID-Demo\.txt") {
            $key = ("DEMO-01|{0}|{1}" -f $ev.endpoint.ToUpperInvariant(), $ev.record_id)
            Add-AlertOnce -AlertKey $key -AlertObj ([ordered]@{
                project_id          = "DEMO-01"
                severity            = "informational"
                time_utc            = $ev.time_utc_str
                time_ist            = $ev.time_ist_str
                endpoint            = $ev.endpoint
                target_user         = $ev.target_user
                process_name        = $procName
                source_ip           = $null
                containment_policy  = "record_only_active_response"
                demo_only           = $true
                synthetic           = $ev.synthetic
                evidence_record_ids = @($ev.record_id)
                explanation         = "Harmless DEMO-01 trigger (Notepad opened AegisID-Demo.txt). Exclude from threat metrics."
            })
        }
    }
}

# Persist checkpoint if requested
if (-not [string]::IsNullOrWhiteSpace($CheckpointPath)) {
    $cpDir = Split-Path -Path $CheckpointPath -Parent
    if ($cpDir -and -not (Test-Path -LiteralPath $cpDir)) {
        New-Item -ItemType Directory -Path $cpDir -Force | Out-Null
    }
    $seenList = New-Object 'System.Collections.Generic.List[string]'
    foreach ($s in $seenEventIds) { $seenList.Add([string]$s) }
    $akList = New-Object 'System.Collections.Generic.List[string]'
    foreach ($k in $emittedAlertKeys) { $akList.Add([string]$k) }

    $cpData = [ordered]@{
        updated_utc        = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        seen_event_ids     = $seenList.ToArray()
        emitted_alert_keys = $akList.ToArray()
    }
    $cpJson = $cpData | ConvertTo-Json -Depth 4 -Compress
    [System.IO.File]::WriteAllText($CheckpointPath, $cpJson, [System.Text.UTF8Encoding]::new($false))
}

$threatCount = 0
$demoCount = 0
foreach ($a in $alerts) {
    if ($a.demo_only) { $demoCount++ } else { $threatCount++ }
}

$result = [ordered]@{
    processed_events       = $sortedEvents.Count
    skipped_duplicates     = $skippedDuplicates
    skipped_invalid        = $skippedInvalid
    checkpoint_loaded_seen = $checkpointLoadedSeen
    alert_count            = $alerts.Count
    threat_alert_count     = $threatCount
    demo_alert_count       = $demoCount
    alerts                 = $alerts.ToArray()
}

$jsonOut = $result | ConvertTo-Json -Depth 8
if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
    $outDir = Split-Path -Path $OutputPath -Parent
    if ($outDir -and -not (Test-Path -LiteralPath $outDir)) {
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    }
    $jsonOut | Set-Content -LiteralPath $OutputPath -Encoding UTF8
}

if ($EmitJson) {
    Write-Output $jsonOut
}
else {
    Write-Host "AegisID Correlation Summary" -ForegroundColor Cyan
    Write-Host "  Processed events   : $($result.processed_events)"
    Write-Host "  Skipped duplicates : $($result.skipped_duplicates)"
    Write-Host "  Skipped invalid    : $($result.skipped_invalid)"
    Write-Host "  Total alerts       : $($result.alert_count) (threat=$($result.threat_alert_count), demo=$($result.demo_alert_count))"
    foreach ($a in $alerts) {
        $demoTag = if ($a.demo_only) { " [DEMO]" } else { "" }
        Write-Host ("  - {0}{1} | {2} | {3} | {4} | user={5} | ip={6} | evidence={7}" -f $a.project_id, $demoTag, $a.severity.ToUpper(), $a.time_utc, $a.endpoint, $a.target_user, $(if ($a.source_ip) { $a.source_ip } else { "NONE" }), ($a.evidence_record_ids -join ","))
    }
}
exit 0
