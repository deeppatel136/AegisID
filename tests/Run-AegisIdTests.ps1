<#
.SYNOPSIS
    AegisID Executable 14-Scenario Offline Test Runner (PowerShell 5.1 & 7+ compatible).

.DESCRIPTION
    Tests the ACTUAL project code:
      - scripts/Invoke-AegisIdCorrelation.ps1 (AEG-01..AEG-06, DEMO-01, WCS adapter, dedup, checkpoint)
      - responses/aegisid-record-response.ps1 (DEMO-01, AEG-04, dedup, invalid JSON, denied write, protected IP)
      - responses/aegisid-firewall-containment.example.ps1 (dry-run gates & protected CIDR rejection)

    Returns exit code 0 when all offline assertions pass, or 1 if any assertion fails.
    Live Wazuh monitor verification checks remain honestly labeled PENDING in tests/test-matrix.csv.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Path $PSScriptRoot -Parent
$corrScript = Join-Path (Join-Path $repoRoot "scripts") "Invoke-AegisIdCorrelation.ps1"
$arScript = Join-Path (Join-Path $repoRoot "responses") "aegisid-record-response.ps1"
$fwScript = Join-Path (Join-Path $repoRoot "responses") "aegisid-firewall-containment.example.ps1"
$arConfig = Join-Path (Join-Path $repoRoot "responses") "response-config.example.json"
$fixturePath = Join-Path (Join-Path $PSScriptRoot "fixtures") "synthetic-events.jsonl"
$wcsFixturePath = Join-Path (Join-Path $PSScriptRoot "fixtures") "wcs-sample-events.jsonl"
$matrixPath = Join-Path $PSScriptRoot "test-matrix.csv"

$psExe = (Get-Process -Id $PID).Path
$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("aegisid-tests-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null

$results = New-Object 'System.Collections.Generic.List[object]'
$failedCount = 0

function Add-TestResult {
    param(
        [string]$TestId,
        [string]$Setup,
        [string]$InputDesc,
        [string]$Expected,
        [string]$Actual,
        [bool]$Passed,
        [string]$Environment = "Offline (pwsh $($PSVersionTable.PSVersion))",
        [string]$EvidenceRef = "tests/Run-AegisIdTests.ps1"
    )
    $verdict = if ($Passed) { "PASS" } else { "FAIL" }
    $color = if ($Passed) { "Green" } else { "Red" }
    Write-Host ("[{0}] {1}: {2}" -f $verdict, $TestId, $Actual) -ForegroundColor $color
    if (-not $Passed) { $script:failedCount++ }

    $results.Add([PSCustomObject]@{
        test_id            = $TestId
        setup              = $Setup
        input              = $InputDesc
        expected_result    = $Expected
        actual_result      = $Actual
        verdict            = $verdict
        environment        = $Environment
        evidence_reference = $EvidenceRef
    })
}

try {
    # Run correlation engine on full synthetic suite
    $cpFile = Join-Path $tmpDir "checkpoint.json"
    $rawCorr = & $psExe -NoProfile -File $corrScript -InputPath $fixturePath -CheckpointPath $cpFile -EmitJson
    if ($LASTEXITCODE -ne 0) { throw "Correlation script failed with exit $LASTEXITCODE" }
    $corr = ($rawCorr | Out-String) | ConvertFrom-Json
    $alerts = @($corr.alerts)

    # T01: Normal interactive logon (type 2) + service logon (type 5) -> 0 alerts
    $t01Alerts = @($alerts | Where-Object { $_.target_user -eq "student_norm" -or $_.target_user -eq "system" })
    Add-TestResult -TestId "T01" -Setup "Offline synthetic fixture" -InputDesc "1x 4624 type 2 + 1x 4624 type 5" `
        -Expected "0 alerts" -Actual "Alerts=$($t01Alerts.Count)" -Passed ($t01Alerts.Count -eq 0)

    # T02: Four failures in 5m -> 0 AEG-01
    $t02Alerts = @($alerts | Where-Object { $_.target_user -eq "student_four" })
    Add-TestResult -TestId "T02" -Setup "Offline synthetic fixture" -InputDesc "4x 4625 in 3 min" `
        -Expected "0 AEG-01" -Actual "Alerts=$($t02Alerts.Count)" -Passed ($t02Alerts.Count -eq 0)

    # T03: Five distinct failures (09:00-09:04Z) -> exactly 1 AEG-01 (student01)
    $t03Alerts = @($alerts | Where-Object { $_.project_id -eq "AEG-01" -and $_.target_user -eq "student01" })
    Add-TestResult -TestId "T03" -Setup "Worked example (09:00-09:04Z)" -InputDesc "5x distinct 4625 same identity & IP" `
        -Expected "1 AEG-01 (5 evidence IDs)" -Actual "Count=$($t03Alerts.Count) Evidence=$(if($t03Alerts.Count -eq 1){$t03Alerts[0].evidence_record_ids.Count}else{0})" `
        -Passed ($t03Alerts.Count -eq 1 -and $t03Alerts[0].evidence_record_ids.Count -eq 5 -and $t03Alerts[0].severity -eq "medium")

    # T04: Matching 4624 at 09:06Z (2m after 5th failure) -> 1 AEG-02 with ordered evidence
    $t04Alerts = @($alerts | Where-Object { $_.project_id -eq "AEG-02" -and $_.target_user -eq "student01" })
    $t04Ok = ($t04Alerts.Count -eq 1 -and $t04Alerts[0].severity -eq "high" -and $t04Alerts[0].evidence_record_ids[-1] -eq "106")
    Add-TestResult -TestId "T04" -Setup "Worked example (09:06Z)" -InputDesc "Matching 4624 type 3 two min after 5th failure" `
        -Expected "1 AEG-02 high with ordered evidence ending in 106" -Actual "Count=$($t04Alerts.Count) LastId=$(if($t04Alerts.Count -eq 1){$t04Alerts[0].evidence_record_ids[-1]}else{'NONE'})" `
        -Passed $t04Ok

    # T05: Success before failures, service logon type 5, and >10m late success -> 0 AEG-02
    $t05Aeg01 = @($alerts | Where-Object { $_.project_id -eq "AEG-01" -and $_.target_user -eq "student_late" })
    $t05Aeg02 = @($alerts | Where-Object { $_.project_id -eq "AEG-02" -and $_.target_user -eq "student_late" })
    Add-TestResult -TestId "T05" -Setup "Boundary & ordering check" -InputDesc "4624 before burst, type 5 at +2m, type 3 at +11m" `
        -Expected "1 AEG-01, 0 AEG-02" -Actual "AEG-01=$($t05Aeg01.Count), AEG-02=$($t05Aeg02.Count)" `
        -Passed ($t05Aeg01.Count -eq 1 -and $t05Aeg02.Count -eq 0)

    # T06: Split across accounts, endpoints, IPs, and blank username -> 0 alerts
    $t06Alerts = @($alerts | Where-Object { $_.target_user -in @("student_a", "student_b", "") })
    Add-TestResult -TestId "T06" -Setup "Identity separation" -InputDesc "5x 4625 split across user/host/IP/blank" `
        -Expected "0 alerts" -Actual "Alerts=$($t06Alerts.Count)" -Passed ($t06Alerts.Count -eq 0)

    # T07: Duplicate replay with persistent checkpoint -> 0 new alerts
    $rawDup = & $psExe -NoProfile -File $corrScript -InputPath $fixturePath -CheckpointPath $cpFile -EmitJson
    $dup = ($rawDup | Out-String) | ConvertFrom-Json
    Add-TestResult -TestId "T07" -Setup "Checkpoint replay" -InputDesc "Full fixture replayed against saved checkpoint" `
        -Expected "0 new alerts, duplicates skipped" -Actual "NewAlerts=$($dup.alert_count), SkippedDup=$($dup.skipped_duplicates), Loaded=$($dup.checkpoint_loaded_seen)" `
        -Passed ($dup.alert_count -eq 0 -and $dup.skipped_duplicates -ge 30)

    # T08: Missing source IP -> lower-local-only confidence, no containment
    $t08Alerts = @($alerts | Where-Object { $_.project_id -eq "AEG-01" -and $_.target_user -eq "student_local" })
    $t08Ok = ($t08Alerts.Count -eq 1 -and $t08Alerts[0].confidence -eq "lower-local-only" -and $t08Alerts[0].containment_policy -eq "no_containment_missing_or_unreliable_ip")
    Add-TestResult -TestId "T08" -Setup "Local no-IP fixture" -InputDesc "5x 4625 type 2 with empty source_ip" `
        -Expected "1 AEG-01 lower-local-only, no containment" -Actual "Count=$($t08Alerts.Count) Conf=$(if($t08Alerts.Count -eq 1){$t08Alerts[0].confidence}else{'NONE'}) Policy=$(if($t08Alerts.Count -eq 1){$t08Alerts[0].containment_policy}else{'NONE'})" `
        -Passed $t08Ok

    # T09: 4720 (AEG-03), 4732 admin S-1-5-32-544 (AEG-04), 4732 ordinary S-1-5-32-545 (ignored)
    $aeg03 = @($alerts | Where-Object { $_.project_id -eq "AEG-03" })
    $aeg04 = @($alerts | Where-Object { $_.project_id -eq "AEG-04" })
    $t09Ok = ($aeg03.Count -eq 1 -and $aeg03[0].actor_user -eq "labadmin01" -and $aeg03[0].target_user -eq "temp_student02" -and $aeg04.Count -eq 1 -and $aeg04[0].target_group_sid -eq "S-1-5-32-544")
    Add-TestResult -TestId "T09" -Setup "Account & group lifecycle" -InputDesc "4720 + 4732(544) + 4732(545)" `
        -Expected "1 AEG-03 (actor!=target), 1 AEG-04 (544 only)" -Actual "AEG-03=$($aeg03.Count), AEG-04=$($aeg04.Count)" `
        -Passed $t09Ok

    # T10: Lockout (4740), normal PowerShell (explorer.exe), unusual parent PowerShell (synthetic)
    $aeg05 = @($alerts | Where-Object { $_.project_id -eq "AEG-05" })
    $aeg06 = @($alerts | Where-Object { $_.project_id -eq "AEG-06" })
    Add-TestResult -TestId "T10" -Setup "Lockout & Sysmon parent check" -InputDesc "4740 + normal PS + synthetic-parent PS" `
        -Expected "1 AEG-05, 1 AEG-06 (normal PS ignored)" -Actual "AEG-05=$($aeg05.Count), AEG-06=$($aeg06.Count)" `
        -Passed ($aeg05.Count -eq 1 -and $aeg06.Count -eq 1 -and $aeg06[0].parent_name -eq "aegisid-synthetic-parent.exe")

    # T11: DEMO-01 labeled record & AR handler creates exactly 1 record (homework.txt ignored)
    $demoAlerts = @($alerts | Where-Object { $_.project_id -eq "DEMO-01" })
    $arOutDir = Join-Path $tmpDir "ar-out"
    $demoPayload = '{"command":"enable","wazuh":{"agent":{"id":"001","name":"LAB-WIN01"},"rule":{"tags":["aegisid.id.demo-01","aegisid.demo"]}},"event":{"id":"701","code":"1"},"process":{"executable":"C:\\Windows\\System32\\notepad.exe","command_line":"notepad.exe C:\\Lab\\AegisID-Demo.txt"},"user":{"name":"student01"}}'
    $negPayload = '{"command":"enable","wazuh":{"agent":{"id":"001","name":"LAB-WIN01"}},"event":{"id":"702","code":"1"},"process":{"executable":"C:\\Windows\\System32\\notepad.exe","command_line":"notepad.exe C:\\Lab\\homework.txt"},"user":{"name":"student01"}}'
    $arDemoRaw = $demoPayload | & $psExe -NoProfile -File $arScript -OutputDir $arOutDir -ConfigPath $arConfig
    $arDemoExit = $LASTEXITCODE
    $arNegRaw = $negPayload | & $psExe -NoProfile -File $arScript -OutputDir $arOutDir -ConfigPath $arConfig
    $arNegExit = $LASTEXITCODE
    $respFile = Join-Path $arOutDir "aegisid-responses.jsonl"
    $persistedCount = if (Test-Path -LiteralPath $respFile) { @(Get-Content -LiteralPath $respFile).Count } else { 0 }
    Add-TestResult -TestId "T11" -Setup "DEMO-01 correlation + AR handler" -InputDesc "Notepad AegisID-Demo.txt vs homework.txt" `
        -Expected "1 DEMO-01 alert (demo_only=true), 1 AR record" -Actual "Alerts=$($demoAlerts.Count), demoExit=$arDemoExit, negExit=$arNegExit, records=$persistedCount" `
        -Passed ($demoAlerts.Count -eq 1 -and $demoAlerts[0].demo_only -eq $true -and $arDemoExit -eq 0 -and $arNegExit -eq 14 -and $persistedCount -eq 1)

    # T12: Invalid response JSON, denied write path, and protected destination IP
    $badRaw = "{bad" | & $psExe -NoProfile -File $arScript -OutputDir $arOutDir -ConfigPath $arConfig
    $badExit = $LASTEXITCODE
    $blockFile = Join-Path $tmpDir "blocker.txt"
    Set-Content -Path $blockFile -Value "x"
    $denyRaw = $demoPayload | & $psExe -NoProfile -File $arScript -OutputDir $blockFile -ConfigPath $arConfig
    $denyExit = $LASTEXITCODE
    $protRaw = & $psExe -NoProfile -File $fwScript -SourceIp "192.0.2.1"
    $protExit = $LASTEXITCODE
    Add-TestResult -TestId "T12" -Setup "Fail-safe AR & firewall guards" -InputDesc "Invalid JSON, unwritable path, protected IP 192.0.2.1" `
        -Expected "All fail safely (nonzero rejection exits)" -Actual "badJsonExit=$badExit, denyWriteExit=$denyExit, protectedIpExit=$protExit" `
        -Passed ($badExit -eq 12 -and $denyExit -eq 20 -and $protExit -eq 12)

    # T13: Out-of-order delayed delivery + WCS adapter verification
    $shuffledPath = Join-Path $tmpDir "shuffled-wcs.jsonl"
    $wcsLines = @(Get-Content $wcsFixturePath)
    [array]::Reverse($wcsLines)
    $wcsLines | Set-Content -LiteralPath $shuffledPath -Encoding UTF8
    $rawWcs = & $psExe -NoProfile -File $corrScript -InputPath $shuffledPath -InputFormat Wcs -EmitJson
    $wcsRes = ($rawWcs | Out-String) | ConvertFrom-Json
    $wcsAeg01 = @($wcsRes.alerts | Where-Object { $_.project_id -eq "AEG-01" }).Count
    $wcsAeg02 = @($wcsRes.alerts | Where-Object { $_.project_id -eq "AEG-02" }).Count
    Add-TestResult -TestId "T13" -Setup "Reversed/delayed WCS adapter batch" -InputDesc "6 WCS events delivered in reverse order" `
        -Expected "1 AEG-01, 1 AEG-02 (0 lost)" -Actual "AEG-01=$wcsAeg01, AEG-02=$wcsAeg02" `
        -Passed ($wcsAeg01 -eq 1 -and $wcsAeg02 -eq 1)

    # T14: Optional firewall containment stays disabled by default (dry-run)
    $fwDryRaw = & $psExe -NoProfile -File $fwScript -SourceIp "203.0.113.50"
    $fwDryExit = $LASTEXITCODE
    $fwDry = ($fwDryRaw | Out-String) | ConvertFrom-Json
    Add-TestResult -TestId "T14" -Setup "Disabled-by-default containment" -InputDesc "Non-protected test IP without approval flags" `
        -Expected "dry_run_disabled (exit 0)" -Actual "exit=$fwDryExit status=$($fwDry.status)" `
        -Passed ($fwDryExit -eq 0 -and $fwDry.status -eq "dry_run_disabled")

    # Bonus Worked-Example Variation: Change account on 09:06Z success -> only AEG-01 remains
    $diffAcctLines = @(Get-Content $fixturePath | Where-Object { $_ -match "T03_T04_worked_example" })
    $diffAcctLines = $diffAcctLines | ForEach-Object {
        if ($_ -match '"record_id":106') { $_ -replace '"target_user":"student01"', '"target_user":"other_user"' } else { $_ }
    }
    $diffAcctPath = Join-Path $tmpDir "diff-acct.jsonl"
    $diffAcctLines | Set-Content -LiteralPath $diffAcctPath -Encoding UTF8
    $rawDiff = & $psExe -NoProfile -File $corrScript -InputPath $diffAcctPath -EmitJson
    $diffRes = ($rawDiff | Out-String) | ConvertFrom-Json
    $diffAeg01 = @($diffRes.alerts | Where-Object { $_.project_id -eq "AEG-01" }).Count
    $diffAeg02 = @($diffRes.alerts | Where-Object { $_.project_id -eq "AEG-02" }).Count
    Add-TestResult -TestId "T04b" -Setup "Worked example negative variant" -InputDesc "Success account changed to other_user" `
        -Expected "1 AEG-01, 0 AEG-02" -Actual "AEG-01=$diffAeg01, AEG-02=$diffAeg02" `
        -Passed ($diffAeg01 -eq 1 -and $diffAeg02 -eq 0)

    # Append honest PENDING rows for live Wazuh lab verification
    $livePending = @(
        @{ Id="LIVE-01"; Setup="Live Windows VM"; Input="Event Viewer 4624 Logon Type"; Expected="Identified human vs service type" },
        @{ Id="LIVE-02"; Setup="Live Wazuh 5.0.0"; Input="whoami.exe end-to-end trace"; Expected="Visible in Event Viewer & Discover" },
        @{ Id="LIVE-03"; Setup="Live Wazuh 5.0.0"; Input="Custom Sigma rules AEG-03..06 + DEMO-01"; Expected="Verified in Test Log test & Custom Detector" },
        @{ Id="LIVE-04"; Setup="Live Wazuh 5.0.0"; Input="Per-bucket monitors AEG-01 & AEG-02"; Expected="Compared against offline helper" },
        @{ Id="LIVE-05"; Setup="Live Windows VM"; Input="DEMO-01 Notepad AegisID-Demo.txt"; Expected="Queued in AR stream + local JSONL confirmed" },
        @{ Id="LIVE-06"; Setup="Disposable VM only"; Input="Optional firewall expiry & rollback"; Expected="Disabled unless approved; rollback verified" }
    )
    foreach ($lp in $livePending) {
        $results.Add([PSCustomObject]@{
            test_id            = $lp.Id
            setup              = $lp.Setup
            input              = $lp.Input
            expected_result    = $lp.Expected
            actual_result      = "PENDING live lab setup"
            verdict            = "PENDING"
            environment        = "Live VirtualBox Lab"
            evidence_reference = "PENDING"
        })
    }

    $results | Export-Csv -Path $matrixPath -NoTypeInformation -Encoding UTF8
    Write-Host "`nWrote updated test matrix to $matrixPath" -ForegroundColor Cyan
}
finally {
    Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
}

if ($failedCount -gt 0) {
    Write-Host "AegisID Offline Test Suite FAILED ($failedCount failure(s))." -ForegroundColor Red
    exit 1
}
$offlinePass = @($results | Where-Object { $_.verdict -eq "PASS" }).Count
$pendingCount = @($results | Where-Object { $_.verdict -eq "PENDING" }).Count
Write-Host "AegisID Offline Test Suite PASSED ($offlinePass/$offlinePass offline checks PASS; $pendingCount live checks PENDING)." -ForegroundColor Green
exit 0
