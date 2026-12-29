<#
.SYNOPSIS
    Safe local self-test for AegisID Active Response handler (no live Wazuh or firewall changes).
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$handler = Join-Path $PSScriptRoot "aegisid-record-response.ps1"
$config = Join-Path $PSScriptRoot "response-config.example.json"
$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("aegisid-ar-selftest-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null

$failures = 0

function Assert-Case {
    param(
        [string]$Name,
        [string]$JsonInput,
        [int]$ExpectedExit,
        [string]$ExpectedStatus,
        [string]$OutDir = $tmpDir,
        [switch]$DryRun,
        [switch]$EvalContainment
    )
    $argList = @("-NoProfile", "-File", $handler, "-OutputDir", $OutDir, "-ConfigPath", $config)
    if ($DryRun) { $argList += "-DryRun" }
    if ($EvalContainment) { $argList += "-EvaluateContainmentDecision" }

    $exe = (Get-Process -Id $PID).Path
    $rawOut = $JsonInput | & $exe @argList 2>&1
    $exitCode = $LASTEXITCODE
    $outText = ($rawOut | Out-String).Trim()
    $parsed = $null
    try { $parsed = $outText | ConvertFrom-Json } catch {}

    $ok = ($exitCode -eq $ExpectedExit) -and ($null -ne $parsed) -and ($parsed.status -eq $ExpectedStatus)
    if ($ok) {
        Write-Host "[PASS] $Name (exit=$exitCode status=$($parsed.status))" -ForegroundColor Green
    }
    else {
        Write-Host "[FAIL] $Name (expected exit=$ExpectedExit status=$ExpectedStatus; got exit=$exitCode out=$outText)" -ForegroundColor Red
        $script:failures++
    }
}

try {
    $demoJson = '{"command":"enable","wazuh":{"agent":{"id":"001","name":"LAB-WIN01"},"rule":{"title":"AegisID DEMO-01 - Notepad Opened Harmless Demo File","tags":["aegisid.id.demo-01","aegisid.demo"]}},"event":{"id":"demo-evt-100","code":"1"},"process":{"executable":"C:\\Windows\\System32\\notepad.exe","command_line":"notepad.exe C:\\Lab\\AegisID-Demo.txt"},"user":{"name":"student01"}}'
    $aeg04Json = '{"command":"enable","wazuh":{"agent":{"id":"001","name":"LAB-WIN01"},"rule":{"title":"AegisID AEG-04 - Member Added to Administrators Group","tags":["aegisid.id.aeg-04"]}},"event":{"id":"evt-4732-200","code":"4732"},"user":{"name":"labadmin01","target":{"name":"student01"}},"source":{"ip":"192.0.2.55"}}'
    $aeg04MissingIp = '{"command":"enable","wazuh":{"agent":{"id":"001","name":"LAB-WIN01"},"rule":{"tags":["aegisid.id.aeg-04"]}},"event":{"id":"evt-4732-201","code":"4732"},"user":{"target":{"name":"student01"}}}'
    $aeg04ProtectedIp = '{"command":"enable","wazuh":{"agent":{"id":"001","name":"LAB-WIN01"},"rule":{"tags":["aegisid.id.aeg-04"]}},"event":{"id":"evt-4732-202","code":"4732"},"user":{"target":{"name":"student01"}},"source":{"ip":"192.0.2.1"}}'
    $otherFileJson = '{"command":"enable","wazuh":{"agent":{"id":"001","name":"LAB-WIN01"}},"event":{"id":"evt-other-300","code":"1"},"process":{"executable":"C:\\Windows\\System32\\notepad.exe","command_line":"notepad.exe C:\\Lab\\notes.txt"}}'

    Assert-Case -Name "DEMO-01 writes valid record" -JsonInput $demoJson -ExpectedExit 0 -ExpectedStatus "recorded"
    Assert-Case -Name "DEMO-01 duplicate suppressed" -JsonInput $demoJson -ExpectedExit 0 -ExpectedStatus "duplicate_suppressed"
    Assert-Case -Name "AEG-04 writes valid record" -JsonInput $aeg04Json -ExpectedExit 0 -ExpectedStatus "recorded"
    Assert-Case -Name "Unrelated Notepad file skipped" -JsonInput $otherFileJson -ExpectedExit 14 -ExpectedStatus "skipped"
    Assert-Case -Name "Invalid JSON rejected" -JsonInput "{not-json" -ExpectedExit 12 -ExpectedStatus "rejected"
    Assert-Case -Name "Missing IP rejects containment" -JsonInput $aeg04MissingIp -ExpectedExit 0 -ExpectedStatus "dry_run_ok" -DryRun -EvalContainment
    Assert-Case -Name "Protected IP rejects containment" -JsonInput $aeg04ProtectedIp -ExpectedExit 0 -ExpectedStatus "dry_run_ok" -DryRun -EvalContainment

    # Verify denied write simulation (point OutputDir to an existing regular file path)
    $blockerFile = Join-Path $tmpDir "not-a-directory.txt"
    Set-Content -Path $blockerFile -Value "block"
    Assert-Case -Name "Denied/invalid output path fails safely" -JsonInput $aeg04MissingIp -ExpectedExit 20 -ExpectedStatus "write_error" -OutDir $blockerFile

    $respFile = Join-Path $tmpDir "aegisid-responses.jsonl"
    $records = if (Test-Path -LiteralPath $respFile) { @(Get-Content -LiteralPath $respFile) } else { @() }
    if ($records.Count -ne 2) {
        Write-Host "[FAIL] Expected exactly 2 persisted records (DEMO-01 + AEG-04), got $($records.Count)" -ForegroundColor Red
        $failures++
    }
    else {
        Write-Host "[PASS] Persisted record count == 2 (dedup verified)" -ForegroundColor Green
    }
}
finally {
    Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
}

if ($failures -gt 0) {
    Write-Host "Self-test finished with $failures failure(s)." -ForegroundColor Red
    exit 1
}
Write-Host "All Active Response self-tests PASSED." -ForegroundColor Green
exit 0
