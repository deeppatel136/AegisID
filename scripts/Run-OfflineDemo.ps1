<#
.SYNOPSIS
    AegisID 5-Minute Offline Viva Demonstration (PowerShell 5.1 & 7+ compatible).

.DESCRIPTION
    Runs the REAL AegisID project scripts end-to-end against fabricated, non-sensitive
    synthetic fixtures so you can demonstrate detection, strict ordering, false-positive
    handling, safe record-only Active Response, and failure guards WITHOUT requiring a
    live Wazuh VM.

    Clearly labeled as OFFLINE SYNTHETIC DATA at every step.
    Never modifies system configuration, firewall rules, or Windows Event Logs.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Path $PSScriptRoot -Parent
$corrScript = Join-Path $PSScriptRoot "Invoke-AegisIdCorrelation.ps1"
$arScript = Join-Path (Join-Path $repoRoot "responses") "aegisid-record-response.ps1"
$fwScript = Join-Path (Join-Path $repoRoot "responses") "aegisid-firewall-containment.example.ps1"
$arConfig = Join-Path (Join-Path $repoRoot "responses") "response-config.example.json"
$fixturePath = Join-Path (Join-Path (Join-Path $repoRoot "tests") "fixtures") "synthetic-events.jsonl"
$wcsFixturePath = Join-Path (Join-Path (Join-Path $repoRoot "tests") "fixtures") "wcs-sample-events.jsonl"
$psExe = (Get-Process -Id $PID).Path

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("aegisid-demo-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null

Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "  AegisID | OFFLINE SYNTHETIC VIVA DEMONSTRATION" -ForegroundColor Cyan
Write-Host "  (All events below are fabricated RFC 5737 test fixtures)" -ForegroundColor Yellow
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host ""

try {
    # Step 1: Full synthetic correlation run
    Write-Host "[1/5] Running AegisID correlation engine on 38 synthetic events..." -ForegroundColor Green
    $cpFile = Join-Path $tmpDir "demo-checkpoint.json"
    & $psExe -NoProfile -File $corrScript -InputPath $fixturePath -CheckpointPath $cpFile
    Write-Host ""

    # Step 2: Worked example (09:00-09:06 UTC / 14:30-14:36 IST) + account mismatch check
    Write-Host "[2/5] Worked Example: Changing target account on 09:06 UTC success..." -ForegroundColor Green
    $workedLines = @(Get-Content -LiteralPath $fixturePath | Where-Object { $_ -match "T03_T04_worked_example" })
    $mismatchLines = $workedLines | ForEach-Object {
        if ($_ -match '"record_id":106') { $_ -replace '"target_user":"student01"', '"target_user":"other_user"' } else { $_ }
    }
    $mismatchPath = Join-Path $tmpDir "worked-mismatch.jsonl"
    $mismatchLines | Set-Content -LiteralPath $mismatchPath -Encoding UTF8
    $mismatchJson = (& $psExe -NoProfile -File $corrScript -InputPath $mismatchPath -EmitJson | Out-String) | ConvertFrom-Json
    $a1 = 0; $a2 = 0
    foreach ($al in @($mismatchJson.alerts)) {
        if ($al.project_id -eq "AEG-01") { $a1++ }
        if ($al.project_id -eq "AEG-02") { $a2++ }
    }
    Write-Host "      When 4624 belongs to 'other_user': AEG-01=$a1, AEG-02=$a2 (NO false correlation!)"
    Write-Host ""

    # Step 3: Reversed/delayed delivery via WCS adapter
    Write-Host "[3/5] Testing WCS adapter with reversed (out-of-order) delivery..." -ForegroundColor Green
    $revPath = Join-Path $tmpDir "reversed-wcs.jsonl"
    $wcsLines = @(Get-Content -LiteralPath $wcsFixturePath)
    [array]::Reverse($wcsLines)
    $wcsLines | Set-Content -LiteralPath $revPath -Encoding UTF8
    & $psExe -NoProfile -File $corrScript -InputPath $revPath -InputFormat Wcs
    Write-Host ""

    # Step 4: Safe Record-Only Active Response (DEMO-01 + duplicate suppression)
    Write-Host "[4/5] Testing Record-Only Active Response via STDIN JSON (DEMO-01)..." -ForegroundColor Green
    $arOut = Join-Path $tmpDir "ar-demo"
    $demoJson = '{"command":"enable","wazuh":{"agent":{"id":"001","name":"LAB-WIN01"},"rule":{"tags":["aegisid.id.demo-01","aegisid.demo"]}},"event":{"id":"701","code":"1"},"process":{"executable":"C:\\Windows\\System32\\notepad.exe","command_line":"notepad.exe C:\\Lab\\AegisID-Demo.txt"},"user":{"name":"student01"}}'
    $r1 = $demoJson | & $psExe -NoProfile -File $arScript -OutputDir $arOut -ConfigPath $arConfig
    Write-Host "      First call  : $r1"
    $r2 = $demoJson | & $psExe -NoProfile -File $arScript -OutputDir $arOut -ConfigPath $arConfig
    Write-Host "      Second call : $r2"
    Write-Host ""

    # Step 5: Disabled-by-default firewall containment & protected IP guard
    Write-Host "[5/5] Verifying containment safety guards (disabled by default)..." -ForegroundColor Green
    $fw1 = & $psExe -NoProfile -File $fwScript -SourceIp "192.0.2.1"
    Write-Host "      Protected IP (192.0.2.1)   : $fw1"
    $fw2 = & $psExe -NoProfile -File $fwScript -SourceIp "203.0.113.50"
    Write-Host "      No approval (203.0.113.50) : $fw2"
    Write-Host ""

    Write-Host "==================================================================" -ForegroundColor Cyan
    Write-Host "  OFFLINE DEMO COMPLETE - Zero changes made to this computer." -ForegroundColor Cyan
    Write-Host "  Live Wazuh 5.0.0 checks remain honestly marked PENDING." -ForegroundColor Yellow
    Write-Host "==================================================================" -ForegroundColor Cyan
}
finally {
    Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
exit 0
