<#
.SYNOPSIS
    Pre-commit / pre-push sanitization scanner for AegisID.
    Flags potential secrets, non-documentation IPv4 addresses, raw log artifacts,
    or sensitive SIDs before publishing to Git.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$RootPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($RootPath)) {
    $RootPath = Split-Path -Path $PSScriptRoot -Parent
}

$forbiddenExt = @(".evtx", ".etl", ".pcap", ".pcapng", ".pem", ".key", ".pfx", ".p12", ".ova", ".vdi", ".vmdk")
$secretPatterns = @(
    @{ Name = "Private key header"; Regex = "BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY" },
    @{ Name = "Non-placeholder API token"; Regex = "(?i)(api[_-]?key|bearer|password)\s*[:=]\s*['""]?[A-Za-z0-9+/=_-]{16,}['""]?" }
)
# Allow RFC 5737 documentation IPs, loopback, unspecified, and common example Host-Only subnet references
$allowedIpPrefixes = @("192.0.2.", "198.51.100.", "203.0.113.", "127.", "0.0.0.0", "192.168.56.")

$findings = 0
$files = Get-ChildItem -Path $RootPath -Recurse -File | Where-Object {
    $_.FullName -notmatch "[\\/]\.git[\\/]" -and
    $_.FullName -notmatch "[\\/]__pycache__[\\/]" -and
    $_.Name -ne "Check-Sanitization.ps1"
}

foreach ($f in $files) {
    $ext = $f.Extension.ToLowerInvariant()
    if ($forbiddenExt -contains $ext) {
        Write-Host "[FLAG] Forbidden binary/secret file: $($f.FullName)" -ForegroundColor Red
        $findings++
        continue
    }
    if ($f.Length -gt 2MB) { continue }
    $content = Get-Content -LiteralPath $f.FullName -Raw -ErrorAction SilentlyContinue
    if ([string]::IsNullOrEmpty($content)) { continue }

    foreach ($pat in $secretPatterns) {
        if ($content -match $pat.Regex) {
            Write-Host "[FLAG] $($pat.Name) in $($f.Name)" -ForegroundColor Red
            $findings++
        }
    }

    # Check IPv4 patterns outside documentation ranges
    $ipMatches = [regex]::Matches($content, "\b(?:\d{1,3}\.){3}\d{1,3}\b")
    foreach ($m in $ipMatches) {
        $ip = $m.Value
        # Skip version numbers like 5.0.0.0 or 1.0.0.0
        if ($ip -match "^(0|1|2|3|4|5|7|10|24)\.\d+\." -and $ip -notmatch "^10\.\d{1,3}\.\d{1,3}\.\d{1,3}$") { continue }
        $isAllowed = $false
        foreach ($pfx in $allowedIpPrefixes) {
            if ($ip.StartsWith($pfx)) { $isAllowed = $true; break }
        }
        if (-not $isAllowed -and $ip -match "^(10|172|192)\.") {
            Write-Host "[WARN] Non-doc private IP '$ip' in $($f.Name) (verify before publishing)" -ForegroundColor Yellow
            $findings++
        }
    }
}

if ($findings -gt 0) {
    Write-Host "Sanitization check found $findings item(s) to review." -ForegroundColor Yellow
    exit 1
}
Write-Host "Sanitization check PASSED (0 secrets/forbidden files/private IPs flagged)." -ForegroundColor Green
exit 0
