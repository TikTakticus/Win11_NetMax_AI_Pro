# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tiktakticus
<#
.SYNOPSIS
    Automated Pre-Upload & Anti-False-Positive Verification Script
    for Win11 NetMax Pro // WireGuard Unified Edition (+ Event Horizon AI DNS-Blackhole).
#>
[CmdletBinding()]
param(
    [string]$DistDir = ".\win11_suite"
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$failures = 0

function Assert-PathExists([string]$PathToCheck, [string]$Label) {
    if (Test-Path $PathToCheck) {
        Write-Host "[OK]   $Label ($PathToCheck)" -ForegroundColor Green
    } else {
        Write-Host "[FAIL] Fehlend: $Label ($PathToCheck)" -ForegroundColor Red
        $script:failures++
    }
}

Write-Host "=== Win11 NetMax Pro // Release Safety Verification ===" -ForegroundColor Cyan

# 1. Legal & Compliance Files
Assert-PathExists "LICENSE" "MIT License"
Assert-PathExists "SECURITY.md" "Security Policy"
Assert-PathExists "THIRD_PARTY_NOTICES.md" "Third-Party Notices"
Assert-PathExists "legal\PRIVACY.md" "GDPR/TDDDG Privacy Policy"
Assert-PathExists "legal\EULA_AND_DISCLAIMER_DE_EN.md" "EULA & Disclaimer (DE/EN)"
Assert-PathExists "legal\IMPRINT_TEMPLATE_DE.md" "Imprint Template (DDG)"
Assert-PathExists "win11_suite\version_info.txt" "PE Version Resource"
Assert-PathExists "win11_suite\setup.iss" "Inno Setup Script"
Assert-PathExists "release\portals\pad_file.xml" "PAD-XML 4.0 File"

# 2. Check Built EXEs (PE Metadata + Strict No-UPX Check)
if (Test-Path $DistDir) {
    $exes = Get-ChildItem -Path $DistDir -Filter "*.exe" -File -ErrorAction SilentlyContinue
    if ($exes.Count -eq 0) {
        Write-Host "[WARN] Keine .exe in '$DistDir' gefunden (erst 1_KLICK_BUILD_EXE.bat ausfuehren)." -ForegroundColor Yellow
    } else {
        foreach ($exe in $exes) {
            $vi = $exe.VersionInfo
            if ($vi.ProductName -and $vi.FileDescription -and $vi.LegalCopyright) {
                Write-Host "[OK]   PE-Metadaten vollstaendig: $($exe.Name) ($($vi.ProductVersion))" -ForegroundColor Green
            } else {
                Write-Host "[FAIL] Unvollstaendige PE-Metadaten: $($exe.Name)" -ForegroundColor Red
                $failures++
            }
            $bytes = [System.IO.File]::ReadAllBytes($exe.FullName)
            $ascii = [System.Text.Encoding]::ASCII.GetString($bytes, 0, [Math]::Min($bytes.Length, 4096))
            if ($ascii -match "UPX0|UPX1|UPX!") {
                Write-Host "[FAIL] UPX-Packer-Signatur erkannt in $($exe.Name) (verboten fuer Upload-Sicherheit!)" -ForegroundColor Red
                $failures++
            } else {
                Write-Host "[OK]   Kein UPX-Packer-Header in $($exe.Name)" -ForegroundColor Green
            }
        }
        Assert-PathExists (Join-Path $DistDir "SHA256SUMS.txt") "SHA256SUMS.txt"
        Assert-PathExists (Join-Path $DistDir "sbom.cdx.json") "CycloneDX SBOM"
        Assert-PathExists (Join-Path $DistDir "sbom.spdx.json") "SPDX SBOM"
    }
}

# 3. Verify All .bat and .ps1 Files Are Pure ASCII
$scripts = Get-ChildItem -Recurse -Include *.bat,*.ps1 -File | Where-Object { $_.FullName -notmatch 'node_modules|\.venv' }
foreach ($sc in $scripts) {
    $raw = [System.IO.File]::ReadAllBytes($sc.FullName)
    $nonAscii = ($raw | Where-Object { $_ -gt 127 }).Count
    if ($nonAscii -gt 0) {
        Write-Host "[FAIL] Nicht-ASCII-Bytes ($nonAscii) in $($sc.FullName)" -ForegroundColor Red
        $failures++
    }
}
Write-Host "[OK]   ASCII-Pruefung fuer $($scripts.Count) Batch/PowerShell-Skripte abgeschlossen." -ForegroundColor Green

if ($failures -gt 0) {
    Write-Host "=== FEHLGESCHLAGEN: $failures Problem(e) gefunden ===" -ForegroundColor Red
    exit 1
}

Write-Host "=== ALLE UPLOAD-SICHERHEITSPRUEFUNGEN BESTANDEN ===" -ForegroundColor Green
exit 0
