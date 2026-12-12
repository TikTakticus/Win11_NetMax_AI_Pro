# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tiktakticus

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true, HelpMessage = "Endgueltiger GitHub-Repository-Name (z. B. NetMax-WireGuard-Suite)")]
    [ValidatePattern('^[A-Za-z0-9._-]+$')]
    [string]$RepoName,

    [Parameter(Mandatory = $false)]
    [string]$RootPath = (Get-Location).Path
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Die 9 gemeldeten Dateien plus src/data/suiteFiles.ts (falls dort eingebetteter Quelltext <REPO> enthaelt)
$TargetFiles = @(
    "package.json",
    "README.md",
    "win11_suite/README.md",
    "SECURITY.md",
    "win11_suite/SECURITY.md",
    "THIRD_PARTY_NOTICES.md",
    "win11_suite/THIRD_PARTY_NOTICES.md",
    "src/components/LegalModal.tsx",
    "src/data/suiteFiles.ts",
    "win11_suite/netmax_wireguard_app.py"
)

$Utf8WithBom = New-Object System.Text.UTF8Encoding($true)
$Utf8NoBom   = New-Object System.Text.UTF8Encoding($false)

Write-Host "=== 1. Ersetze <REPO> durch '$RepoName' ===" -ForegroundColor Cyan

foreach ($relPath in $TargetFiles) {
    $fullPath = Join-Path -Path $RootPath -ChildPath $relPath
    if (-not (Test-Path -LiteralPath $fullPath)) {
        Write-Warning "Datei nicht gefunden (uebersprungen): $relPath"
        continue
    }

    $rawBytes = [System.IO.File]::ReadAllBytes($fullPath)
    $hasBom = ($rawBytes.Length -ge 3 -and $rawBytes[0] -eq 0xEF -and $rawBytes[1] -eq 0xBB -and $rawBytes[2] -eq 0xBF)

    if ($hasBom) {
        $content = $Utf8NoBom.GetString($rawBytes, 3, $rawBytes.Length - 3)
    } else {
        $content = $Utf8NoBom.GetString($rawBytes)
    }

    $matchesCount = ([regex]::Matches($content, [regex]::Escape("<REPO>"))).Count
    if ($matchesCount -eq 0) {
        Write-Host "[OK] Kein <REPO> gefunden in: $relPath" -ForegroundColor DarkGray
        continue
    }

    $updatedContent = $content.Replace("<REPO>", $RepoName)
    $targetEncoding = if ($hasBom) { $Utf8WithBom } else { $Utf8NoBom }

    if ($PSCmdlet.ShouldProcess($relPath, "Ersetze $matchesCount Vorkommen von <REPO>")) {
        [System.IO.File]::WriteAllText($fullPath, $updatedContent, $targetEncoding)
        Write-Host "[AKTUALISIERT] $relPath ($matchesCount Ersetzung(en))" -ForegroundColor Green
    }
}

Write-Host "`n=== 2. Vollscan auf verbliebene <REPO>-Platzhalter ===" -ForegroundColor Cyan
$scriptName = Split-Path -Leaf $MyInvocation.MyCommand.Path
$remaining = Get-ChildItem -Path $RootPath -Recurse -File -ErrorAction SilentlyContinue |
    Where-Object {
        $_.FullName -notmatch '[\\/](\.git|node_modules|dist|build|\.venv_build|\.venv|__pycache__)[\\/]' -and
        $_.Name -ne $scriptName -and
        $_.Extension -notin @('.exe', '.pyc', '.png', '.jpg', '.jpeg', '.ico', '.zip')
    } |
    Select-String -Pattern "<REPO>" -SimpleMatch -ErrorAction SilentlyContinue

if ($remaining) {
    Write-Warning "Verbliebene <REPO>-Treffer gefunden:"
    $remaining | ForEach-Object { Write-Host "  $($_.Path):$($_.LineNumber): $($_.Line.Trim())" -ForegroundColor Yellow }
} else {
    Write-Host "[OK] 0 verbliebene <REPO>-Platzhalter im Repository." -ForegroundColor Green
}

Write-Host "`n=== 3. Batch-Encoding-Check (NON_ASCII=0) ===" -ForegroundColor Cyan
$BatFiles = @(
    "win11_suite/Start_Direct_Admin.bat",
    "win11_suite/1_KLICK_BUILD_EXE.bat"
)
foreach ($batRel in $BatFiles) {
    $batFull = Join-Path -Path $RootPath -ChildPath $batRel
    if (Test-Path -LiteralPath $batFull) {
        $bytes = [System.IO.File]::ReadAllBytes($batFull)
        $nonAscii = ($bytes | Where-Object { $_ -gt 0x7F }).Count
        $color = if ($nonAscii -eq 0) { "Green" } else { "Red" }
        Write-Host "$batRel -> NON_ASCII=$nonAscii" -ForegroundColor $color
    } else {
        Write-Warning "Batch-Datei nicht gefunden: $batRel"
    }
}

Write-Host "`n=== 4. Git-Index- & Secret-Sicherheitspruefung ===" -ForegroundColor Cyan
if (Get-Command git -ErrorAction SilentlyContinue) {
    $trackedFiles = git -C $RootPath ls-files 2>$null
    $trackedSensitive = $trackedFiles | Where-Object {
        ($_ -match '(\.exe$|\.apk$|\.wg$|\.log$|\.env$|\.pyc$|^dist/|/dist/|^build/|/build/|^\.venv_build/|^\.aistudio/|__pycache__/)') -or
        ($_ -match '\.conf$' -and $_ -notmatch '\.example\.conf$')
    }
    if ($trackedSensitive) {
        Write-Warning "Potenziell sensible Dateien oder Build-Artefakte im Git-Index gefunden:"
        $trackedSensitive | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
        Write-Host "Hinweis: Mit 'git rm --cached <datei>' aus dem Index entfernen, ohne sie lokal zu loeschen." -ForegroundColor Yellow
    } else {
        Write-Host "[OK] Keine echten *.conf, *.wg, *.log, .env, *.exe oder Build-Artefakte im Git-Index." -ForegroundColor Green
    }
} else {
    Write-Warning "git ist nicht im PATH verfuegbar - Git-Check uebersprungen."
}

Write-Host "`nFertig. Empfohlene letzte Checks vor dem Push:" -ForegroundColor Cyan
Write-Host "  1) python -m unittest discover -s win11_suite/tests -p `"test_*.py`" -v"
Write-Host "  2) npm run build"
Write-Host "  3) git status --ignored"
