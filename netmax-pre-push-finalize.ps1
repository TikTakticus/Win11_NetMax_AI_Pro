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

# Alle Projekt-, Rechts- und Release-Dateien mit <REPO>- bzw. &lt;REPO&gt;-Platzhalter
$TargetFiles = @(
    "package.json",
    "README.md",
    "RELEASE_NOTES_v2.2.0.md",
    "win11_suite/README.md",
    "SECURITY.md",
    "win11_suite/SECURITY.md",
    "THIRD_PARTY_NOTICES.md",
    "win11_suite/THIRD_PARTY_NOTICES.md",
    "src/components/LegalModal.tsx",
    "src/data/suiteFiles.ts",
    "win11_suite/netmax_wireguard_app.py",
    "win11_suite/setup.iss",
    "build-exe/setup.iss",
    "win11_suite/generate_release_artifacts.py",
    "CONTRIBUTING.md",
    "docs/MANUAL_DE.md",
    "docs/MANUAL_EN.md",
    "legal/IMPRINT_TEMPLATE_DE.md",
    "legal/SECURITY.md",
    "legal/THIRD_PARTY_NOTICES.md",
    "release/GITHUB_REPO_META.md",
    "release/winget/Tiktakticus.Win11NetMaxPro.installer.yaml",
    "release/winget/Tiktakticus.Win11NetMaxPro.locale.en-US.yaml",
    "release/winget/Tiktakticus.Win11NetMaxPro.locale.de-DE.yaml",
    "release/scoop/win11-netmax-pro.json",
    "release/chocolatey/win11-netmax-pro.nuspec",
    "release/chocolatey/tools/chocolateyinstall.ps1",
    "release/chocolatey/tools/VERIFICATION.txt",
    "release/msstore/msstore_win32_submission.json",
    "release/msstore/STORE_LISTING_DE_EN.md",
    "release/portals/pad_file.xml"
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

    $matchesPlain = ([regex]::Matches($content, [regex]::Escape("<REPO>"))).Count
    $matchesXml   = ([regex]::Matches($content, [regex]::Escape("&lt;REPO&gt;"))).Count
    $matchesCount = $matchesPlain + $matchesXml
    if ($matchesCount -eq 0) {
        Write-Host "[OK] Kein <REPO> gefunden in: $relPath" -ForegroundColor DarkGray
        continue
    }

    $updatedContent = $content.Replace("<REPO>", $RepoName).Replace("&lt;REPO&gt;", $RepoName)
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
    "win11_suite/1_KLICK_BUILD_EXE.bat",
    "build-exe/BUILD_EXE.bat",
    "tools/github-clean/CLEAN_FOR_GITHUB.bat"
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

Write-Host "`n=== 4. Git-Index-, Staging- & Secret-Sicherheitspruefung (STRIKT) ===" -ForegroundColor Cyan
$hasSecurityViolation = $false

if (Get-Command git -ErrorAction SilentlyContinue) {
    $trackedFiles = @(git -C $RootPath ls-files 2>$null)
    $stagedFiles  = @(git -C $RootPath diff --cached --name-only --diff-filter=ACMR 2>$null)
    $allGitFiles  = @($trackedFiles + $stagedFiles | Where-Object { $_ -and $_.Trim() -ne "" } | Sort-Object -Unique)

    $forbiddenFiles = @($allGitFiles | Where-Object {
        ($_ -match '(?i)(\.exe$|\.spec$|\.wg$|\.dpapi$|\.conf\.bak$|\.bak$|\.key$|\.pem$|\.log$|\.pyc$|build_log\.txt$|crash_log\.txt$|crash_startup\.log$|^dist/|/dist/|^build/|/build/|^\.venv_build/|/\.venv_build/|^\.venv/|/\.venv/|^\.aistudio/|__pycache__/)') -or
        ($_ -match '(?i)\.conf$' -and $_ -notmatch '(?i)\.example\.conf$') -or
        ($_ -match '(?i)(^|/)\.env(\.|$)' -and $_ -notmatch '(?i)(^|/)\.env\.example$')
    })

    if ($forbiddenFiles.Count -gt 0) {
        $hasSecurityViolation = $true
        Write-Host "[ABBRUCH] Verbotene sensible Dateien oder Build-Artefakte im Git-Index/Staging gefunden:" -ForegroundColor Red
        $forbiddenFiles | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
        Write-Host "Hinweis: Mit 'git rm --cached <datei>' bzw. 'git reset HEAD <datei>' aus Git entfernen." -ForegroundColor Yellow
    } else {
        Write-Host "[OK] Keine echten *.conf, *.conf.bak, *.dpapi, *.key, *.pem, *.log, *.exe oder Build-Artefakte im Git-Index/Staging." -ForegroundColor Green
    }

    # Inhaltspruefung auf echte PrivateKey / PresharedKey Direktiven & 44-Zeichen-Base64-Keys
    $secretHits = New-Object System.Collections.Generic.List[string]
    $secretDirectiveRegex = '(?i)\b(PrivateKey|PresharedKey)\s*=\s*([^\s#]+)'
    $placeholderValueRegex = '(?i)^(<[^>]+>|\[REDACTED\]|\$\{[^}]+\}|xxx+|placeholder|your[_-]?key)$'
    $base64KeyRegex = '(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])'

    # 4a) Staged Diff (neu hinzugefuegte Zeilen) pruefen
    $stagedDiff = @(git -C $RootPath diff --cached -U0 -- . ":(exclude)win11_suite/tests/*" ":(exclude)*example.conf" ":(exclude)netmax-pre-push-finalize.ps1" 2>$null)
    $currentDiffFile = ""
    foreach ($dLine in $stagedDiff) {
        if ($dLine -match '^\+\+\+ b/(.+)$') {
            $currentDiffFile = $Matches[1]
            continue
        }
        if ($dLine.StartsWith("+") -and -not $dLine.StartsWith("+++")) {
            $added = $dLine.Substring(1)
            if ($added -match $secretDirectiveRegex) {
                $val = $Matches[2].Trim()
                if ($val -notmatch $placeholderValueRegex) {
                    $secretHits.Add("[STAGED] ${currentDiffFile}: $($Matches[1]) = [GEFUNDEN]")
                }
            } elseif ($added -match $base64KeyRegex) {
                $secretHits.Add("[STAGED] ${currentDiffFile}: Moeglicher 44-Zeichen-Base64-WireGuard-Key gefunden")
            }
        }
    }

    # 4b) Tracked Nicht-Test-/Nicht-Beispiel-Textdateien pruefen
    foreach ($relFile in $allGitFiles) {
        if ($relFile -match '(?i)(^win11_suite/tests/|\.example\.conf$|\.example\.wg$|netmax-pre-push-finalize\.ps1$|\.(png|jpg|jpeg|ico|zip|exe|pyc)$)') {
            continue
        }
        $absFile = Join-Path -Path $RootPath -ChildPath $relFile
        if (-not (Test-Path -LiteralPath $absFile -PathType Leaf)) { continue }
        $lines = Get-Content -LiteralPath $absFile -ErrorAction SilentlyContinue
        $ln = 0
        foreach ($line in $lines) {
            $ln++
            if ($line -match $secretDirectiveRegex) {
                $val = $Matches[2].Trim()
                if ($val -notmatch $placeholderValueRegex) {
                    $secretHits.Add("[TRACKED] ${relFile}:${ln}: $($Matches[1]) = [GEFUNDEN]")
                }
            } elseif ($line -match $base64KeyRegex) {
                $secretHits.Add("[TRACKED] ${relFile}:${ln}: Moeglicher 44-Zeichen-Base64-WireGuard-Key gefunden")
            }
        }
    }

    if ($secretHits.Count -gt 0) {
        $hasSecurityViolation = $true
        Write-Host "[ABBRUCH] Echte oder verdaechtige WireGuard-Schluessel (PrivateKey/PresharedKey) in Git erkannt!" -ForegroundColor Red
        $secretHits | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
        Write-Host "Push wird aus Sicherheitsgruenden blockiert. Bitte Secrets entfernen und erneut pruefen." -ForegroundColor Yellow
    } else {
        Write-Host "[OK] 0 echte PrivateKey-/PresharedKey-Werte oder Base64-Schluessel im Git-Index/Staging." -ForegroundColor Green
    }
} else {
    Write-Warning "git ist nicht im PATH verfuegbar - Git-Check uebersprungen."
}

if ($hasSecurityViolation) {
    Write-Host "`n[FEHLER] Pre-Push-Sicherheitspruefung FEHLGESCHLAGEN - Vorgang abgebrochen (Exit 1)." -ForegroundColor Red
    exit 1
}

Write-Host "`nFertig. Empfohlene letzte Checks vor dem Push:" -ForegroundColor Cyan
Write-Host "  1) python -m unittest discover -s win11_suite/tests -p `"test_*.py`" -v"
Write-Host "  2) npm run build"
Write-Host "  3) git status --ignored"

