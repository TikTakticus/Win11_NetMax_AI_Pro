# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tiktakticus
<#
.SYNOPSIS
    GitHub Data Sanitizer & Privacy Scanner for Win11 NetMax Pro.
    Safe-by-Default (Dry-Run). Never modifies files unless -Apply or -ExportCleanCopy is specified.
.DESCRIPTION
    Scans the repository for leaked secrets (GitHub/Google/OpenAI/AWS tokens, PEM/SSH keys,
    WireGuard PrivateKey/PresharedKey, webhooks, passwords), personal Windows user paths,
    private emails, and sensitive build artifacts. Checks Git identity and provides history cleanup advice.
.EXAMPLE
    .\tools\github-clean\clean_for_github.ps1
    Runs a read-only Dry-Run audit.
.EXAMPLE
    .\tools\github-clean\clean_for_github.ps1 -ExportCleanCopy
    Creates a clean upload-ready copy (without .git or sensitive artifacts) without modifying the source folder.
.EXAMPLE
    .\tools\github-clean\clean_for_github.ps1 -Apply
    Creates a safety ZIP backup in %TEMP% first, then removes junk files and anonymizes C:\Users\<Name>\ paths.
#>
[CmdletBinding()]
param(
    [string]$RootPath = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path,
    [switch]$ExportCleanCopy,
    [string]$OutputDir = "",
    [switch]$Apply,
    [string[]]$ExtraSensitiveTerms = @(),
    [switch]$FailOnFindings
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

if ($Apply -and $ExportCleanCopy) {
    Write-Host "[ERROR] Please choose either -ExportCleanCopy (recommended) OR -Apply, not both." -ForegroundColor Red
    exit 1
}

$ModeLabel = if ($ExportCleanCopy) { "EXPORT-CLEAN-COPY" } elseif ($Apply) { "APPLY (WITH ZIP BACKUP)" } else { "DRY-RUN (READ-ONLY)" }
Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "  GitHub Privacy Sanitizer & Secret Scanner // Mode: $ModeLabel" -ForegroundColor Cyan
Write-Host "  Root: $RootPath" -ForegroundColor DarkCyan
Write-Host "========================================================================" -ForegroundColor Cyan

$SkipDirPattern = '[\\/](\.git|node_modules|dist|build|\.venv|\.venv_build|__pycache__|bin|obj|\.vs|\.aistudio)[\\/]'
$BinaryExts = @('.exe', '.dll', '.pdb', '.png', '.jpg', '.jpeg', '.ico', '.gif', '.zip', '.7z', '.pdf', '.pyc', '.woff', '.woff2', '.ttf', '.lock')

$SecretFindings   = New-Object System.Collections.Generic.List[string]
$PersonalFindings = New-Object System.Collections.Generic.List[string]
$JunkFilesFound   = New-Object System.Collections.Generic.List[string]
$JunkDirsFound    = New-Object System.Collections.Generic.List[string]

# Regex definitions (pure ASCII)
$SecretPatterns = @(
    @{ Name = "GitHub Token";           Regex = '\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,}|ghu_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9]{20,})\b' },
    @{ Name = "Google/AI Studio Key";   Regex = '\bAIza[0-9A-Za-z_-]{35}\b' },
    @{ Name = "OpenAI/API Key";         Regex = '\bsk-(proj-)?[A-Za-z0-9_-]{24,}\b' },
    @{ Name = "AWS Access Key";         Regex = '\bAKIA[0-9A-Z]{16}\b' },
    @{ Name = "PEM/SSH Private Key";    Regex = '-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----' },
    @{ Name = "Discord/Slack Webhook";  Regex = '(https?://(canary\.|ptb\.)?discord(app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+|https?://hooks\.slack\.com/services/[A-Za-z0-9/_-]+)' }
)

$WgDirectiveRegex   = '(?i)\b(PrivateKey|PresharedKey)\s*=\s*([^\s#]+)'
$PlaceholderValRx   = '(?i)^(<[^>]+>|\[REDACTED\]|\$\{[^}]+\}|xxx+|placeholder|your[_-]?key|YOUR_API_KEY_HERE)$'
$Base64WgKeyRegex   = '(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])'
$WinUserPathRegex   = '(?i)[A-Z]:\\Users\\(?!\[USER\]|<USER>|<Name>|<EchterName>|Public\\|Default\\)([A-Za-z0-9._-]{2,})\\'
$EmailRegex         = '(?i)\b[A-Za-z0-9._%+-]+@(?!example\.com\b|example\.org\b|users\.noreply\.github\.com\b|localhost\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'

# 1. File & Build Hygiene Scan
Write-Host "`n[1/4] Scanning for sensitive files and build junk..." -ForegroundColor Yellow
$AllItems = Get-ChildItem -LiteralPath $RootPath -Recurse -Force -ErrorAction SilentlyContinue
foreach ($item in $AllItems) {
    $rel = $item.FullName.Substring($RootPath.Length).TrimStart('\', '/')
    if ($rel -match '(^|[\\/])\.git([\\/]|$)') { continue }

    if ($item.PSIsContainer) {
        if ($item.Name -in @('bin', 'obj', '.vs', 'node_modules', '__pycache__', '.venv', '.venv_build')) {
            if ($rel -notmatch '(^|[\\/])(node_modules|\.venv|\.venv_build)[\\/].+') {
                $JunkDirsFound.Add($rel)
            }
        }
        continue
    }

    if ($item.FullName -match $SkipDirPattern) { continue }

    $isSensitiveFile = (
        ($item.Name -match '(?i)^\.env(\..+)?$' -and $item.Name -notmatch '(?i)^\.env\.example$') -or
        ($item.Extension -in @('.key', '.pem', '.pfx', '.pdb', '.user', '.suo', '.log', '.sqlite', '.dpapi', '.bak')) -or
        ($item.Name -match '(?i)^wg.*\.conf$' -and $item.Name -notmatch '(?i)\.example\.conf$') -or
        ($item.Name -match '(?i)\.conf$' -and $item.Name -notmatch '(?i)\.example\.conf$') -or
        ($item.Name -match '(?i)^(user_config\.json|event_horizon_dns_backup\.json|crash_log\.txt|crash_startup\.log|build_log\.txt)$')
    )
    if ($isSensitiveFile) {
        $JunkFilesFound.Add($rel)
    }
}

if ($JunkFilesFound.Count -eq 0 -and $JunkDirsFound.Count -eq 0) {
    Write-Host "  [OK] No sensitive stray files detected." -ForegroundColor Green
} else {
    foreach ($jf in $JunkFilesFound) { Write-Host "  [FILE] $jf" -ForegroundColor Yellow }
    foreach ($jd in $JunkDirsFound)  { Write-Host "  [DIR]  $jd (excluded from clean upload)" -ForegroundColor DarkYellow }
}

# 2. Content Scan (Secrets & Personal Data)
Write-Host "`n[2/4] Scanning source, scripts and docs for secrets & personal paths..." -ForegroundColor Yellow
$TextFiles = $AllItems | Where-Object {
    -not $_.PSIsContainer -and
    $_.FullName -notmatch $SkipDirPattern -and
    $_.FullName -notmatch '[\\/]public[\\/]assets[\\/]aistudio[\\/]' -and
    $_.Extension.ToLowerInvariant() -notin $BinaryExts
}

foreach ($tf in $TextFiles) {
    $rel = $tf.FullName.Substring($RootPath.Length).TrimStart('\', '/')
    # Skip self and unit test fixtures for synthetic pattern checks
    $isSelfOrTest = ($rel -match '(?i)(tools[\\/]github-clean[\\/]clean_for_github\.ps1$|netmax-pre-push-finalize\.ps1$|\.gitleaks\.toml$|win11_suite[\\/]tests[\\/]|\.example\.conf$)')

    $lines = Get-Content -LiteralPath $tf.FullName -ErrorAction SilentlyContinue
    if (-not $lines) { continue }

    $lineNo = 0
    foreach ($line in $lines) {
        $lineNo++
        if (-not $isSelfOrTest) {
            foreach ($sp in $SecretPatterns) {
                if ($line -match $sp.Regex) {
                    $SecretFindings.Add("[$($sp.Name)] ${rel}:${lineNo}")
                }
            }
            if ($line -match $WgDirectiveRegex) {
                $val = $Matches[2].Trim()
                if ($val -notmatch $PlaceholderValRx) {
                    $SecretFindings.Add("[WireGuard $($Matches[1])] ${rel}:${lineNo}")
                }
            } elseif ($line -match $Base64WgKeyRegex) {
                $SecretFindings.Add("[Possible 44-char WireGuard Base64 Key] ${rel}:${lineNo}")
            }
        }

        if (-not $isSelfOrTest -and $line -match $WinUserPathRegex) {
            $PersonalFindings.Add("[Windows User Path] ${rel}:${lineNo}")
        }
        if (-not $isSelfOrTest -and $line -match $EmailRegex) {
            $PersonalFindings.Add("[Email Address] ${rel}:${lineNo} -> $($Matches[0])")
        }
        foreach ($term in $ExtraSensitiveTerms) {
            if ($term -and $line -match [regex]::Escape($term)) {
                $PersonalFindings.Add("[Custom Term '$term'] ${rel}:${lineNo}")
            }
        }
    }
}

if ($SecretFindings.Count -eq 0) {
    Write-Host "  [OK] 0 secrets or private keys detected." -ForegroundColor Green
} else {
    Write-Host "  [FAIL] $($SecretFindings.Count) secret/key finding(s) detected:" -ForegroundColor Red
    foreach ($sf in $SecretFindings) { Write-Host "    - $sf" -ForegroundColor Red }
}

if ($PersonalFindings.Count -eq 0) {
    Write-Host "  [OK] 0 personal Windows user paths or private emails detected." -ForegroundColor Green
} else {
    Write-Host "  [WARN] $($PersonalFindings.Count) personal data finding(s) detected:" -ForegroundColor Yellow
    foreach ($pf in $PersonalFindings) { Write-Host "    - $pf" -ForegroundColor Yellow }
}

# 3. Git Identity & History Advisory
Write-Host "`n[3/4] Checking Git identity & history hygiene..." -ForegroundColor Yellow
if (Get-Command git -ErrorAction SilentlyContinue) {
    $gitEmail = (git -C $RootPath config user.email 2>$null)
    if ($gitEmail) {
        if ($gitEmail -match 'users\.noreply\.github\.com$') {
            Write-Host "  [OK] Git user.email uses GitHub No-Reply address: $gitEmail" -ForegroundColor Green
        } else {
            Write-Host "  [WARN] Git user.email is '$gitEmail'." -ForegroundColor Yellow
            Write-Host "         Tip: Protect your private email with GitHub No-Reply:" -ForegroundColor DarkYellow
            Write-Host "         git config user.email `"<ID>+<USERNAME>@users.noreply.github.com`"" -ForegroundColor DarkYellow
        }
    } else {
        Write-Host "  [INFO] No local git user.email configured in this folder." -ForegroundColor DarkGray
    }

    if (Test-Path (Join-Path $RootPath ".git")) {
        Write-Host "  [INFO] Git history tip: If a secret was EVER committed before, rewrite history:" -ForegroundColor DarkGray
        Write-Host "         Option A: git filter-repo --invert-paths --path <leaked-file>" -ForegroundColor DarkGray
        Write-Host "         Option B: git checkout --orphan clean-main && git add -A && git commit -m `"Initial clean release`"" -ForegroundColor DarkGray
    }
} else {
    Write-Host "  [INFO] git not found in PATH - skipping Git identity check." -ForegroundColor DarkGray
}

# 4. Action Execution (-ExportCleanCopy or -Apply)
Write-Host "`n[4/4] Action phase ($ModeLabel)..." -ForegroundColor Yellow
if ($ExportCleanCopy) {
    if (-not $OutputDir) {
        $stamp = Get-Date -Format "yyyyMMdd_HHmmss"
        $OutputDir = Join-Path ([System.IO.Path]::GetDirectoryName($RootPath)) ("$(Split-Path -Leaf $RootPath)_GITHUB_CLEAN_$stamp")
    }
    Write-Host "  Creating clean GitHub upload copy at: $OutputDir" -ForegroundColor Cyan
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

    $Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    foreach ($item in $AllItems) {
        if ($item.PSIsContainer) { continue }
        $rel = $item.FullName.Substring($RootPath.Length).TrimStart('\', '/')
        if ($rel -match '(^|[\\/])(\.git|node_modules|dist|build|\.venv|\.venv_build|__pycache__|bin|obj|\.vs|\.aistudio)([\\/]|$)') { continue }
        if ($JunkFilesFound.Contains($rel)) { continue }

        $dest = Join-Path $OutputDir $rel
        $destParent = Split-Path -Parent $dest
        if (-not (Test-Path $destParent)) { New-Item -ItemType Directory -Path $destParent -Force | Out-Null }

        if ($item.Extension.ToLowerInvariant() -notin $BinaryExts -and $rel -notmatch '(?i)clean_for_github\.ps1$') {
            $txt = [System.IO.File]::ReadAllText($item.FullName)
            $sanitized = [regex]::Replace($txt, $WinUserPathRegex, '%USERPROFILE%\')
            [System.IO.File]::WriteAllText($dest, $sanitized, $Utf8NoBom)
        } else {
            Copy-Item -LiteralPath $item.FullName -Destination $dest -Force
        }
    }
    Write-Host "  [OK] Clean upload copy ready (original folder untouched): $OutputDir" -ForegroundColor Green
} elseif ($Apply) {
    $backupZip = Join-Path $env:TEMP ("NetMaxPro_PreClean_Backup_" + (Get-Date -Format "yyyyMMdd_HHmmss") + ".zip")
    Write-Host "  Creating safety backup ZIP: $backupZip" -ForegroundColor Cyan
    $filesToBackup = $TextFiles | Select-Object -ExpandProperty FullName
    if ($filesToBackup.Count -gt 0) {
        Compress-Archive -LiteralPath $filesToBackup -DestinationPath $backupZip -Force
    }
    foreach ($jf in $JunkFilesFound) {
        $abs = Join-Path $RootPath $jf
        if (Test-Path -LiteralPath $abs) {
            Remove-Item -LiteralPath $abs -Force
            Write-Host "  [REMOVED] $jf" -ForegroundColor Yellow
        }
    }
    $Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    foreach ($tf in $TextFiles) {
        $rel = $tf.FullName.Substring($RootPath.Length).TrimStart('\', '/')
        if ($rel -match '(?i)clean_for_github\.ps1$') { continue }
        $txt = [System.IO.File]::ReadAllText($tf.FullName)
        if ($txt -match $WinUserPathRegex) {
            $sanitized = [regex]::Replace($txt, $WinUserPathRegex, '%USERPROFILE%\')
            [System.IO.File]::WriteAllText($tf.FullName, $sanitized, $Utf8NoBom)
            Write-Host "  [ANONYMIZED] $rel" -ForegroundColor Green
        }
    }
    Write-Host "  [OK] Cleanup applied. Backup stored at: $backupZip" -ForegroundColor Green
} else {
    Write-Host "  [INFO] Dry-Run complete. No files were modified." -ForegroundColor Cyan
    Write-Host "         To export a clean upload copy:  .\tools\github-clean\clean_for_github.ps1 -ExportCleanCopy" -ForegroundColor DarkCyan
    Write-Host "         To apply cleanup in-place:      .\tools\github-clean\clean_for_github.ps1 -Apply" -ForegroundColor DarkCyan
}

$totalCritical = $SecretFindings.Count + $JunkFilesFound.Count
if ($FailOnFindings -and $totalCritical -gt 0) {
    Write-Host "`n[BLOCKED] Upload blocked due to $totalCritical secret/sensitive-file finding(s)." -ForegroundColor Red
    exit 1
}

Write-Host "`n=== GitHub Sanitizer Finished ===" -ForegroundColor Green
exit 0
