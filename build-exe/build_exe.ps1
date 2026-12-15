# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tiktakticus
<#
.SYNOPSIS
    Universal 1-Click Windows EXE, Setup Installer, SHA-256 & SBOM Builder
    for Win11 NetMax Pro // WireGuard Unified Edition (v2.2.0).
.DESCRIPTION
    1. Preflight checks for Python (3.11-3.13 recommended), Nuitka/PyInstaller, and Inno Setup 6.
    2. Optional automatic PNG/SVG -> multi-size Windows .ico generation (16x16..256x256).
    3. Builds Portable x64 EXE without UPX (Nuitka primary with PyInstaller --noupx fallback)
       embedding PE VersionInfo and PerMonitorV2 app.manifest.
    4. Builds Inno Setup 6 Installer (Setup_x64.exe) if ISCC.exe is present.
    5. Generates dist/SHA256SUMS.txt, dist/sbom.cdx.json, and dist/sbom.spdx.json.
    6. Optional Code Signing hook (SignTool.exe / Azure Trusted Signing / SignPath.io).
.EXAMPLE
    .\build-exe\build_exe.ps1
.EXAMPLE
    .\build-exe\build_exe.ps1 -Compiler PyInstaller
#>
[CmdletBinding()]
param(
    [ValidateSet("Auto", "Nuitka", "PyInstaller")]
    [string]$Compiler = "Auto",
    [string]$AppVersion = "2.2.0",
    [string]$IconSource = "",
    [switch]$SkipInstaller
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$RootDir    = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$SuiteDir   = Join-Path $RootDir "win11_suite"
$DistDir    = Join-Path $RootDir "dist"
$VenvDir    = Join-Path $RootDir ".venv_build"
$AppPy      = Join-Path $SuiteDir "netmax_wireguard_app.py"
$VersionTxt = Join-Path $SuiteDir "version_info.txt"
$Manifest   = Join-Path $PSScriptRoot "app.manifest"
$SetupIss   = Join-Path $PSScriptRoot "setup.iss"
$GenScript  = Join-Path $SuiteDir "generate_release_artifacts.py"

$PortableName = "Win11_NetMax_Pro_v${AppVersion}_Portable_x64.exe"
$PortableOut  = Join-Path $DistDir $PortableName

Write-Host "=== [1/6] Preflight Check (Python, Compiler, Inno Setup 6) ===" -ForegroundColor Cyan

# Detect Python 3.11-3.13 (or fallback python)
$PyCmd = $null
if (Get-Command py -ErrorAction SilentlyContinue) {
    foreach ($ver in @("-3.12", "-3.13", "-3.11", "-3")) {
        $test = & py $ver --version 2>$null
        if ($LASTEXITCODE -eq 0) {
            $PyCmd = @("py", $ver)
            Write-Host "[OK] Python detected: $test (via py $ver)" -ForegroundColor Green
            break
        }
    }
}
if (-not $PyCmd -and (Get-Command python -ErrorAction SilentlyContinue)) {
    $test = & python --version 2>$null
    if ($LASTEXITCODE -eq 0) {
        $PyCmd = @("python")
        Write-Host "[OK] Python detected: $test" -ForegroundColor Green
    }
}
if (-not $PyCmd) {
    Write-Host "[FAIL] Python 3.11-3.13 not found!" -ForegroundColor Red
    Write-Host "       Install via Winget: winget install --id Python.Python.3.12 -e" -ForegroundColor Yellow
    exit 1
}

# Check Inno Setup 6 (optional for Setup_x64.exe)
$IsccPath = @(
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "${env:ProgramFiles}\Inno Setup 6\ISCC.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1

if ($IsccPath) {
    Write-Host "[OK] Inno Setup 6 detected: $IsccPath" -ForegroundColor Green
} else {
    Write-Host "[WARN] Inno Setup 6 (ISCC.exe) not found. Portable EXE will still be built." -ForegroundColor Yellow
    Write-Host "       To also build Setup_x64.exe: winget install --id JRSoftware.InnoSetup -e" -ForegroundColor DarkYellow
}

New-Item -ItemType Directory -Path $DistDir -Force | Out-Null

Write-Host "`n=== [2/6] Prepare Isolated Build Venv ===" -ForegroundColor Cyan
$VenvPy = Join-Path $VenvDir "Scripts\python.exe"
if (-not (Test-Path $VenvPy)) {
    if ($PyCmd.Count -eq 2) {
        & $PyCmd[0] $PyCmd[1] -m venv $VenvDir
    } else {
        & $PyCmd[0] -m venv $VenvDir
    }
}
& $VenvPy -m pip install --upgrade pip --quiet
& $VenvPy -m pip install -r (Join-Path $SuiteDir "requirements.txt") --quiet

# Optional Multi-Size Icon Generator (16, 24, 32, 48, 64, 128, 256)
$IconFile = Join-Path $PSScriptRoot "app_icon.ico"
if ($IconSource -and (Test-Path $IconSource)) {
    Write-Host "[INFO] Generating multi-size Windows .ico from $IconSource..." -ForegroundColor Cyan
    & $VenvPy -c "from PIL import Image; img=Image.open(r'$IconSource').convert('RGBA'); img.save(r'$IconFile', format='ICO', sizes=[(16,16),(24,24),(32,32),(48,48),(64,64),(128,128),(256,256)])"
} elseif (-not (Test-Path $IconFile)) {
    Write-Host "[INFO] Generating default multi-size vector-styled Windows .ico (16..256px)..." -ForegroundColor Cyan
    $iconPy = @"
from PIL import Image, ImageDraw
img = Image.new('RGBA', (256, 256), (11, 17, 32, 255))
d = ImageDraw.Draw(img)
d.rounded_rectangle([16, 16, 240, 240], radius=48, fill=(15, 23, 42, 255), outline=(56, 189, 248, 255), width=10)
d.ellipse([64, 64, 192, 192], fill=(2, 6, 23, 255), outline=(16, 185, 129, 255), width=12)
d.ellipse([104, 104, 152, 152], fill=(56, 189, 248, 255))
img.save(r'$IconFile', format='ICO', sizes=[(16,16),(24,24),(32,32),(48,48),(64,64),(128,128),(256,256)])
"@
    & $VenvPy -c $iconPy
}

Write-Host "`n=== [3/6] Compile Portable EXE (Strict ZERO-UPX) ===" -ForegroundColor Cyan
$UseNuitka = $false
if ($Compiler -eq "Nuitka") {
    $UseNuitka = $true
} elseif ($Compiler -eq "Auto") {
    # Use Nuitka automatically if a C compiler (MSVC cl.exe or gcc) is available; otherwise fallback to PyInstaller --noupx
    if ((Get-Command cl.exe -ErrorAction SilentlyContinue) -or (Get-Command gcc.exe -ErrorAction SilentlyContinue)) {
        $UseNuitka = $true
    }
}

if ($UseNuitka) {
    Write-Host "[INFO] Building with Nuitka (--standalone --onefile --windows-console-mode=disable)..." -ForegroundColor Green
    & $VenvPy -m pip install nuitka ordered-set zstandard --quiet
    $nuitkaArgs = @(
        "-m", "nuitka",
        "--standalone",
        "--onefile",
        "--windows-console-mode=disable",
        "--enable-plugin=tk-inter",
        "--include-module=event_horizon_dns",
        "--company-name=Tiktakticus (Open Source)",
        "--product-name=Win11 NetMax Pro - WireGuard Unified",
        "--file-version=$AppVersion.0",
        "--product-version=$AppVersion.0",
        "--file-description=Win11 NetMax Pro - WireGuard Unified & Event Horizon AI DNS-Blackhole",
        "--copyright=Copyright (c) 2026 Tiktakticus (MIT License)",
        "--output-dir=$DistDir",
        "--output-filename=$PortableName"
    )
    if (Test-Path $IconFile) { $nuitkaArgs += "--windows-icon-from-ico=$IconFile" }
    $nuitkaArgs += $AppPy
    $env:PYTHONPATH = $SuiteDir
    & $VenvPy @nuitkaArgs
    if ($LASTEXITCODE -ne 0) { throw "Nuitka build failed with exit code $LASTEXITCODE" }
} else {
    Write-Host "[INFO] Building with PyInstaller (--onefile --windowed --noupx + PE metadata + app.manifest)..." -ForegroundColor Green
    & $VenvPy -m pip install pyinstaller --quiet
    $pyiArgs = @(
        "-m", "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--windowed",
        "--noupx",
        "--name", [System.IO.Path]::GetFileNameWithoutExtension($PortableName),
        "--distpath", $DistDir,
        "--paths", $SuiteDir,
        "--hidden-import", "event_horizon_dns",
        "--collect-all", "customtkinter"
    )
    if (Test-Path $VersionTxt) { $pyiArgs += @("--version-file", $VersionTxt) }
    if (Test-Path $Manifest)   { $pyiArgs += @("--manifest", $Manifest) }
    if (Test-Path $IconFile)   { $pyiArgs += @("--icon", $IconFile) }
    $pyiArgs += $AppPy
    & $VenvPy @pyiArgs
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed with exit code $LASTEXITCODE" }
}

if (-not (Test-Path $PortableOut)) {
    throw "Expected Portable EXE not found at $PortableOut"
}
Write-Host "[OK] Portable EXE created: $PortableOut" -ForegroundColor Green

Write-Host "`n=== [4/6] Build Inno Setup 6 Installer (Setup_x64.exe) ===" -ForegroundColor Cyan
if (-not $SkipInstaller -and $IsccPath -and (Test-Path $SetupIss)) {
    & $IsccPath "/DMyAppVersion=$AppVersion" $SetupIss
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup compilation failed with exit code $LASTEXITCODE" }
    Write-Host "[OK] Setup installer created in $DistDir" -ForegroundColor Green
} else {
    Write-Host "[INFO] Setup installer skipped (ISCC.exe missing or -SkipInstaller set)." -ForegroundColor Yellow
}

Write-Host "`n=== [5/6] Optional Code Signing Hook ===" -ForegroundColor Cyan
$SignTool = $env:SIGNTOOL_PATH
$CertPfx  = $env:SIGN_CERT_PFX
if ($SignTool -and $CertPfx -and (Test-Path $SignTool) -and (Test-Path $CertPfx)) {
    Write-Host "[INFO] Signing EXEs via SignTool.exe..." -ForegroundColor Green
    Get-ChildItem -Path $DistDir -Filter "*.exe" | ForEach-Object {
        & $SignTool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /f $CertPfx /p $env:SIGN_CERT_PASSWORD $_.FullName
    }
} else {
    Write-Host "[INFO] No local signing certificate env vars set (SIGNTOOL_PATH / SIGN_CERT_PFX)." -ForegroundColor DarkGray
    Write-Host "       For public releases, use Azure Trusted Signing or free Open-Source signing via SignPath.io." -ForegroundColor DarkGray
}

Write-Host "`n=== [6/6] Generate SHA256SUMS.txt, CycloneDX & SPDX SBOM ===" -ForegroundColor Cyan
if (Test-Path $GenScript) {
    & $VenvPy $GenScript --dist-dir $DistDir --version $AppVersion
} else {
    Write-Host "[WARN] generate_release_artifacts.py not found." -ForegroundColor Yellow
}

Write-Host "`n=== BUILD PIPELINE COMPLETE ===" -ForegroundColor Green
Get-ChildItem -Path $DistDir | Select-Object Name, Length | Format-Table -AutoSize
exit 0
