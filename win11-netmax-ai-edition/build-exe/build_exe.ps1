# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tiktakticus
<#
.SYNOPSIS
    Universal 1-Click Windows EXE, Setup Installer, SHA-256 & SBOM Builder
    for Win11 NetMax AI Edition // WireGuard & Self-Learning Event Horizon (v2.4.0).
.DESCRIPTION
    1. Preflight checks for Python (3.11-3.13 recommended), Nuitka/PyInstaller, and Inno Setup 6.
    2. Optional automatic PNG/SVG -> multi-size Windows .ico generation (16x16..256x256).
    3. Builds Portable x64 EXE without UPX (Nuitka primary with PyInstaller --noupx fallback)
       embedding PE VersionInfo and PerMonitorV2 app.manifest.
    4. Builds Inno Setup 6 Installer (Win11_NetMax_AI_v2.4.0_Setup_x64.exe) if ISCC.exe is present.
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
    [string]$AppVersion = "2.4.0",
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

$PortableName = "Win11_NetMax_AI_v${AppVersion}_Portable_x64.exe"
$PortableOut  = Join-Path $DistDir $PortableName

Write-Host "=== [1/6] Preflight Check (Python, Compiler, Inno Setup 6) ===" -ForegroundColor Cyan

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
d.rounded_rectangle([16, 16, 240, 240], radius=48, fill=(15, 23, 42, 255), outline=(168, 85, 247, 255), width=10)
d.ellipse([64, 64, 192, 192], fill=(2, 6, 23, 255), outline=(56, 189, 248, 255), width=12)
d.ellipse([104, 104, 152, 152], fill=(168, 85, 247, 255))
img.save(r'$IconFile', format='ICO', sizes=[(16,16),(24,24),(32,32),(48,48),(64,64),(128,128),(256,256)])
"@
    & $VenvPy -c $iconPy
}

function Clear-TargetExeLock {
    param(
        [Parameter(Mandatory = $true)][string]$ExePath
    )
    $baseName = [System.IO.Path]::GetFileNameWithoutExtension($ExePath)

    $running = @(Get-Process -Name $baseName -ErrorAction SilentlyContinue)
    if ($running.Count -gt 0) {
        Write-Host "[INFO] Stopping $($running.Count) running instance(s) of $baseName.exe before rebuild..." -ForegroundColor Yellow
        foreach ($proc in $running) {
            try {
                Stop-Process -Id $proc.Id -Force -ErrorAction Stop
            } catch {
                Write-Host "[WARN] Could not stop PID $($proc.Id) ($($_.Exception.Message)). It may be running as Administrator." -ForegroundColor Yellow
            }
        }
        Start-Sleep -Milliseconds 800
    }

    if (-not (Test-Path -LiteralPath $ExePath)) {
        return
    }

    try {
        $item = Get-Item -LiteralPath $ExePath -Force -ErrorAction SilentlyContinue
        if ($item -and ($item.Attributes -band [System.IO.FileAttributes]::ReadOnly)) {
            $item.Attributes = $item.Attributes -bxor [System.IO.FileAttributes]::ReadOnly
        }
    } catch {
        # Best-effort attribute cleanup
    }

    for ($attempt = 1; $attempt -le 5; $attempt++) {
        try {
            Remove-Item -LiteralPath $ExePath -Force -ErrorAction Stop
            return
        } catch {
            Start-Sleep -Milliseconds 600
        }
    }

    # Windows often allows renaming a locked executable even when direct deletion fails
    $stalePath = "${ExePath}.old.$([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())"
    try {
        Move-Item -LiteralPath $ExePath -Destination $stalePath -Force -ErrorAction Stop
        Write-Host "[WARN] Previous EXE was locked; moved aside to $(Split-Path $stalePath -Leaf)." -ForegroundColor Yellow
        return
    } catch {
        Write-Host "[FAIL] Cannot replace locked file: $ExePath" -ForegroundColor Red
        Write-Host "       Possible causes:" -ForegroundColor Yellow
        Write-Host "         1. An older $baseName.exe is still running (e.g. in System Tray or as Administrator)." -ForegroundColor Yellow
        Write-Host "            -> Close it in Task Manager or run BUILD_EXE.bat as Administrator." -ForegroundColor Yellow
        Write-Host "         2. Windows Defender / Antivirus Real-Time Protection is locking dist\." -ForegroundColor Yellow
        Write-Host "            -> Add a temporary exclusion for '$DistDir' or retry in a few seconds." -ForegroundColor Yellow
        throw "Target EXE is locked (WinError 5 / Access Denied): $ExePath"
    }
}

Write-Host "`n=== [3/6] Compile Portable EXE (Strict ZERO-UPX) ===" -ForegroundColor Cyan
Clear-TargetExeLock -ExePath $PortableOut

$UseNuitka = $false
if ($Compiler -eq "Nuitka") {
    $UseNuitka = $true
} elseif ($Compiler -eq "Auto") {
    if ((Get-Command cl.exe -ErrorAction SilentlyContinue) -or (Get-Command gcc.exe -ErrorAction SilentlyContinue)) {
        $UseNuitka = $true
    }
}

$StageDist = Join-Path $PSScriptRoot ("build_stage_" + $PID)
$WorkDir   = Join-Path $PSScriptRoot "build"
New-Item -ItemType Directory -Path $StageDist -Force | Out-Null
$StagedExe = Join-Path $StageDist $PortableName

try {
    if ($UseNuitka) {
        Write-Host "[INFO] Building with Nuitka (--standalone --onefile --windows-console-mode=disable)..." -ForegroundColor Green
        & $VenvPy -m pip install nuitka ordered-set zstandard --quiet
        $nuitkaArgs = @(
            "-m", "nuitka",
            "--standalone",
            "--onefile",
            "--windows-console-mode=disable",
            "--enable-plugin=tk-inter",
            "--include-package-data=customtkinter",
            "--include-package=darkdetect",
            "--include-package=pystray",
            "--include-module=pystray._win32",
            "--include-module=PIL._tkinter_finder",
            "--include-package=psutil",
            "--include-module=event_horizon_dns",
            "--include-module=auto_mtu_optimizer",
            "--include-module=transactional_rollback",
            "--company-name=Tiktakticus (Open Source)",
            "--product-name=Win11 NetMax AI Edition",
            "--file-version=$AppVersion.0",
            "--product-version=$AppVersion.0",
            "--file-description=Win11 NetMax AI Edition - WireGuard & Self-Learning Event Horizon DNS",
            "--copyright=Copyright (c) 2026 Tiktakticus (MIT License)",
            "--output-dir=$StageDist",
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
            "--distpath", $StageDist,
            "--workpath", $WorkDir,
            "--specpath", $PSScriptRoot,
            "--paths", $SuiteDir,
            "--collect-all", "customtkinter",
            "--collect-all", "darkdetect",
            "--collect-submodules", "pystray",
            "--hidden-import", "event_horizon_dns",
            "--hidden-import", "auto_mtu_optimizer",
            "--hidden-import", "transactional_rollback",
            "--hidden-import", "pystray._win32",
            "--hidden-import", "PIL._tkinter_finder",
            "--hidden-import", "psutil",
            "--hidden-import", "ctypes.wintypes"
        )
        if (Test-Path $VersionTxt) { $pyiArgs += @("--version-file", $VersionTxt) }
        if (Test-Path $Manifest)   { $pyiArgs += @("--manifest", $Manifest) }
        if (Test-Path $IconFile)   { $pyiArgs += @("--icon", $IconFile) }
        $pyiArgs += $AppPy
        & $VenvPy @pyiArgs
        if ($LASTEXITCODE -ne 0) {
            Write-Host "[HINT] If PyInstaller reported 'WinError 5 Zugriff verweigert', check Windows Defender / AV exclusions for '$RootDir' or close any running instance." -ForegroundColor Yellow
            throw "PyInstaller build failed with exit code $LASTEXITCODE"
        }
    }

    if (-not (Test-Path -LiteralPath $StagedExe)) {
        throw "Expected staged Portable EXE not found at $StagedExe"
    }

    $moved = $false
    for ($attempt = 1; $attempt -le 5; $attempt++) {
        try {
            Clear-TargetExeLock -ExePath $PortableOut
            Move-Item -LiteralPath $StagedExe -Destination $PortableOut -Force -ErrorAction Stop
            $moved = $true
            break
        } catch {
            Write-Host "[WARN] Moving EXE to dist\ blocked (attempt $attempt/5, retrying in 1s): $($_.Exception.Message)" -ForegroundColor Yellow
            Start-Sleep -Seconds 1
        }
    }
    if (-not $moved) {
        throw "Failed to move compiled EXE to $PortableOut after 5 attempts (file locked by OS or antivirus)."
    }
} finally {
    if (Test-Path -LiteralPath $StageDist) {
        Remove-Item -LiteralPath $StageDist -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if (-not (Test-Path -LiteralPath $PortableOut)) {
    throw "Expected Portable EXE not found at $PortableOut"
}
Write-Host "[OK] Portable EXE created: $PortableOut" -ForegroundColor Green

Write-Host "[INFO] Running post-build startup smoke test (--check-startup)..." -ForegroundColor Cyan
$smokeProc = Start-Process -FilePath $PortableOut -ArgumentList "--check-startup" -Wait -PassThru
if ($smokeProc.ExitCode -ne 0) {
    throw "Startup smoke test failed (exit code $($smokeProc.ExitCode)). Check %LOCALAPPDATA%\Win11NetMaxAI\crash_startup.log!"
}
Write-Host "[OK] Startup smoke test passed (all bundled modules verified)." -ForegroundColor Green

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
    & $VenvPy $GenScript --suite-dir $SuiteDir --dist-dir $DistDir --version $AppVersion
} else {
    Write-Host "[WARN] generate_release_artifacts.py not found." -ForegroundColor Yellow
}

Write-Host "`n=== BUILD PIPELINE COMPLETE ===" -ForegroundColor Green
Get-ChildItem -Path $DistDir | Select-Object Name, Length | Format-Table -AutoSize
exit 0
