# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tiktakticus
$ErrorActionPreference = 'Stop'

$uninstaller = Join-Path ${env:ProgramFiles} 'Win11NetMaxPro\unins000.exe'
if (Test-Path $uninstaller) {
  Uninstall-ChocolateyPackage `
    -PackageName 'win11-netmax-pro' `
    -FileType 'exe' `
    -SilentArgs '/VERYSILENT /NORESTART /SUPPRESSMSGBOXES' `
    -ValidExitCodes @(0) `
    -File $uninstaller
}
