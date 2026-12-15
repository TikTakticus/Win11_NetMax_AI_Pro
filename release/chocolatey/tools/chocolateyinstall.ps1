# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tiktakticus
$ErrorActionPreference = 'Stop'

$packageArgs = @{
  packageName    = 'win11-netmax-pro'
  fileType       = 'exe'
  url64bit       = 'https://github.com/Tiktakticus/<REPO>/releases/download/v2.2.0/Win11_NetMax_WireGuard_Pro_v2.2.0_Setup_x64.exe'
  checksum64     = 'REPLACE_WITH_REAL_SHA256_FROM_SHA256SUMS_TXT'
  checksumType64 = 'sha256'
  silentArgs     = '/VERYSILENT /NORESTART /SUPPRESSMSGBOXES'
  validExitCodes = @(0)
}

Install-ChocolateyPackage @packageArgs
