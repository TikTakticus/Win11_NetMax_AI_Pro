; SPDX-License-Identifier: MIT
; Copyright (c) 2026 Tiktakticus
; Universal Inno Setup 6 Installer for Win11 NetMax Pro // WireGuard Unified Edition (v2.2.0)
; Silent-Install: Win11_NetMax_Pro_v2.2.0_Setup_x64.exe /VERYSILENT /NORESTART

#ifndef MyAppVersion
  #define MyAppVersion "2.2.0"
#endif

#define MyAppName "Win11 NetMax Pro - WireGuard Unified"
#define MyAppPublisher "Tiktakticus (Open Source)"
#define MyAppURL "https://github.com/Tiktakticus/<REPO>"
#define MyAppExeName "Win11_NetMax_Pro_v" + MyAppVersion + "_Portable_x64.exe"
#define MyInstalledExe "Win11_NetMax_WireGuard_Pro.exe"

[Setup]
AppId={{8F94C8E2-4C6B-4C7A-9D1A-2B9E6D4F1102}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\Win11NetMaxPro
DefaultGroupName={#MyAppName}
LicenseFile=..\LICENSE
OutputDir=..\dist
OutputBaseFilename=Win11_NetMax_Pro_v{#MyAppVersion}_Setup_x64
Compression=lzma2/ultra64
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
WizardStyle=modern
UninstallDisplayIcon={app}\{#MyInstalledExe}
VersionInfoVersion={#MyAppVersion}.0
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription=Win11 NetMax Pro - WireGuard Unified & Event Horizon AI DNS-Blackhole
VersionInfoProductName={#MyAppName}
VersionInfoCopyright=Copyright (c) 2026 Tiktakticus (MIT License)

[Languages]
Name: "german"; MessagesFile: "compiler:Languages\German.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\dist\{#MyAppExeName}"; DestDir: "{app}"; DestName: "{#MyInstalledExe}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\CHANGELOG.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\docs\MANUAL_DE.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "..\docs\MANUAL_EN.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "..\legal\PRIVACY.md"; DestDir: "{app}\legal"; Flags: ignoreversion
Source: "..\legal\EULA_AND_DISCLAIMER_DE_EN.md"; DestDir: "{app}\legal"; Flags: ignoreversion
Source: "..\legal\SECURITY.md"; DestDir: "{app}\legal"; Flags: ignoreversion
Source: "..\legal\THIRD_PARTY_NOTICES.md"; DestDir: "{app}\legal"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyInstalledExe}"
Name: "{group}\Handbuch (DE)"; Filename: "{app}\docs\MANUAL_DE.md"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyInstalledExe}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyInstalledExe}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Crash-Safety bei Deinstallation: stellt Windows-DNS garantiert wieder her, falls ein offenes Backup existiert
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""$ProgressPreference='SilentlyContinue'; $b=Join-Path $env:LOCALAPPDATA 'Win11NetMaxPro\event_horizon_dns_backup.json'; if (Test-Path $b) { $j=Get-Content $b -Raw | ConvertFrom-Json; if ($j.active -and $j.adapters) { foreach ($p in $j.adapters.PSObject.Properties) { $ips=@($p.Value | Where-Object { $_ -and $_ -ne '127.0.0.1' -and $_ -ne '::1' }); if ($ips.Count -gt 0) { Set-DnsClientServerAddress -InterfaceAlias $p.Name -ServerAddresses $ips -ErrorAction SilentlyContinue } else { Set-DnsClientServerAddress -InterfaceAlias $p.Name -ResetServerAddresses -ErrorAction SilentlyContinue } } } Remove-Item $b -Force -ErrorAction SilentlyContinue }"""; Flags: runhidden
