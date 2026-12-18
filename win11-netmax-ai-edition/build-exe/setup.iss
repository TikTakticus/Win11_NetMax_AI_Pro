; SPDX-License-Identifier: MIT
; Copyright (c) 2026 Tiktakticus
; Universal Inno Setup 6 Installer for Win11 NetMax AI Edition // WireGuard & Self-Learning Event Horizon (v2.4.0)
; Silent-Install: Win11_NetMax_AI_v2.4.0_Setup_x64.exe /VERYSILENT /NORESTART

#ifndef MyAppVersion
  #define MyAppVersion "2.4.0"
#endif

#define MyAppName "Win11 NetMax AI Edition"
#define MyAppPublisher "Tiktakticus (Open Source)"
#define MyAppURL "https://github.com/Tiktakticus/win11-netmax-ai-edition"
#define MyAppExeName "Win11_NetMax_AI_v" + MyAppVersion + "_Portable_x64.exe"
#define MyInstalledExe "Win11_NetMax_AI_Pro.exe"

[Setup]
AppId={{B3D91F4A-7E2C-4A81-9F60-4C2E8A1D7B24}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\Win11NetMaxAI
DefaultGroupName={#MyAppName}
LicenseFile=..\LICENSE
OutputDir=..\dist
OutputBaseFilename=Win11_NetMax_AI_v{#MyAppVersion}_Setup_x64
Compression=lzma2/ultra64
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
WizardStyle=modern
UninstallDisplayIcon={app}\{#MyInstalledExe}
VersionInfoVersion={#MyAppVersion}.0
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription=Win11 NetMax AI Edition - WireGuard & Self-Learning Event Horizon DNS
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
Source: "..\SECURITY.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\SCIENTIFIC_AUDIT.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyInstalledExe}"
Name: "{group}\Scientific Audit"; Filename: "{app}\SCIENTIFIC_AUDIT.md"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyInstalledExe}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyInstalledExe}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Crash-Safety bei Deinstallation: stellt Windows-DNS garantiert wieder her, falls ein offenes Backup existiert
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""$ProgressPreference='SilentlyContinue'; $b=Join-Path $env:LOCALAPPDATA 'Win11NetMaxAI\event_horizon_dns_backup.json'; if (Test-Path $b) { $j=Get-Content $b -Raw | ConvertFrom-Json; if ($j.active -and $j.adapters) { foreach ($p in $j.adapters.PSObject.Properties) { $ips=@($p.Value | Where-Object { $_ -and $_ -ne '127.0.0.1' -and $_ -ne '::1' }); if ($ips.Count -gt 0) { Set-DnsClientServerAddress -InterfaceAlias $p.Name -ServerAddresses $ips -ErrorAction SilentlyContinue } else { Set-DnsClientServerAddress -InterfaceAlias $p.Name -ResetServerAddresses -ErrorAction SilentlyContinue } } } Remove-Item $b -Force -ErrorAction SilentlyContinue }"""; Flags: runhidden
