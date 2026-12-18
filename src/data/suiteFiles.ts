// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus

import requirementsRaw from '../../win11_suite/requirements.txt?raw';
import appPyRaw from '../../win11_suite/netmax_wireguard_app.py?raw';
import eventHorizonPyRaw from '../../win11_suite/event_horizon_dns.py?raw';
import versionInfoRaw from '../../win11_suite/version_info.txt?raw';
import releaseArtifactsPyRaw from '../../win11_suite/generate_release_artifacts.py?raw';
import setupIssRaw from '../../win11_suite/setup.iss?raw';
import buildBatRaw from '../../win11_suite/1_KLICK_BUILD_EXE.bat?raw';
import startDirectBatRaw from '../../win11_suite/Start_Direct_Admin.bat?raw';
import readmeRaw from '../../win11_suite/README.md?raw';
import completeCodeReadmeRaw from '../../win11_suite/README_COMPLETE_CODE.md?raw';
import licenseRaw from '../../win11_suite/LICENSE?raw';
import securityRaw from '../../win11_suite/SECURITY.md?raw';
import thirdPartyRaw from '../../win11_suite/THIRD_PARTY_NOTICES.md?raw';
import gitignoreRaw from '../../win11_suite/.gitignore?raw';
import wgExampleRaw from '../../win11_suite/wireguard.example.conf?raw';

export const SUITE_APP_VERSION: string =
  appPyRaw.match(/APP_VERSION\s*=\s*"([^"]+)"/)?.[1] ?? '2.2.0';

export interface NetMaxConfig {
  power_ultimate: boolean;
  usb_pcie_max_power: boolean;
  nic_power_saving_off: boolean;
  rss_tcp_tuning: boolean;
  telemetry_reduction: boolean;
  firewall_wg_protection: boolean;
  mtu_optimize_1360: boolean;
  watchdog_enabled: boolean;
  watchdog_interval_sec: number;
  selected_tunnel: string;
  ping_target: string;
  gateway_timeout_sec: number;
  backup_power_guid: string;
}

export const INITIAL_CONFIG: NetMaxConfig = {
  power_ultimate: true,
  usb_pcie_max_power: true,
  nic_power_saving_off: true,
  rss_tcp_tuning: true,
  telemetry_reduction: false,
  firewall_wg_protection: true,
  mtu_optimize_1360: true,
  watchdog_enabled: true,
  watchdog_interval_sec: 30,
  selected_tunnel: 'home_vpn_example',
  ping_target: '1.1.1.1',
  gateway_timeout_sec: 30,
  backup_power_guid: '',
};

export interface SuiteFile {
  id:
    | 'requirements'
    | 'app'
    | 'event_horizon'
    | 'version_info'
    | 'release_artifacts'
    | 'setup_iss'
    | 'build'
    | 'direct'
    | 'readme'
    | 'complete_code_readme'
    | 'license'
    | 'security'
    | 'third_party'
    | 'gitignore'
    | 'wg_example'
    | 'config';
  filename: string;
  language: string;
  summary: string;
  content: string;
}

export function buildSuiteFiles(config: NetMaxConfig): SuiteFile[] {
  return [
    {
      id: 'app',
      filename: 'netmax_wireguard_app.py',
      language: 'python',
      summary:
        `Windows-11-Hauptanwendung v${SUITE_APP_VERSION}: 4-Tab-UI (inkl. Event Horizon AI DNS-Blackhole), große Live-Konsole rechts, Wissenschaftlicher VPN-Optimizer (PMTUD), Official-Service-Sync, 5-Stufen-Boot-Orchestrator & Safe Rollback.`,
      content: appPyRaw.trimEnd() + '\n',
    },
    {
      id: 'event_horizon',
      filename: 'event_horizon_dns.py',
      language: 'python',
      summary:
        'Event Horizon AI DNS-Blackhole Modul (100 % lokal, stdlib-only, Zero-MITM): High-Speed Domain-Trie, CNAME-Cloaking-Erkennung, Offline-KI (DGA/Entropie/Beaconing/Typo-Squatting), DoH-Upstream & Crash-Safe Windows DNS-Backup.',
      content: eventHorizonPyRaw.trimEnd() + '\n',
    },
    {
      id: 'build',
      filename: '1_KLICK_BUILD_EXE.bat',
      language: 'batch',
      summary:
        'Erstellt .venv_build, installiert Laufzeitpakete & PyInstaller explizit mit Vorab-Check und kompiliert Win11_NetMax_WireGuard_Pro.exe (--noupx + PE-Metadaten + SBOM/SHA256).',
      content: buildBatRaw.trimEnd() + '\n',
    },
    {
      id: 'version_info',
      filename: 'version_info.txt',
      language: 'text',
      summary:
        'Windows PE-Versionsmetadaten fuer PyInstaller (--version-file) zur Vermeidung von Antiviren-Fehlalarmen.',
      content: versionInfoRaw.trimEnd() + '\n',
    },
    {
      id: 'release_artifacts',
      filename: 'generate_release_artifacts.py',
      language: 'python',
      summary:
        'Stdlib-only Generator fuer SHA256SUMS.txt, CycloneDX-1.5-SBOM und SPDX-2.3-SBOM direkt nach dem EXE-Build.',
      content: releaseArtifactsPyRaw.trimEnd() + '\n',
    },
    {
      id: 'setup_iss',
      filename: 'setup.iss',
      language: 'ini',
      summary:
        'Inno-Setup-6-Installerskript (DE/EN, Silent-Flags & automatische Windows-DNS-Wiederherstellung bei Deinstallation).',
      content: setupIssRaw.trimEnd() + '\n',
    },
    {
      id: 'direct',
      filename: 'Start_Direct_Admin.bat',
      language: 'batch',
      summary:
        'Sofort lauffähiger Admin-Fallback: Startet netmax_wireguard_app.py direkt über .\\.venv_build\\Scripts\\python.exe (ideal für Python 3.15).',
      content: startDirectBatRaw.trimEnd() + '\n',
    },
    {
      id: 'requirements',
      filename: 'requirements.txt',
      language: 'text',
      summary: 'Minimale Laufzeitpakete für GUI, System-Tray und Telemetrie.',
      content: requirementsRaw.trimEnd() + '\n',
    },
    {
      id: 'readme',
      filename: 'README.md',
      language: 'markdown',
      summary: 'GitHub-Dokumentation inkl. Funktionsübersicht, UAC-Matrix, Datenschutz, Lizenzen & Haftungsausschluss.',
      content: readmeRaw.trimEnd() + '\n',
    },
    {
      id: 'complete_code_readme',
      filename: 'README_COMPLETE_CODE.md',
      language: 'markdown',
      summary: 'Vollständiger Programmcode aller 16 Dateien der Windows-11-Suite (Python-App, Event Horizon DNS, Tests, Build- & Installer-Skripte) in einer README-Datei.',
      content: completeCodeReadmeRaw.trimEnd() + '\n',
    },
    {
      id: 'license',
      filename: 'LICENSE',
      language: 'text',
      summary: 'Unveränderte MIT-Lizenz — Copyright (c) 2026 Tiktakticus.',
      content: licenseRaw.trimEnd() + '\n',
    },
    {
      id: 'security',
      filename: 'SECURITY.md',
      language: 'markdown',
      summary: 'Sicherheitsrichtlinie, UAC-Transparenz und Geheimnisschutz für WireGuard-Konfigurationen.',
      content: securityRaw.trimEnd() + '\n',
    },
    {
      id: 'third_party',
      filename: 'THIRD_PARTY_NOTICES.md',
      language: 'markdown',
      summary: 'Übersicht aller Python- und Web-Drittanbieter-Lizenzen sowie Markenhinweise.',
      content: thirdPartyRaw.trimEnd() + '\n',
    },
    {
      id: 'gitignore',
      filename: '.gitignore',
      language: 'text',
      summary: 'Ignore-Regeln für Python, PyInstaller, lokale user_config.json, Backups und WireGuard-Keys.',
      content: gitignoreRaw.trimEnd() + '\n',
    },
    {
      id: 'wg_example',
      filename: 'wireguard.example.conf',
      language: 'ini',
      summary: 'Bereinigte WireGuard-Musterdatei mit expliziten Platzhaltern.',
      content: wgExampleRaw.trimEnd() + '\n',
    },
    {
      id: 'config',
      filename: 'config.example.json',
      language: 'json',
      summary: 'Beispiel-Vorlage deiner Dashboard-Schalter für %LOCALAPPDATA%\\Win11NetMaxPro\\user_config.json.',
      content: JSON.stringify(config, null, 2) + '\n',
    },
  ];
}

export function downloadTextFile(filename: string, content: string): void {
  const normalized = filename.toLowerCase().endsWith('.bat')
    ? content.replace(/\r?\n/g, '\r\n')
    : content;
  const blob = new Blob([normalized], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export interface BootStageSpec {
  stage: number;
  title: string;
  guard: string;
  description: string;
  commands: string[];
  configKey?: keyof NetMaxConfig;
}

export const BOOT_STAGES: BootStageSpec[] = [
  {
    stage: 1,
    title: 'Max-Power-Systemprofil',
    guard: 'Sichert Original-GUID vor Umschaltung für Safe Rollback',
    description:
      'Aktiviert Windows Ultimative Leistung (dupliziert das Schema bei Bedarf und nutzt die erzeugte GUID; Fallback: Höchstleistung) und deaktiviert USB-Selective-Suspend sowie PCIe-Link-State-Power-Management für AC und DC.',
    configKey: 'power_ultimate',
    commands: [
      'powercfg.exe -duplicatescheme e9a42b02-d5df-448d-aa00-03f14749eb61',
      'powercfg.exe /setactive <ULTIMATE_OR_HIGH_PERF_GUID>',
      'powercfg.exe /setacvalueindex scheme_current 2a737441-1930-4402-8d77-b2bebba308a3 48e6b7a6-50f5-4782-a5d4-53bb8f07e226 0',
      'powercfg.exe /setacvalueindex scheme_current 501a4d13-42af-4429-9fd1-a8218c268e20 ee12f906-d277-404b-b6da-e5fa1a576df5 0',
    ],
  },
  {
    stage: 2,
    title: 'Physische Netzwerkkarte (Realtek / Intel LAN)',
    guard: 'Maximal 1 Adapter-Reset und nur wenn tatsächlich Werte geändert wurden',
    description:
      'Erkennt die aktive physische LAN-Karte (ignoriert WireGuard, Wintun, TAP, Virtual, Hyper-V und Loopback). Prüft sprachunabhängig die Registry-Keywords *EEE, EEE, GreenEthernet, PowerSavingMode, AdvancedEEE und GigaLite und setzt nur abweichende Werte per -NoRestart auf 0. Aktiviert RSS und hält TCP-Autotuning sauber auf normal.',
    configKey: 'nic_power_saving_off',
    commands: [
      'Get-NetAdapterAdvancedProperty -Name $nic | Where-Object { $keywords -contains $_.RegistryKeyword }',
      'Set-NetAdapterAdvancedProperty -Name $nic -RegistryKeyword $kw -RegistryValue "0" -NoRestart',
      'if ($changed.Count -gt 0) { Restart-NetAdapter -Name $nic -Confirm:$false }',
      'Enable-NetAdapterRss -Name $nic && netsh int tcp set global autotuninglevel=normal',
    ],
  },
  {
    stage: 3,
    title: 'Firewall-Hardening mit WireGuard- & Localhost-Schutz',
    guard: 'Loopback 127.0.0.1 / ::1 (Ollama & lokale Dashboards) bleibt strikt unangetastet',
    description:
      'Legt eine idempotente ausgehende UDP-Allow-Regel für C:\\Program Files\\WireGuard\\wireguard.exe an, damit kein Firewall-Hardening den VPN-Tunnel blockiert, und prüft, dass keine Block-Regeln lokalen Loopback-Verkehr behindern.',
    configKey: 'firewall_wg_protection',
    commands: [
      'New-NetFirewallRule -Name "Win11NetMaxPro_WireGuard_Out_UDP" -Direction Outbound -Action Allow -Protocol UDP -Program "C:\\Program Files\\WireGuard\\wireguard.exe"',
      'Get-NetFirewallAddressFilter | Where-Object { $_.RemoteAddress -contains "127.0.0.1" }',
    ],
  },
  {
    stage: 4,
    title: 'Echter ICMP-Gateway-Stabilitätstest',
    guard: 'Blockiert Stufe 5 bis zu 30 Sekunden bis zur echten TTL-Antwort',
    description:
      'Ermittelt das physische IPv4-Standard-Gateway des LAN-Adapters (ignoriert WireGuard-Routen) und sendet echte ICMP-Echo-Pings bis eine gültige Antwort mit TTL-Header eingeht.',
    commands: [
      'Get-NetRoute -DestinationPrefix "0.0.0.0/0" -InterfaceIndex $nic.ifIndex | Sort-Object RouteMetric',
      'ping.exe -n 1 -w 1000 <PHYSICAL_GATEWAY>  # Verifiziert TTL= im Reply',
    ],
  },
  {
    stage: 5,
    title: 'Integrierte WireGuard-Steuerung (FRITZ!Box-optimiert)',
    guard: 'Starttyp auf Manual (demand) verhindert verfrühten Windows-Dienststart',
    description:
      'Erkennt alle WireGuardTunnel$*-Dienste und .conf-Profile, prüft/setzt optional MTU = 1360 für DSL-/FRITZ!Box-Anschlüsse, zwingt den Dienst auf Starttyp Manual, startet erst nach Stufe 4 sauber durch und überwacht den Tunnel per Ping, Handshake und 30s-Reconnect-Watchdog.',
    configKey: 'mtu_optimize_1360',
    commands: [
      'sc.exe config "WireGuardTunnel$<TUNNEL>" start= demand',
      'Restart-Service -Name "WireGuardTunnel$<TUNNEL>"',
      'wg.exe show <TUNNEL> latest-handshakes && ping.exe -n 1 -w 1500 1.1.1.1',
    ],
  },
];
