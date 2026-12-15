<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (c) 2026 Tiktakticus -->

# Win11 NetMax Pro // WireGuard Unified Edition (v2.2.0)

[![Version](https://img.shields.io/badge/Version-2.2.0-2563EB?style=flat-square)](CHANGELOG.md)
[![Plattform](https://img.shields.io/badge/Platform-Windows%2011%20x64-0EA5E9?style=flat-square)](#systemvoraussetzungen)
[![Lizenz](https://img.shields.io/badge/License-MIT-16A34A?style=flat-square)](LICENSE)
[![Datenschutz](https://img.shields.io/badge/Telemetry-Zero%20Phone%20Home-10B981?style=flat-square)](legal/PRIVACY.md)
[![DNS-Schutz](https://img.shields.io/badge/Event%20Horizon-Local%20AI%20DNS--Blackhole-9333EA?style=flat-square)](#funktionen-im-detail)

> **Hinweis:** Privates, inoffizielles, nicht-kommerzielles Open-Source-Projekt von [Tiktakticus](https://github.com/Tiktakticus) unter der MIT-Lizenz. Keine geschäftliche Verbindung zu Microsoft Corporation oder dem WireGuard-Projekt.  
> Repository: `https://github.com/Tiktakticus/<REPO>`

---

## Was ist Win11 NetMax Pro?

**Win11 NetMax Pro // WireGuard Unified Edition** ist eine 100 % lokale, telemetriefreie Windows-11-Suite für maximale Netzwerkstabilität, wissenschaftlich optimierte WireGuard®-Tunnel und KI-gestützten lokalen DNS-Datenschutz.

Viele Windows-11-Systeme drosseln physische Netzwerkkarten durch aggressive Energiesparfunktionen (*EEE / Green Ethernet*), fragmentieren WireGuard-Pakete an DSL-/FRITZ!Box-Anschlüssen durch falsche MTU-Werte oder trennen den Tunnel bei kurzen Gateway-Aussetzern. **Win11 NetMax Pro** löst genau diese Probleme deterministisch in einer einzigen, DPI-sicheren Dark-Theme-Oberfläche – synchronisiert direkt mit dem offiziellen WireGuard-Dienst (das grüne Taskleisten-Symbol bleibt stabil aktiv) und erweitert ihn um das integrierte **Event Horizon AI DNS-Blackhole** (Zero-MITM, 100 % Offline-KI, Crash-Safe DNS-Backup).

---

## Funktionen im Detail

```text
+--------------------------------------------------------------------------------+
|  WIN11 NETMAX PRO // WIREGUARD UNIFIED EDITION (v2.2.0 · 4-Tab-UI + Konsole)   |
+------------------------------+-------------------------------------------------+
|  1. Dashboard                |  2. VPN-Optimizer (PMTUD)                       |
|  - Status-Ampeln & 1-Klick   |  - Echte binaere Pfad-MTU-Messung (ping -f -l)  |
|  - Official WG Service Sync  |  - Exakter Overhead (60 B IPv4 / 80 B IPv6)     |
|  - Live-MTU-Sync (.dpapi)    |  - Keepalive/DNS/PSK-Audit + [REDACTED] Diff    |
+------------------------------+-------------------------------------------------+
|  3. Event Horizon DNS        |  4. System & LAN                                |
|  - Lokaler DNS-Filter :53    |  - 5-Stufen-Boot (Max Power, NIC, Firewall, GW) |
|  - Offline-KI (DGA/Entropy)  |  - UAC-freier Autostart (Aufgabenplanung)       |
|  - CNAME-Cloaking + DoH      |  - Safe Rollback & lokales Backup               |
|  - Auto-Kill-Switch & Backup |  - System-Tray + Live-Diagnose-Konsole rechts   |
+------------------------------+-------------------------------------------------+
```

- **Aufgeräumte 4-Tab-Oberfläche & Große Live-Konsole (DPI-sicher 100 %–150 %):**
  - **Tab 1 – Dashboard:** Status-Ampeln, 1-Klick-Start (*Alles starten*), *Safe Rollback*, WireGuard-Tunnel-Auswahl (Start/Stop/Neustart, `.conf`-Import) und Live-MTU-Anzeige.
  - **Tab 2 – VPN-Optimizer:** Echte binäre Path-MTU-Messung (PMTUD), Protokoll-Overhead-Rechnung (60 B IPv4 / 80 B Dual-Stack-Reserve), Qualitäts-Score (0–100), Vorher/Nachher-Diffs, strikt `[REDACTED]` Vorschau und automatisches `.conf.bak`-Backup.
  - **Tab 3 – Event Horizon DNS:** 100 % lokaler UDP/TCP-DNS-Filter (`127.0.0.1:53`, Zero-MITM ohne Root-Zertifikat) mit High-Speed-Domain-Trie (`< 1 ms`), **Zero-Breakage-Whitelist** (Online-Banking, OCSP/CRL, NTP, Windows Update, `fritz.box`/LAN), CNAME-Cloaking-Erkennung, verschlüsseltem DoH-Upstream (`9.9.9.9` Quad9 / Mullvad / `1.1.1.1` Cloudflare) oder WireGuard Tunnel-DNS, lokaler Offline-KI (Shannon-Entropie DGA, Lexik-Tracker, Beaconing, Punycode/Levenshtein-Typo-Squatting), deutschem Erklärer, 1-Klick **„Retten (Whitelist)“**, 5-Minuten-Pause, optionalem **Auto-Kill-Switch bei WireGuard-Abbruch** und automatischem **Crash-Safe Windows-DNS-Backup**.
  - **Tab 4 – System & LAN:** Einzelsteuerung für Energieplan, NIC-Stromsparmodi (`*EEE`, `GreenEthernet`, `PowerSavingMode`, `GigaLite`), RSS/TCP (`normal`), Firewall-Allow-Regel (Localhost `127.0.0.1` / `::1` strikt geschützt), optionale Telemetrie-Reduktion, 30s-Watchdog und UAC-freien Autostart.
  - **Rechte Live-Diagnose-Konsole:** Farbcodierte Echtzeit-Logs (`INFO`, `OK`, `WARN`, `ERROR`), 1-Klick **„Log kopieren“** (automatisch anonymisiert: Keys -> `[REDACTED]`, Benutzerpfade -> `C:\Users\[USER]\`) und manueller **„Telemetrie“**-Button.
- **Official WireGuard Service Sync & Live-MTU-Sync:** Erkennt laufende offizielle `WireGuardTunnel$<Name>`-Dienste (inkl. `.conf.dpapi`), übernimmt sie unterbrechungsfrei und zieht die Ziel-MTU auch nach externen Neustarts automatisch nach.

---

## Bedienung & Anwendung (Schnellstart)

> Ausführliche Schritt-für-Schritt-Handbücher liegen offline bereit: **[Deutsches Handbuch](docs/MANUAL_DE.md)** · **[English Manual](docs/MANUAL_EN.md)**

### 1. Erster Start
1. Starte `Win11_NetMax_WireGuard_Pro.exe` (oder `win11_suite\Start_Direct_Admin.bat`).
2. Die App startet im sicheren, rein lesenden Zustand (Zero-Phone-Home; Event Horizon DNS ist beim Start bewusst **AUS**). Ein automatischer Erststart-Scan prüft Windows/UAC, physische LAN-Karte, WireGuard-Dienste und evtl. offene DNS-Crash-Backups.

### 2. Typische Praxis-Workflows
- **Workflow A – FRITZ!Box / DSL WireGuard optimal verbinden:**
  1. Im Tab **Dashboard** dein Profil wählen (oder `.conf` importieren).
  2. Optional im Tab **VPN-Optimizer** auf *„Wissenschaftliche Analyse starten“* klicken, berechnete Ziel-MTU prüfen und mit `.bak`-Backup anwenden.
  3. Oben auf **„Alles starten (Power + VPN)“** klicken -> Stufen 1–5 laufen deterministisch durch; das grüne WireGuard-Tray-Symbol bleibt aktiv.
- **Workflow B – Lokales KI-DNS-Blackhole (Event Horizon) nutzen:**
  1. Zum Tab **Event Horizon DNS** wechseln, Modus (*Wissenschaftlich (Zero-Breakage)* empfohlen) und Upstream (z. B. *Quad9 DoH* oder *WireGuard Tunnel-DNS*) wählen.
  2. Auf **„Event Horizon starten (Port 53)“** klicken (sichert vorher automatisch Original-DNS-Server in `event_horizon_dns_backup.json`).
  3. Beliebige Domains im Offline-KI-Prüfer analysieren lassen oder bei Bedarf per 1-Klick **„Aus dem Schwarzen Loch retten (Whitelist)“** freigeben.
- **Workflow C – Alles sauber rückgängig machen:**
  - Klick auf **„Safe Rollback“** im Header stellt Energieplan, NIC-Stromsparmodi, TCP, Firewall, Telemetrie-Richtlinie und Windows-DNS-Einstellungen vollständig wieder her (WireGuard-Profile bleiben unberührt).

### 3. Lokale Pfade & CLI-Parameter
- Konfiguration: `%LOCALAPPDATA%\Win11NetMaxPro\user_config.json`
- Event Horizon Zustand & Whitelist: `%LOCALAPPDATA%\Win11NetMaxPro\event_horizon_state.json`
- Crash-Safe DNS-Backup: `%LOCALAPPDATA%\Win11NetMaxPro\event_horizon_dns_backup.json`
- Bereinigtes Log & Backups: `%LOCALAPPDATA%\Win11NetMaxPro\netmax_wg.log` & `backups\`
- CLI-Parameter: `--autostart` (führt Stufen 1–5 automatisch aus), `--minimized` (startet direkt im System-Tray).

---

## Systemvoraussetzungen

- **Betriebssystem:** Windows 11 (64-Bit, x64)
- **Für Standalone-EXE:** Keine Python-Installation erforderlich
- **Für Selbst-Kompilierung / Direktstart:** Python **3.11–3.13** (inkl. `tcl/tk`, *Add to PATH*; Direktstart auch unter 3.14/3.15)
- **Optional:** Offizielles [WireGuard für Windows](https://www.wireguard.com/install/)

---

## Installation, Download & Selbst-Kompilieren

- **GitHub Releases:** Fertige `Win11_NetMax_WireGuard_Pro.exe` (Portable) oder `Win11_NetMax_WireGuard_Pro_v2.2.0_Setup_x64.exe` (Installer mit `/VERYSILENT /NORESTART`) inkl. `SHA256SUMS.txt` & SBOM.
- **Paketmanager-Vorlagen (`/release/`):** Fertige Manifeste für **Winget** (`release/winget/`), **Scoop** (`release/scoop/`), **Chocolatey** (`release/chocolatey/`) und **Microsoft Store Win32** (`release/msstore/`).
- **1-Klick-EXE selbst bauen (`build-exe/BUILD_EXE.bat` oder `win11_suite/1_KLICK_BUILD_EXE.bat`):**
  1. `build-exe\BUILD_EXE.bat` per Doppelklick starten (baut automatisch `dist\Win11_NetMax_Pro_v2.2.0_Portable_x64.exe` per Nuitka oder PyInstaller `--noupx` inkl. `app.manifest`, PE-Metadaten, optionalem Inno-Setup-6-Installer `Setup_x64.exe`, `SHA256SUMS.txt` sowie CycloneDX-/SPDX-SBOM) – alternativ steht das klassische `win11_suite\1_KLICK_BUILD_EXE.bat` bereit.
  2. **Fallback ohne EXE-Build:** `win11_suite\Start_Direct_Admin.bat` per Doppelklick starten.
- **GitHub-Upload-Säuberung vor eigenem Push:** `tools\github-clean\CLEAN_FOR_GITHUB.bat` (Standard: sicherer Dry-Run ohne Änderungen; optional `-ExportCleanCopy` oder `-Apply` mit ZIP-Backup) + `.gitleaks.toml`.

---

## Häufige Fragen & Fehlerbehebung (FAQ)

1. **Warum zeigt das Dashboard im Heimnetz „Kein Handshake“, obwohl Ping klappt?**  
   Im eigenen Heimnetz (z. B. direkt an der eigenen FRITZ!Box) blockieren viele Router *NAT-Loopback*. `Kein Handshake` ist dort völlig normal – für einen echten Tunnel-Test kurz über einen Handy-Hotspot verbinden.
2. **Windows SmartScreen / Defender meldet die selbst gebaute EXE:**  
   Unsignierte Standalone-EXEs lösen initial oft Heuristik-Warnungen aus, obwohl strikt ohne UPX sowie mit vollen PE-Metadaten und `app.manifest` kompiliert wird. Prüfe den Hash via `Get-FileHash`, nutze `Start_Direct_Admin.bat` oder reiche den Build gemäß [`release/UPLOAD_SAFETY_CHECKLIST.md`](release/UPLOAD_SAFETY_CHECKLIST.md) bei Microsoft WDSI ein.
3. **Event Horizon meldet einen Port-53-Konflikt:**  
   Ein anderer lokaler DNS-Dienst (z. B. Windows ICS, AdGuard Home oder Unbound) belegt bereits `127.0.0.1:53`. Diesen Dienst vorher beenden oder Event Horizon ausgeschaltet lassen.
4. **Eine bestimmte Website lädt bei aktiviertem Event Horizon nicht:**  
   Domain im Tab **Event Horizon DNS** eingeben -> **„Aus dem Schwarzen Loch retten (Whitelist)“** klicken oder kurz **„5 Min. pausieren“** nutzen.
5. **Nach einem Stromausfall während aktivem Event Horizon funktioniert DNS nicht mehr:**  
   Einfach Win11 NetMax Pro erneut starten: Das automatische **Crash-Recovery** erkennt `event_horizon_dns_backup.json` sofort beim Start und stellt die Original-DNS-Einstellungen wieder her. Alternativ per Klick auf **Safe Rollback**.

---

## Datenschutz, Sicherheit & Hash-Verifizierung

- **Null-Telemetrie & Zero-MITM:** Vollständige Übersicht aller optionalen ausgehenden Verbindungen siehe [`legal/PRIVACY.md`](legal/PRIVACY.md).
- **SHA-256-Prüfung (PowerShell):**
  ```powershell
  Get-FileHash .\Win11_NetMax_WireGuard_Pro.exe -Algorithm SHA256
  Get-Content .\SHA256SUMS.txt
  ```
- **Dokumentation & Recht:**  
  [Handbuch DE](docs/MANUAL_DE.md) · [Manual EN](docs/MANUAL_EN.md) · [CHANGELOG](CHANGELOG.md) · [Datenschutz (DSGVO/TDDDG)](legal/PRIVACY.md) · [EULA & Haftungsausschluss](legal/EULA_AND_DISCLAIMER_DE_EN.md) · [Sicherheit (CRA)](legal/SECURITY.md) · [Drittanbieter-Lizenzen](legal/THIRD_PARTY_NOTICES.md) · [MIT-Lizenz](LICENSE)

---

## Lizenzen & Markenhinweise

MIT License — Copyright (c) 2026 Tiktakticus. **WireGuard®** ist eine eingetragene Marke von Jason A. Donenfeld. **Windows 11®** und **Microsoft®** sind Marken der Microsoft Corporation. Nutzung gemäß MIT-Lizenz („AS IS“) auf eigene Gefahr und ausschließlich auf eigenen bzw. autorisierten Geräten.
