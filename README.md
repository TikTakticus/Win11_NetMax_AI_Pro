# Win11 NetMax Pro // WireGuard Unified Edition

> **Hinweis:** Dies ist ein **privates, inoffizielles, nicht-kommerzielles Open-Source-Hobby-Projekt** von [Tiktakticus](https://github.com/Tiktakticus) unter der MIT-Lizenz. Es besteht keinerlei Verbindung zu Microsoft Corporation oder dem WireGuard-Projekt.
>
> Repository: `https://github.com/Tiktakticus/<REPO>`

---

## Funktionsübersicht

**Win11 NetMax Pro // WireGuard Unified Edition** bündelt Windows-11-Energie- und Netzwerk-Stabilisierung, Firewall-Schutz, lokale Diagnose/Telemetrie und WireGuard-Tunnelverwaltung in einer einheitlichen Dark-Theme-Desktop-Oberfläche (Python + CustomTkinter):

- **Automatische, rein lesende Erststart-Erkennung (First-Run-Scan):** Erkennt Windows-Build, Administratorrechte (UAC), aktive physische Netzwerkadapter (Typ, DNS, MTU, IPv4/IPv6, Gateway), Systemwerkzeuge (`powershell.exe`, `netsh.exe`, `ping.exe`), optionale WireGuard-Installationen sowie einen lokalen Backup-Ordner unter `%LOCALAPPDATA%\Win11NetMaxPro\backups` – non-blocking in einem Worker-Thread und ohne stille Systemänderungen.
- **Integrierte Bedienungsanleitung & interaktives Tutorial:** Direkt in der GUI über **„Anleitung & Tutorial“** erreichbar (Voraussetzungen, geführter 5-Schritte-Workflow, Modul- & Risiko-Lexikon sowie Notfall-/Rollback-Hilfe).
- **Deterministische 5-Stufen-Boot-Sequenz (ohne Race-Conditions):**
  1. **Max-Power-Systemprofil:** Aktiviert „Ultimative Leistung“ (Fallback: Höchstleistung) und deaktiviert optional USB-Selective-Suspend & PCIe-ASPM.
  2. **Physische Netzwerkkarte:** Prüft sprachunabhängig Registry-Keywords (`*EEE`, `EEE`, `GreenEthernet`, `PowerSavingMode`, `AdvancedEEE`, `GigaLite`), setzt nur abweichende Werte per `-NoRestart` und startet den Adapter ausschließlich bei realer Änderung einmalig neu. Aktiviert RSS und hält TCP-Autotuning sauber auf `normal`.
  3. **Firewall- & Localhost-Schutz:** Legt eine gezielte ausgehende UDP-Allow-Regel für `wireguard.exe` an und lässt lokalen Loopback-Verkehr (`127.0.0.1` / `localhost`) unangetastet.
  4. **Echter ICMP-Gateway-Stabilitätstest:** Wartet bis zu 30 Sekunden auf eine echte ICMP-Antwort (`TTL=`) des physischen Standard-Gateways.
  5. **WireGuard-Steuerung & Watchdog:** Erkennt `WireGuardTunnel$*`-Dienste & `.conf`-Profile, optimiert optional `MTU = 1360` für DSL-/Router-Anschlüsse, setzt den Dienst auf `Manual` (gegen verfrühte Boot-Starts) und überwacht den Tunnel optional per 30s-Reconnect-Watchdog.
- **Vollautomatischer Windows-Start ohne UAC-Popup:** Optionale Registrierung per Windows-Aufgabenplanung (`AtLogOn`, `RunLevel Highest`, `--autostart --minimized`) inkl. System-Tray-Icon.
- **Safe Rollback & lokale Sicherungen:** Stellt den ursprünglichen Energieplan, USB/PCIe-Standardwerte, NIC-Stromsparmodi, Telemetrie-Richtlinie und die benutzerdefinierte Firewall-Regel jederzeit sauber wieder her.

---

## Administratorrechte (UAC), Windows-Änderungen & Rollback

| Modul / Funktion | UAC (Admin) | Geänderte Windows-Bereiche | Rückgängig machbar |
| :--- | :--- | :--- | :--- |
| Erststart-Scan, Adapter-Diagnose, Latenz-Check, Anleitung | **Nein** (rein lesend) | Keine Änderungen | Nicht nötig |
| Stufe 1: Max-Power-Profil & USB/PCIe | **Ja** | `powercfg` (Energieplan, USB-Suspend, PCIe-ASPM) | Ja (Safe Rollback) |
| Stufe 2: NIC-Tuning & RSS / TCP normal | **Ja** | PowerShell `Set-NetAdapterAdvancedProperty`, `Enable-NetAdapterRss`, `netsh int tcp` | Ja (Safe Rollback) |
| Stufe 2 (optional): Schonende Telemetrie-Reduktion | **Ja** | Registry `HKLM:\...\DataCollection\AllowTelemetry=1`, Dienst `DiagTrack` auf `Manual` (Windows Update & Defender unberührt) | Ja (Safe Rollback) |
| Stufe 3: WireGuard-Firewall-Schutz | **Ja** | Eine benannte Regel `Win11NetMaxPro_WireGuard_Out_UDP` (UDP Outbound) | Ja (Safe Rollback) |
| Stufe 5: WireGuard-Steuerung & MTU 1360 | **Ja** | `sc.exe config` (`Manual`), Dienst Start/Stop, `.conf`-MTU mit `.bak`-Sicherung | Ja (`.bak`-Backup) |
| Autostart-Aufgabe (ohne UAC) | **Ja** | Windows-Aufgabenplanung (`Win11_NetMax_WireGuard_Pro_Autostart`) | Ja (1-Klick-Schalter) |

Lokale Konfigurationen und Sicherungen werden außerhalb des Git-Repositories gespeichert:
- Konfiguration: `%LOCALAPPDATA%\Win11NetMaxPro\user_config.json`
- Backups: `%LOCALAPPDATA%\Win11NetMaxPro\backups\`
- Protokoll: `%LOCALAPPDATA%\Win11NetMaxPro\netmax_wg.log`

---

## Installation, Direktstart & Standalone-EXE-Build

### Voraussetzungen
- Windows 11 (64-Bit)
- Python **3.11–3.13** empfohlen (inkl. `tcl/tk` / `tkinter` und Option *„Add python.exe to PATH“*).
  *Hinweis:* Sehr neue Python-Versionen (z. B. Python 3.15) verfügen häufig noch nicht über vorkompilierte PyInstaller-Wheels – für den Direktstart über `Start_Direct_Admin.bat` funktioniert auch Python 3.15 problemlos; für den optionalen EXE-Build wird Python **3.11–3.13** empfohlen.
- Optional: [WireGuard für Windows](https://www.wireguard.com/install/) + eigene `.conf`-Datei (Vorlage siehe `wireguard.example.conf`).

### Option A – Sofortiger Direktstart (ohne PyInstaller, auch unter Python 3.15)
```bat
git clone https://github.com/Tiktakticus/<REPO>.git
cd <REPO>
Start_Direct_Admin.bat
```
Oder manuell über die Eingabeaufforderung:
```bat
py -3 -m venv .venv_build
.\.venv_build\Scripts\python.exe -m pip install -r requirements.txt
.\.venv_build\Scripts\python.exe netmax_wireguard_app.py
```

### Option B – Optionaler 1-Klick-Build zur Standalone-EXE
Starte `1_KLICK_BUILD_EXE.bat` per Doppelklick. Das Skript erstellt `.venv_build`, installiert `requirements.txt` sowie explizit `pyinstaller`, verifiziert `python -m PyInstaller --version`, bündelt alle CustomTkinter-Assets (`--collect-all customtkinter`) und legt `Win11_NetMax_WireGuard_Pro.exe` direkt im Hauptordner ab.

> **Hinweis zu Windows SmartScreen / Defender:** Selbst kompilierte, unsignierte PyInstaller-`--onefile`-EXEs lösen unter Windows 11 häufig False-Positive-Warnungen aus. Falls Defender die neue EXE blockiert, kannst du den Projektordner lokal als Ausschluss hinterlegen, alternativ einen `--onedir`-Build erstellen oder die App direkt über `Start_Direct_Admin.bat` starten.

---

## Datenschutz & Netzwerkverhalten

- **100 % lokal:** System-Scan, `psutil`-Abfragen, PowerShell/`netsh`/`powercfg`-Aufrufe, `user_config.json`, lokale Backups und Log-Datei. Es findet keinerlei Telemetrie-Übertragung an den Autor statt.
- **Aktive externe Netzwerk-Checks (nur bei Status-/Tunnelprüfung):**
  - ICMP-Ping an das konfigurierbare Ziel (Standard: `1.1.1.1`) zur Latenz- und Tunnelprüfung.
  - Abfrage der eigenen öffentlichen IP-Adresse via HTTPS (`https://api.ipify.org`, Fallback `https://icanhazip.com`) ausschließlich auf explizite Nutzeraktion mit neutralem User-Agent (`Win11NetMaxPro/2.2.0 (+https://github.com/Tiktakticus)`) und festem 4-Sekunden-Timeout.
- **Geheimnisschutz:** WireGuard-Schlüssel (`PrivateKey`, `PresharedKey`, `PublicKey`) werden niemals im Klartext angezeigt, übertragen oder geloggt (zusätzlicher Regex-Filter im Logger).

---

## Lizenzen & Markenhinweise

- Dieses Projekt steht unter der **MIT-Lizenz** (`LICENSE`), Copyright (c) 2026 Tiktakticus.
- Vollständige Drittanbieter-Lizenzen (Python- & Web-Abhängigkeiten) siehe [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
- Markenhinweise:
  - **„WireGuard“** ist eine eingetragene Marke von Jason A. Donenfeld.
  - **„Windows 11“** ist eine Marke der Microsoft Corporation.
  - NetMax ist ein unabhängiges Open-Source-Projekt ohne offizielle Verbindung zu WireGuard oder Microsoft/Windows.

---

## Haftungsausschluss & Einsatzbereich

Die Software wird gemäß MIT-Lizenz **„AS IS“** ohne jegliche ausdrückliche oder stillschweigende Gewährleistung bereitgestellt. Sie ist ausschließlich für eigene oder ausdrücklich autorisierte Systeme und Netzwerke bestimmt. Änderungen an lokalen Netzwerk-, Adapter-, Firewall-, Dienst- und WireGuard-Konfigurationen (teilweise mit Administratorrechten / UAC) erfolgen auf eigene Gefahr; vor Änderungen wird eine Sicherung bestehender `.conf`-Dateien und ein Windows-Wiederherstellungspunkt empfohlen.

---

## English Summary

**Win11 NetMax Pro // WireGuard Unified Edition** is a private, unofficial, non-commercial open-source hobby project by [Tiktakticus](https://github.com/Tiktakticus) licensed under the MIT License, with no affiliation to Microsoft Corporation or the WireGuard project. It combines a read-only first-run environment scanner, deterministic Windows 11 power/NIC/firewall tuning with Safe Rollback, WireGuard tunnel management, and an integrated dark-theme tutorial UI. Run `Start_Direct_Admin.bat` for direct execution (compatible with Python 3.9–3.15) or `1_KLICK_BUILD_EXE.bat` with Python 3.11–3.13 to build a standalone Windows executable. Provided "AS IS" under the MIT License; create a Windows System Restore Point before applying system modifications.
