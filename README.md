# Win11 NetMax Pro // WireGuard Unified Edition (v2.2.0)

> **Hinweis:** Dies ist ein **privates, inoffizielles, nicht-kommerzielles Open-Source-Hobby-Projekt** von [Tiktakticus](https://github.com/Tiktakticus) unter der MIT-Lizenz. Es besteht keinerlei Verbindung zu Microsoft Corporation oder dem WireGuard-Projekt.
>
> Repository: `https://github.com/Tiktakticus/<REPO>`

---

## Funktionsübersicht (v2.2.0)

**Win11 NetMax Pro // WireGuard Unified Edition** bündelt Windows-11-Energie- und Netzwerk-Stabilisierung, Firewall-Schutz, lokale Diagnose, einen wissenschaftlichen WireGuard-Config-Optimizer und die offizielle WireGuard-Tunnel-Synchronisation in einer aufgeräumten Dark-Theme-Desktop-Oberfläche (Python + CustomTkinter):

- **Aufgeräumte 3-Tab-UI & Live-Diagnose-Konsole (DPI-sicher 100 %–150 %):**
  Das Hauptfenster (`1240×820`, responsives Split-Grid) trennt Steuerung und Diagnose klar voneinander:
  1. **„Dashboard & Steuerung“:** Status-Ampeln, 1-Klick-Start (*Alles starten*), *Safe Rollback*, WireGuard-Tunnel-Auswahl (Start/Stop/Neustart, `.conf`-Import) und Live-MTU-Steuerung.
  2. **„Wissenschaftlicher VPN-Optimizer“:** Path-MTU-Messung (PMTUD), Protokoll-Overhead-Rechnung, Qualitäts-Score (0–100), Vorher/Nachher-Diffs und strikt `[REDACTED]` Config-Vorschau.
  3. **„Windows-Netzwerk & System“:** Feinsteuerung für Energieplan, NIC-Stromsparmodi, RSS/TCP, Firewall, Telemetrie-Reduktion, Watchdog und UAC-freien Autostart.
  - **Große, farbcodierte Live-Konsole rechts:** Echtzeit-Ausgabe (`INFO`, `OK`, `WARN`, `ERROR`, Sektions-Header) mit 1-Klick **„Log kopieren“** (automatisch bereinigt & anonymisiert), manuellem **„Telemetrie“**-Button und Direktzugriff auf die Log-Datei.
- **Official WireGuard Service Sync:**
  NetMax Pro arbeitet direkt mit dem offiziellen Windows-Dienst (`WireGuardTunnel$<Name>`) und verschlüsselten `.conf.dpapi`-Profilen der originalen WireGuard-App zusammen. Laufende Tunnel werden ohne Verbindungsabbruch erkannt und übernommen; das grüne WireGuard-Symbol in der Windows-Taskleiste bleibt dauerhaft synchron.
- **Automatischer Live-MTU-Sync (inkl. `.conf.dpapi`):**
  Die eingestellte bzw. wissenschaftlich ermittelte Ziel-MTU (z. B. `1360 B` für DSL-/FRITZ!Box-Anschlüsse) wird live am aktiven Wintun-Interface angewendet und auch nach externen Neustarts über die originale WireGuard-App automatisch wieder nachgezogen – selbst bei DPAPI-verschlüsselten Profilen.
- **Wissenschaftlicher WireGuard-Config-Optimizer:**
  - **Echte Path-MTU-Messung (PMTUD):** Binäre Suche per `ping.exe -n 1 -f -l <Größe>` gegen den konfigurierten Endpoint (Fallback `1.1.1.1` / `9.9.9.9`) zur exakten Bestimmung der fragmentierungsfreien Pfad-MTU.
  - **Transparente Overhead-Berechnung:** Exakte Protokoll-Mathematik (**60 B** IPv4-Overhead oder **80 B** Dual-Stack/IPv6-Reserve) statt pauschaler Schätzwerte.
  - **Sicherheits- & Verbindungs-Audit:** Prüft `PersistentKeepalive` (Empfehlung `25 s`), `DNS`-Einstellungen (DNS-Leak-Check), `PresharedKey` (Post-Quantum-Schutz), `AllowedIPs` (Full- vs. Split-Tunnel) sowie Latenz/Jitter.
  - **Sicheres Anwenden mit Backup:** Zeigt alle geheimen Schlüssel in der Vorschau strikt als `[REDACTED]` an und legt vor jeder Änderung automatisch eine `.conf.bak`-Sicherung an.
- **Deterministische 5-Stufen-Boot-Sequenz & Safe Rollback:**
  1. **Max-Power-Systemprofil:** Aktiviert „Ultimative Leistung“ (Fallback: Höchstleistung) und deaktiviert optional USB-Selective-Suspend & PCIe-ASPM.
  2. **Physische Netzwerkkarte:** Deaktiviert sprachunabhängig Stromspar-Keywords (`*EEE`, `EEE`, `GreenEthernet`, `PowerSavingMode`, `AdvancedEEE`, `GigaLite`) per `-NoRestart` (Adapter-Reset nur bei realer Änderung), aktiviert RSS (ohne CLIXML-Fortschritts-Warnungen) und hält TCP-Autotuning auf `normal`.
  3. **Firewall- & Localhost-Schutz:** Legt eine gezielte ausgehende UDP-Allow-Regel für `wireguard.exe` an; Localhost (`127.0.0.1` / `::1`) bleibt strikt unangetastet.
  4. **Echter ICMP-Gateway-Stabilitätstest:** Wartet bis zu 30 Sekunden auf eine echte ICMP-Antwort (`TTL=`) des physischen Gateways.
  5. **WireGuard-Steuerung & 30s-Watchdog:** Setzt den Dienst auf `Manual`, synchronisiert die Live-MTU und überwacht Ping sowie Handshake (`wg.exe show <tunnel> latest-handshakes`).
  - **Safe Rollback & lokale Backups:** Alle Windows-Anpassungen sind per Klick wieder auf Windows-Standard rücksetzbar.
- **Integrierte Bedienungsanleitung & Rechtshinweise:**
  Direkt über **„Anleitung“** / `?`-Buttons (4 Kapitel inkl. 5-Schritte-Tutorial & Modul-Lexikon) sowie **„Info / Lizenz“** erreichbar.

---

## Kurzanleitung in 3 Schritten

1. **Voraussetzungen prüfen:** Windows 11 (64-Bit), Python **3.11–3.13** (inkl. `tcl/tk` und *„Add python.exe to PATH“*; für den Direktstart ohne EXE-Build läuft auch Python 3.14/3.15) sowie optional [WireGuard für Windows](https://www.wireguard.com/install/).
2. **Starten oder EXE bauen:**
   - **Standalone-EXE (empfohlen):** `win11_suite\1_KLICK_BUILD_EXE.bat` per Doppelklick starten. Das Skript legt `.venv_build` an, installiert `requirements.txt` sowie PyInstaller, schreibt alle Details nach `build_log.txt` (Fenster schließt im Fehlerfall niemals ohne Pause) und erstellt `Win11_NetMax_WireGuard_Pro.exe` direkt im Ordner.
   - **Sofortiger Direktstart (Fallback ohne PyInstaller):** `win11_suite\Start_Direct_Admin.bat` per Doppelklick starten – richtet `.venv_build` automatisch ein und startet die App direkt mit UAC.
3. **Optimieren & verbinden:** Im Tab **„Dashboard & Steuerung“** dein WireGuard-Profil wählen (oder per `.conf Import` laden), optional im Tab **„Wissenschaftlicher VPN-Optimizer“** die optimale MTU messen und anschließend **„Alles starten“** klicken.

> **Hinweis zu Windows SmartScreen / Defender:** Selbst kompilierte, unsignierte PyInstaller-`--onefile`-EXEs lösen unter Windows 11 häufig False-Positive-Meldungen aus. Bei Bedarf den Projektordner lokal als Defender-Ausschluss hinterlegen oder direkt über `Start_Direct_Admin.bat` starten.

Manueller Start per Eingabeaufforderung (optional):
```bat
git clone https://github.com/Tiktakticus/<REPO>.git
cd <REPO>\win11_suite
py -3 -m venv .venv_build
.\.venv_build\Scripts\python.exe -m pip install -r requirements.txt
.\.venv_build\Scripts\python.exe netmax_wireguard_app.py
```

---

## Administratorrechte (UAC), Windows-Änderungen & Rollback

| Modul / Funktion | UAC (Admin) | Geänderte Windows-Bereiche | Rückgängig machbar |
| :--- | :--- | :--- | :--- |
| Erststart-Scan, Adapter-Diagnose, PMTUD-Analyse, Anleitung | **Nein** (rein lesend) | Keine Änderungen | Nicht nötig |
| Stufe 1: Max-Power-Profil & USB/PCIe | **Ja** | `powercfg` (Energieplan, USB-Suspend, PCIe-ASPM) | Ja (Safe Rollback) |
| Stufe 2: NIC-Tuning & RSS / TCP normal | **Ja** | PowerShell `Set-NetAdapterAdvancedProperty`, `Enable-NetAdapterRss`, `netsh int tcp` | Ja (Safe Rollback) |
| Stufe 2 (optional): Schonende Telemetrie-Reduktion | **Ja** | Registry `HKLM:\...\DataCollection\AllowTelemetry=1`, Dienst `DiagTrack` auf `Manual` (Windows Update & Defender unberührt) | Ja (Safe Rollback) |
| Stufe 3: WireGuard-Firewall-Schutz | **Ja** | Eine benannte Regel `Win11NetMaxPro_WireGuard_Out_UDP` (UDP Outbound) | Ja (Safe Rollback) |
| Stufe 5: WireGuard-Sync, Live-MTU & Optimizer-Apply | **Ja** | `sc.exe config` (`Manual`), Live-MTU am Wintun-Interface, `.conf`-Anpassung mit `.conf.bak` | Ja (`.conf.bak`-Backup) |
| Autostart-Aufgabe (ohne UAC) | **Ja** | Windows-Aufgabenplanung (`Win11_NetMax_WireGuard_Pro_Autostart`) | Ja (1-Klick-Schalter) |

Lokale Daten liegen streng außerhalb des Git-Repositories:
- Konfiguration: `%LOCALAPPDATA%\Win11NetMaxPro\user_config.json`
- Backups: `%LOCALAPPDATA%\Win11NetMaxPro\backups\`
- Bereinigte Logs: `%LOCALAPPDATA%\Win11NetMaxPro\netmax_wg.log` (Startfehler: `crash_startup.log`)

---

## Datenschutz & Zero-Phone-Home

- **Null „Nach-Hause-Telefonieren“ beim Start und im Leerlauf:** Beim Öffnen der App und im Hintergrund-Watchdog werden **keinerlei** Daten an externe Server gesendet. Es gibt keine Telemetrie, kein Tracking und keine Analytics.
- **Transparente, ausschließlich zweckgebundene Netzwerk-Checks:**
  - **Öffentliche IP-Abfrage (`https://api.ipify.org`, Fallback `https://icanhazip.com`):** Erfolgt **ausschließlich auf explizite Nutzeraktion** (Klick auf **„Telemetrie“**, *VPN starten/neu starten* oder *Alles starten*) mit neutralem User-Agent (`Win11NetMaxPro/2.2.0 (+https://github.com/Tiktakticus)`) und 4 s Timeout.
  - **Lokaler Gateway-Ping & Tunnel-Ping (`ping.exe`):** Prüft das lokale LAN-Gateway sowie bei aktivem Tunnel das konfigurierbare Ping-Ziel (Standard `1.1.1.1`).
  - **PMTUD-Messung (`ping.exe -f -l`):** Läuft ausschließlich, wenn du im Optimizer aktiv *„Wissenschaftliche Analyse starten“* klickst.
- **Automatische Geheimnis- & Pfad-Anonymisierung (`sanitize_log_text`):**
  - `PrivateKey`, `PresharedKey`, `PublicKey`, Tokens/Passwörter werden in Logs, Crash-Reports, der Optimizer-Vorschau und beim **„Log kopieren“** in die Zwischenablage automatisch durch `[REDACTED]` (bzw. `[REDACTED_KEY]` bei freistehenden 44-Zeichen-Base64-Keys) ersetzt.
  - Lokale Benutzerpfade werden automatisch zu `C:\Users\[USER]\` (bzw. `/home/[USER]/`) anonymisiert, sodass beim Teilen von Logs kein Windows-Benutzername offengelegt wird.

---

## FAQ: Was bedeutet „Handshake“ / „Kein Handshake“?

- **Was ist ein WireGuard-Handshake?**
  Ein Handshake ist der kurze digitale Schlüsseltausch („Handschlag“) zwischen deinem PC und dem WireGuard-Server. Über ihn bestätigen beide Seiten ihre Verschlüsselung; danach zeigt das Dashboard das Alter des letzten Austauschs an (z. B. `vor 14 s`).
- **Warum zeigt die App im Heimnetz „Kein Handshake“, obwohl das grüne Symbol aktiv ist und Ping funktioniert?**
  Wenn dein PC direkt im **eigenen Heimnetz** hängt (z. B. per LAN/WLAN direkt an der eigenen FRITZ!Box, die gleichzeitig dein WireGuard-Server ist), blockieren oder umgehen viele Router interne Verbindungen über die eigene öffentliche Adresse (*NAT-Loopback*). Die Anzeige **`Kein Handshake`** ist im eigenen Heimnetz daher **völlig normal** und kein Fehler.
- **Wie teste ich den echten WireGuard-Tunnel richtig?**
  Verbinde deinen PC kurz mit einem **fremden Netz** oder einem **Handy-Hotspot (Mobilfunk)** und aktiviere den Tunnel dort – sofort erscheint ein aktueller Handshake (z. B. `vor 4 s`) und die öffentliche IP wechselt auf deinen Heimanschluss bzw. VPN-Server.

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

**Win11 NetMax Pro // WireGuard Unified Edition (v2.2.0)** is a private, unofficial, non-commercial open-source hobby project by [Tiktakticus](https://github.com/Tiktakticus) under the MIT License, with no affiliation to Microsoft Corporation or the WireGuard project. It features a DPI-safe 3-tab CustomTkinter UI with a live color-coded console, Official WireGuard Service Sync (including automatic live MTU sync for `.conf.dpapi` profiles), a Scientific WireGuard Config Optimizer (binary-search PMTUD, 60 B/80 B overhead math, security audit, and `.conf.bak` backups), deterministic 5-stage Windows 11 power/NIC/firewall tuning with Safe Rollback, and strict zero-phone-home privacy with automatic `[REDACTED]` key and `C:\Users\[USER]\` log sanitization. Run `1_KLICK_BUILD_EXE.bat` (Python 3.11–3.13) to build a standalone EXE or `Start_Direct_Admin.bat` (Python 3.9–3.15) to launch directly. Provided "AS IS" under the MIT License.
