# WIN11 NETMAX AI EDITION // WIREGUARD & EVENT HORIZON

![Windows 11](https://img.shields.io/badge/Platform-Windows%2011-0078D4?style=flat-square&logo=windows11&logoColor=white)
![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![WireGuard](https://img.shields.io/badge/VPN-WireGuard-88171A?style=flat-square&logo=wireguard&logoColor=white)
![Local DNS Filter](https://img.shields.io/badge/DNS-Event%20Horizon%20Local%20Filter-10B981?style=flat-square)
![License: MIT](https://img.shields.io/badge/Open%20Source-MIT%20License-F59E0B?style=flat-square)

**Win11 NetMax AI Edition** ist eine lokal arbeitende Windows-11-Desktop-App zur stabilen, messbasierten Steuerung von **WireGuard-VPN-Tunneln** und dem integrierten **Event Horizon DNS-Filter (`127.0.0.1:53`)**. Statt riskanter Registry-Placebos setzt das Tool auf eine transaktionale **8-Schritte-Symbiont-Pipeline**, echte Pfad-MTU-Messung (PMTUD), intelligenten Heimnetz-/Loopback-Schutz sowie verifiziertes **Safe Rollback** mit SHA-256 Pre-Flight-Snapshots.

> **Projektstatus & Hinweis:** Die Anwendung (inkl. EXE-Build) wird laufend weiter gehärtet und mit aktuellen Fehlerbehebungen aktualisiert. Da Eingriffe auf Windows-Adapter-, DNS- und WireGuard-Ebene je nach Systemkonfiguration variieren können, erfolgt die Nutzung stets **auf eigene Gefahr** (vor jeder Änderung wird automatisch ein SHA-256 Pre-Flight-Snapshot samt Offline-Notfall-Skript angelegt).

---

## Was macht das Tool? (Kernfunktionen)

* **Transaktionale 8-Schritte-Symbiont-Pipeline:**
  Führt System-Diagnose, Heimnetz-Prüfung, SHA-256 Pre-Flight-Snapshot, PMTUD-Messung, WireGuard-Sync, Online-Verifikation, Event Horizon DNS und 3-Stufen-Gesundheitstest in sauber abgestimmter Reihenfolge aus — vollständig ohne riskante NIC-Resets oder wirkungslose Placebo-Tweaks.
* **Wissenschaftliche Underlay-PMTUD & Auto-MTU:**
  Misst per binärer Don't-Fragment-Suche (`ping -f -l`) die tatsächliche Pfad-MTU der physischen Leitung (z. B. `1460 B` bei Kabel, DS-Lite oder PPPoE → abzüglich `80 B` WireGuard/IPv6-Reserve = optimale Tunnel-MTU `1380 B`, stets mit RFC-8200-Untergrenze `>= 1280 B`) und wendet sie unterbrechungsfrei live per **Hot-Apply** an — auch bei verschlüsselten `.conf.dpapi`-Profilen des offiziellen WireGuard-Clients.
* **Official WireGuard Service Sync:**
  Synchronisiert sich sauber mit dem offiziellen **WireGuard for Windows**-Client (`wireguard.exe` / `wg.exe`), unterstützt direkte `.conf`-Importe und respektiert fremde VPN-Dienste ohne Konflikte.
* **Intelligenter Heimnetz-Schutz & Auto-Rollback:**
  Erkennt sowohl tote Tunnel ohne Internetdurchsatz (`TUNNEL_KEIN_INTERNET`) als auch **FRITZ!Box-/Heimnetz-Self-Loopbacks**, schützt dein reguläres LAN-Internet und pausiert fehlerhafte Tunnel sauber per netzwerkspezifischer Quarantäne.
* **Event Horizon DNS-Filter (`127.0.0.1:53`):**
  100 % lokaler UDP/TCP-DNS-Filter (Zero-MITM, ohne Root-Zertifikat) mit verschlüsseltem DoH/DoT-Upstream (z. B. Quad9, Cloudflare, Mullvad oder Tunnel-DNS), IPv6-Leak-Schutz, lokaler Online-KI-Domain-Analyse, 3-Stufen-Gesundheitstest, 25-Sekunden-Totmannschalter, **LAN-Only-Modus** und **intelligentem VPN-Kill-Switch** (wird erst scharf geschaltet, wenn ein VPN-Tunnel nachweislich online verifiziert ist).
* **Transaktionales Safe Rollback:**
  Erstellt vor jeder Änderung atomare **SHA-256 Pre-Flight-Snapshots** (DNS-Status DHCP/Statisch, MTU, Metriken, Energieplan, Registry, Firewall), verifiziert nach einem Rollback jeden Adapter gegen den Urzustand (`RESTORED_VERIFIED`) und generiert zusätzlich ein eigenständiges lokales Notfall-Skript (`EMERGENCY_ROLLBACK.ps1` / `.bat`), das komplett ohne Python funktioniert.

---

## Systemvoraussetzungen

| Komponente | Anforderung |
| :--- | :--- |
| **Betriebssystem** | Windows 11 (64-Bit) |
| **Benutzerrechte** | **Administratorrechte (UAC)** für WireGuard-Dienste, Live-MTU, Port-53-DNS & Firewall *(ohne Adminrechte startet die App sicher im Lesemodus)* |
| **VPN-Client** | Offizieller **[WireGuard for Windows](https://www.wireguard.com/install/)**-Client installiert |
| **Python** | **Python 3.10 oder neuer** (64-Bit, inkl. `tkinter` — standardmäßig im offiziellen Windows-Installer enthalten) |

---

## Installation & Start

1. **Repository klonen:**
   ```powershell
   git clone https://github.com/<DEIN-GITHUB-HANDLE>/win11-netmax-ai-edition.git
   cd win11-netmax-ai-edition
   ```

2. **Virtuelle Umgebung anlegen & Abhängigkeiten installieren (empfohlen):**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

3. **Als Administrator starten:**
   Öffne PowerShell oder die Eingabeaufforderung **als Administrator** und starte die Anwendung:
   ```powershell
   .\.venv\Scripts\python.exe .\win11_suite\netmax_wireguard_app.py
   ```
   Alternativ kannst du per Rechtsklick **„Als Administrator ausführen“** auch `win11_suite\Start_Direct_Admin.bat` nutzen.

> **Hinweis:** Alle Laufzeitdaten (`user_config.json`, Logs, Snapshots, Notfall-Skripte und das lokale KI-Modell) werden erst beim Start lokal unter `%LOCALAPPDATA%\Win11NetMaxAI\` erzeugt — niemals im Git-Repository.

---

## Schnellstart & Bedienungsanleitung

### 1. Externe WireGuard-Konfiguration holen (Beispiel: Proton VPN Free in 4 Schritten)

Für den Einsatz **zu Hause am eigenen LAN/WLAN** benötigst du ein externes WireGuard-Profil. Mit **Proton VPN Free** funktioniert der Einstieg kostenlos:

1. Kostenlos auf **[account.protonvpn.com](https://account.protonvpn.com)** anmelden und links im Menü **„Downloads“** öffnen.
2. Zum Bereich **„WireGuard-Konfiguration“** scrollen, als Plattform **„Windows“** wählen und einen kostenlosen Server auswählen.
3. Die erzeugte `.conf`-Datei herunterladen *(behandle die Datei vertraulich — sie enthält deinen Private Key!)*.
4. In **Win11 NetMax AI Edition** auf **„.conf Import“** klicken, die heruntergeladene `.conf`-Datei auswählen und anschließend **„Alles starten“** ausführen.

> **Alternativen ohne Konto / weitere Anbieter:**
> * **Ohne klassisches Konto:** Mit dem Open-Source-Tool `wgcf` lässt sich ein kostenloses WireGuard-Profil für **Cloudflare WARP** lokal erzeugen.
> * **Weitere WireGuard-Anbieter:** Jeder Standard-WireGuard-Anbieter mit `.conf`-Export funktioniert nahtlos (z. B. **Mullvad**, **Windscribe**, **IVPN** oder ein **eigener WireGuard-VPS**).
> * Eine rein dokumentarische Dummy-Struktur findest du unter `examples/example.conf.template`.

### 2. Die 4 Tabs & wichtigsten Buttons im Überblick

* **Tab 1 — `Dashboard`:**
  Zentrale Übersicht über Adapter, Latenz, WireGuard-Status, aktive Tunnel-MTU, Event Horizon DNS-Status und Profilauswahl (inkl. `.conf Import` und Live-Diagnose-Konsole).
* **Tab 2 — `VPN-Optimizer`:**
  Führt die wissenschaftliche **Underlay-PMTUD-Messung** aus, zeigt Pfad-MTU, Fragmentierung, Qualitäts-Score sowie Keepalive-/DNS-/PSK-Audit an und wendet die optimale Tunnel-MTU live an.
* **Tab 3 — `Event Horizon DNS`:**
  Steuert den lokalen DNS-Filter (`127.0.0.1:53`), den verschlüsselten DoH/DoT-Upstream, Whitelist/Blocklist, lokale Online-KI-Analyse sowie den smarten VPN-Kill-Switch.
* **Tab 4 — `System & LAN`:**
  Optionale, einzeln schaltbare Windows-Stabilitätsoptionen (Energieprofil, NIC-Energiesparmodi wie `*EEE`, gezielte WireGuard-UDP-Firewall-Regel, schonende Telemetrie-Reduktion, Autostart).

**Die 3 wichtigsten Haupt-Buttons:**
* **`Alles starten`:** Startet die komplette, transaktionale **8-Schritte-Symbiont-Pipeline** (Snapshot → Heimnetz-Check → PMTUD → WireGuard Sync + Live-MTU → Online-Verifikation → Event Horizon DNS → Gesundheitstest).
* **`Safe Rollback`:** Stellt den exakt per SHA-256 verifizierten Urzustand (`RESTORED_VERIFIED`) von DNS, MTU, Energieplan, Firewall und Event Horizon sofort wieder her.
* **`System-Scan`:** Führt jederzeit eine rein lesende Bestandsaufnahme von Adaptern, Gateway, IPv4/IPv6-Präfix, WireGuard-Profilen und Port-53-Verfügbarkeit durch.

---

## Wichtig für FRITZ!Box-Nutzer (Heimnetz vs. Unterwegs)

Ein häufiges Missverständnis bei WireGuard-Profilen aus der eigenen **FRITZ!Box**:

* **Warum zeigt NetMax zu Hause `PAUSIERT (HEIMNETZ-SCHUTZ)` an?**
  Ein Full-Tunnel-VPN (`AllowedIPs = 0.0.0.0/0`), das auf deine **eigene FRITZ!Box** zeigt, kann **innerhalb deines eigenen Heimnetzes** technisch kein reguläres Internet über den Tunnel routen (Loopback-/Subnetz-Konflikt). Würde der Tunnel aktiv bleiben, wäre dein LAN-Internet blockiert.
* **Genau das ist das richtige Verhalten:**
  Der eingebaute **Heimnetz-Schutz** erkennt diesen Konflikt automatisch, pausiert das FRITZ!Box-Profil zu Hause sicher, schützt dein reguläres LAN-Internet und lässt **Event Horizon DNS** nahtlos im **LAN-Only-Modus** weiterlaufen.
* **So testest du dein FRITZ!Box-VPN richtig:**
  Verbinde deinen Windows-11-PC/Laptop kurz mit einem **fremden Netz** (z. B. **Handy-Hotspot über Mobilfunk** oder Hotel-WLAN). NetMax erkennt den neuen Netzwerk-Fingerprint automatisch, hebt die Heimnetz-Pause auf und verbindet dein FRITZ!Box-VPN wie erwartet.
* **VPN auch zu Hause nutzen:**
  Wenn du zu Hause am eigenen LAN/WLAN verschlüsselt über VPN surfen möchtest, nutze ein **externes WireGuard-Profil** (z. B. Proton VPN Free, Mullvad oder einen eigenen VPS — siehe oben).

---

## Fehlerbehebung (FAQ / Troubleshooting)

### 1. „Tunnel startet, aber wird sofort gestoppt (Auto-Rollback)“
Das ist der aktive Schutz gegen tote Verbindungen (`TUNNEL_KEIN_INTERNET`). Mögliche Ursachen:
* Du versuchst zu Hause ein **FRITZ!Box-Heimnetz-Profil** zu starten (→ zu Hause stattdessen ein externes VPN-Profil nutzen).
* Der entfernte WireGuard-Peer ist offline, der Port ist blockiert oder der Server-Key/Endpoint in der `.conf` ist abgelaufen (z. B. veraltete Free-Server-Konfiguration neu herunterladen).
* Das gewählte Profil ist eine **Server-Konfiguration** ohne gültigen `[Peer]-Endpoint host:port`.

### 2. „Lesemodus aktiv / keine Adminrechte“
Windows erlaubt das Steuern von WireGuard-Systemdiensten, das Setzen der Live-MTU, das Binden an Port 53 und Firewall-Regeln ausschließlich mit erhöhten Rechten. Schließe die App und starte PowerShell bzw. `Start_Direct_Admin.bat` per Rechtsklick **„Als Administrator ausführen“**.

### 3. „Port 53 bereits belegt“
Ein anderer lokaler DNS-Dienst (z. B. ein parallel laufender DNS-Proxy, AdGuard Home, Pi-hole, Windows-DNS-Client-Konflikt oder eine zweite Instanz) belegt bereits `127.0.0.1:53`. Event Horizon schaltet in diesem Fall sicher auf **Pausiert (Port-Konflikt)**, ohne deinen Windows-DNS umzubiegen. Prüfe den belegenden Prozess in einer Admin-PowerShell:
```powershell
netstat -ano | findstr ":53 "
```

### 4. „Wie mache ich alles rückgängig? (Safe Rollback & Notfall-Skript)“
* **In der App:** Klicke oben rechts auf **`Safe Rollback`**. Die App liest den letzten SHA-256 Pre-Flight-Snapshot, stellt DNS (DHCP/Statisch), MTU, Energieplan und Firewall wieder her und verifiziert jeden Adapter (`RESTORED_VERIFIED`).
* **Ohne App / ohne Python (Notfall):** Bei jedem Lauf erzeugt NetMax lokal ein eigenständiges PowerShell-Skript unter `%LOCALAPPDATA%\Win11NetMaxAI\snapshots\EMERGENCY_ROLLBACK.ps1` (samt `EMERGENCY_ROLLBACK.bat`; optional auch per Button auf dem Desktop speicherbar). Ein Doppelklick auf die `.bat` bzw. Ausführen der `.ps1` als Administrator stellt dein Netzwerk jederzeit komplett unabhängig wieder her.

---

## Datenschutz & Transparenz

* **100 % lokal (Zero-Phone-Home):** Keine Cloud-Telemetrie, kein Tracking, kein Upload von DNS-Verläufen, IP-Adressen, Konfigurationsdateien oder KI-Modellen.
* **Kein MITM:** Event Horizon installiert niemals eigene Root-Zertifikate und entschlüsselt keinen HTTPS-Datenverkehr.
* **Automatische Anonymisierung:** Beim Kopieren oder Exportieren von Logs werden `PrivateKey`, `PresharedKey`, Base64-Schlüssel und lokale Benutzerpfade automatisch durch `[REDACTED]` bzw. `C:\Users\[USER]\` ersetzt.
* **Pre-Upload-Prüfung für Mitwirkende:** Vor jedem GitHub-Push kann das enthaltene Skript `scripts\check_before_github_upload.ps1` ausgeführt werden, um versehentliche Uploads von `.conf`-, `.dpapi`- oder `.log`-Dateien zuverlässig zu verhindern.

---

## Wichtigste umgesetzte Fixes & Härtungen (v2.5.0-tx / Symbiont-Architektur)

Alle Details findest du im [`CHANGELOG.md`](CHANGELOG.md) sowie im [`docs/MANUAL_DE.md`](docs/MANUAL_DE.md). Kurzüberblick der zentralen Fehlerbehebungen:

1. **Transaktionales Rollback & Windows-11-Nullbyte-Fix:**
   * Rekursive Nullbyte-Bereinigung (`sanitize_win_str` in Python & `-replace '\x00'` statt `[char]0` in PowerShell) verhindert `RESTORE_FAILED`-Abbrüche bei Treiber-Rückgaben.
   * Echte Erkennung von **DHCP vs. Statischem DNS** über die Windows-TCPIP-Registry (`NameServer`), binär-identischer `.conf`-Rollback (inkl. BOM/CRLF), Bereinigung alter `127.0.0.1`/`::1`-Loopback-Reste in Snapshots sowie sauberes `SKIPPED_INACTIVE` für gestoppte Tunnel-Adapter.
2. **Echte Datenebenen-Verifikation, Quarantäne & synchrones Stoppen:**
   * Handshake + Route reichen nicht bei totem Durchsatz: schlägt TCP/443 + uncached DNS fehl (`TUNNEL_KEIN_INTERNET`), erfolgt sofortiges Auto-Rollback samt netzwerkspezifischer Quarantäne (`quarantined_tunnels` pro `network_fingerprint`). Umgekehrt bleibt ein gesunder Tunnel bei reiner routerseitiger ICMP-Blockade online.
   * Stoppen über `wireguard.exe /uninstalltunnelservice` mit **3-Wege-Verifikation (`sc` + `wg` + `netsh`)**, ehrliche UI-Synchronisation laufender Hintergrund-Tunnel und lokaler Metadaten-Cache (Endpoint, DNSv4/v6, Ziel-MTU) auch für DPAPI-verschlüsselte `.conf.dpapi`-Profile.
3. **Smarter Heimnetz-Schutz & Watchdog-Härtung:**
   * Zero-False-Positive-Erkennung eigener FRITZ!Box-/Heimnetz-Full-Tunnel (via Gateway/WAN-IPv4, IPv6-`/56`-Präfix oder IPv6-ULA-DNS; Split-Tunnel und fremde FRITZ!Boxen bleiben unangetastet).
   * `AUTO_ROLLBACK_NO_INTERNET` und `HOME_SHIELD` werden niemals fälschlich als `INAKTIV (MANUELL GESTOPPT)` überschrieben; Watchdog ist standardmäßig passiv (`False`), prüft Quarantäne/Heimnetz *vor* manuellem Stopp-Status und begrenzt Fehlerversuche per Circuit-Breaker.
4. **Event Horizon DNS (`127.0.0.1:53`) & Kill-Switch-Gating:**
   * Explizites `vpn_killswitch_armed`-Flag: Der Kill-Switch schaltet **nur** bei nachweislich **`VERIFIED_ONLINE`** verifiziertem VPN scharf — im **LAN-Only-Modus** (Heimnetz-Schutz oder nach Auto-Rollback) bleibt reguläres LAN-Internet stets frei.
   * DoH-Bootstrap ohne Endlosschleife, 1.5s-Internet-Gate, max. 2.5s Timeout, RFC-8767 Serve-Stale-Fallback, Fail-Open-Kette und Shutdown ohne Zombie-Logs.
5. **Underlay-PMTUD, Read-Only-Scan & Non-Admin-Schutz:**
   * Korrekte Layer-2-Medium-Erkennung (Ethernet wird nicht als Mobilfunk fehlklassifiziert), RFC-8899-Reprobe, Anti-Oszillationsschutz bei blockiertem ICMP-DF (`1380 ↔ 1360`), `RSS=null`-Behandlung, Überspringen geschützter DPAPI-Ordner ohne Adminrechte (`WinError 5`-Fix) sowie strikte Schlüssel-/Pfad-Maskierung (`[REDACTED]`).

---

## Haftungsausschluss & Lizenz

Dieses Projekt ist ein unabhängiges Open-Source-Werkzeug und steht in keiner offiziellen Verbindung zu Microsoft, WireGuard oder Proton. „WireGuard“ ist eine eingetragene Marke von Jason A. Donenfeld; „Windows 11“ ist eine Marke der Microsoft Corporation.

Änderungen an lokalen Netzwerk-, DNS- und VPN-Einstellungen erfolgen auf eigene Verantwortung — nutze das Projekt ausschließlich auf eigenen oder ausdrücklich autorisierten Systemen. Die Software wird **„AS IS“** ohne Gewährleistung unter der **[MIT-Lizenz](LICENSE)** bereitgestellt.
