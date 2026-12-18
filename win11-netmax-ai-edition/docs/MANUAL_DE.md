<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (c) 2026 Tiktakticus -->

# Benutzerhandbuch (Deutsch) – Win11 NetMax AI Edition // WireGuard & Event Horizon (v2.4.0)

Repository: `https://github.com/Tiktakticus/win11-netmax-ai-edition`  
Lizenz: MIT License · Datenschutz: 100 % lokal, Zero-Phone-Home, Zero-MITM, 100 % Python-Stdlib-KI

---

## 1. Übersicht, Architektur & Runtime-Isolation (`Win11NetMaxAI`)

**Win11 NetMax AI Edition // WireGuard & Event Horizon (v2.4.0)** ist eine eigenständige, vollständig von der Classic-Edition (`Win11NetMaxPro`) isolierte Edition mit selbstlernender lokaler Online-KI und Quantum-Inspired Machine Learning (QiML) auf Standard-CPUs.

### Strikte Runtime-Isolation gegenüber der Classic-Edition
| Komponente | Win11 NetMax AI Edition (`v2.4.0`) |
|---|---|
| Lokaler Daten- & Backup-Ordner | `%LOCALAPPDATA%\Win11NetMaxAI\` |
| KI-Modell-Persistenz | `%LOCALAPPDATA%\Win11NetMaxAI\event_horizon_ai_model.json` |
| DNS-Crash-Backup | `%LOCALAPPDATA%\Win11NetMaxAI\event_horizon_dns_backup.json` |
| Single-Instance Mutex | `Global\Win11NetMaxAiEditionUnifiedMutex` |
| Windows-Aufgabenplanung | `Win11_NetMax_AI_Edition_Autostart` |
| Windows-Firewall-Regel | `Win11NetMaxAI_WireGuard_Out_UDP` |
| Ausführbare Dateien | `Win11_NetMax_AI_Pro.exe` / `Win11_NetMax_AI_v2.4.0_Portable_x64.exe` |

> **Wichtiger OS-Hinweis zum Parallelbetrieb:** Beide Editionen können parallel auf demselben Windows-11-PC installiert sein, ohne Dateien, Aufgaben oder Firewall-Regeln zu überschneiden. Da Windows den DNS-Port `127.0.0.1:53` jedoch systemweit nur einmal vergeben kann, darf **Event Horizon DNS** immer nur in einer Edition gleichzeitig aktiv sein. Ist Port 53 belegt, wechselt Event Horizon automatisch in den sicheren Zustand **`Pausiert (Port-Konflikt)`** (Port-53-Fail-Safe).

### Aufbau der Oberfläche (`1240×820`, DPI-sicher 100 %–150 %)
- **Kopfzeile:** Zeigt Edition & Version (`v2.4.0`), Administrator-/Lesemodus, Haupt-Buttons (**Alles starten**, **Safe Rollback**, **Anleitung**) sowie die Live-Metrikleiste (*MTU · Ping · Handshake*).
- **Linke Spalte (4 scrollbare Tabs):**
  1. **Dashboard** – Status-Ampeln, Tunnel-Auswahl & Official WireGuard Service Sync
  2. **VPN-Optimizer** – Wissenschaftliche Pfad-MTU-Messung (PMTUD) & Konfigurations-Audit
  3. **Event Horizon DNS** – Lokales KI-DNS-Blackhole (`127.0.0.1:53`) mit Online-SGD, QiML-QUBO & ADWIN-Drift
  4. **System & LAN** – Windows-11-Feinsteuerung, Watchdog & UAC-freier Autostart
- **Rechte Spalte:** Farbcodierte Live-Diagnose-Konsole mit anonymisiertem **Log kopieren** (`[REDACTED]` für Keys & Pfade), manuellem **Telemetrie**-Abruf und Direktzugriff auf die Log-Datei.

---

## 2. Tab 1: Dashboard & WireGuard-Steuerung

- **Status-Ampeln:** Zeigen live den Zustand von *Max Power*, *Physischer LAN-Karte*, *WireGuard-Tunnel* und *Autostart*.
- **Official WireGuard Service Sync & Fremd-VPN-Isolation:** Win11 NetMax AI Edition erkennt offizielle Dienste (`WireGuardTunnel$<Name>`) inklusive DPAPI-verschlüsselter Profile (`.conf.dpapi`). Fremde VPN-Dienste (z. B. Malwarebytes `mbvpn`) werden strikt isoliert und niemals automatisch gestoppt oder umgeschrieben.
- **Globaler reentranter `OperationLock`:** Verhindert Race-Conditions zwischen Boot-Sequenz, Tunnel-Wechsel, Watchdog und Rollback.
- **Buttons:**
  - **Alles starten (Power + VPN):** Führt die deterministische 5-Stufen-Sequenz aus (Max Power -> LAN-Karte -> Firewall -> Gateway-Check inkl. ARP/TCP-Fallback ab max. 5 ICMP-Fehlern -> WireGuard + Live-MTU-Sync).
  - **Starten / Neustarten / Stoppen:** Steuert gezielt den gewählten WireGuard-Tunnel (mit Kill-Switch Grace-Period `maintenance_lock`).
  - **.conf importieren:** Importiert eine bestehende WireGuard-Datei sauber und setzt den Dienst auf Starttyp `Manual`.
  - **Safe Rollback:** Stellt Energieplan, NIC-Stromsparmodi, TCP, Firewall-Regel (`Win11NetMaxAI_WireGuard_Out_UDP`), Telemetrie-Richtlinie und Windows-DNS-Adapter-Einstellungen wieder her.

---

## 3. Tab 2: Wissenschaftlicher VPN-Optimizer (PMTUD)

1. Wähle den **aktiven Tunnel** oder eine lokale `.conf`-Datei als Quelle.
2. Belasse bei DSL-/Dual-Stack-Anschlüssen **IPv6-Reserve (80 B Overhead)** aktiv (oder deaktiviere sie für reines IPv4 mit 60 B Overhead).
3. Klicke auf **„Wissenschaftliche Analyse starten (PMTUD + Audit)“**:
   - Misst die maximale fragmentierungsfreie Pfad-MTU per binärer Suche (`ping.exe -n 1 -f -l`) mit **Anti-Abwärtsspirale** und strikter **RFC-8200-Untergrenze (`>= 1280 B`)**.
   - Prüft `PersistentKeepalive` (`25 s`), `DNS` (DNS-Leak-Check), `PresharedKey` und `AllowedIPs`.
   - Zeigt einen **Qualitäts-Score (0–100)**, Vorher/Nachher-Diffs und eine **`[REDACTED]`**-Vorschau ohne Klartext-Schlüssel.
4. Klicke auf **„Wissenschaftliche Optimierung anwenden“**: Legt automatisch ein `.conf.bak`-Backup an und synchronisiert die Live-MTU sofort am Wintun-Interface.

---

## 4. Tab 3: Event Horizon DNS & Selbstlernende Online-KI / QiML (v2.4.0)

### Lokaler DNS-Stub-Resolver (`127.0.0.1:53`, Zero-MITM, Zero-Phone-Home)
- Startet beim App-Start **nicht** automatisch. Erst nach Klick auf **„Event Horizon starten (Port 53)“** bindet sich der lokale UDP/TCP-Stub-Resolver auf `127.0.0.1:53`, sichert die Original-DNS-Server in `%LOCALAPPDATA%\Win11NetMaxAI\event_horizon_dns_backup.json` und filtert DNS-Anfragen ohne Root-CA-Zertifikate.
- **Port-53-Fail-Safe:** Erkennt belegte Port-53-Sockets vorab und wechselt sauber in den Status `Pausiert (Port-Konflikt)` statt abzubrechen.
- **Schutzmodi:**
  - **Wissenschaftlich (Zero-Breakage):** Blockiert Blocklist-Treffer, CNAME-Cloaking sowie KI-Treffer ab Score `>= 0.90` (`[KI-BLOCK]`); Scores `0.60–0.89` werden als `[AUDIT]` protokolliert.
  - **KI-Strikt:** Blockiert bereits ab KI-Score `>= 0.60`.
  - **Notfall-Kill-Switch:** Leitet alle externen Domains auf `0.0.0.0` um; lokale Heimnetz-Adressen (`fritz.box`, `*.local`, `192.168.*`) bleiben erreichbar.
- **Auto-Kill-Switch mit Grace-Period (`maintenance_lock`):** Aktiviert den Kill-Switch bei unerwartetem WireGuard-Abbruch, ignoriert jedoch geplante Neustarts/Rollbacks während der Grace-Period.
- **Verschlüsselter Upstream:** Quad9 DoH (`9.9.9.9`), Mullvad DoH, Cloudflare DoH (`1.1.1.1`) oder **WireGuard Tunnel-DNS**.

### Selbstlernende Online-KI & QiML-Architektur (100 % Python-Stdlib, rein lokal auf CPU)
1. **10D Online-SGD (Stochastic Gradient Descent):** Bewertet unbekannte Domains in `< 2 ms` im Hot-Path anhand von 10 lexikalischen/statistischen Merkmalen (Shannon-Entropie, Konsonanten-Cluster, Ziffern-/Bindestrich-Anteil, Subdomain-Tiefe, TLD-Risiko, Bigram-Surprisal, Typo-Squatting u. a.) mit L2-Regularisierung und Gewichtsbegrenzung.
2. **Online-Bigram-Sprachmodell (`OnlineBigramLanguageModel`):** Lernt lokale Zeichen-Übergänge (Laplace-geglättet) und erkennt zufällig generierte DGA-Domains über ihren Surprisal-Wert.
3. **Quantum-Inspired Random-Fourier-Kernel-Embedding (16D):** Nichtlineare Feature-Abbildung $\phi(x) = \sqrt{2/D}\cos(\Omega x + b)$ zur Annäherung an RBF-Kernel ohne externe ML-Bibliotheken.
4. **Asynchroner QUBO-SQA Feature-Selektor:** Optimiert periodisch im Hintergrund (oder manuell per Button **„QUBO-Merkmale jetzt optimieren“**) per Path-Integral Simulated Quantum Annealing eine redundanzarme Merkmalsmaske (Fisher-Score auf der Diagonalen, Korrelations-Strafe auf der Nebendiagonalen, mindestens 4 aktive Merkmale).
5. **ADWIN-Drift-Erkennung:** Überwacht gleitende Score-Fenster und passt die Lernrate bei geändertem Netzwerkverhalten automatisch an.
6. **Anti-Poisoning-Gate & Circuit-Breaker:**
   - **Anti-Poisoning:** Blockiert widersprüchliche oder massenhafte Manipulations-Updates sowie geschützte Banking-/System-Domains vor Modell-Vergiftung.
   - **Circuit-Breaker:** Fällt bei auffälliger Fehlerrate oder Latenzüberschreitung im Hot-Path automatisch auf die deterministische Regel-Engine zurück.

### Interaktive Bedienung im Event-Horizon-Tab
- **6-Zellen-KPI-Streifen:** Zeigt live *Verschluckt (Blackhole)*, *KI- & CNAME-Treffer*, *Ø DNS-Latenz*, *Gesch. Ersparnis / Regeln*, *Selbstlernende KI (Samples / Feedback)* sowie *QiML-QUBO / ADWIN-Drift*.
- **KI prüfen & erklären:** Analysiert jede Domain offline (auch ohne Port 53) und zeigt Score, Entropie und deutsche Begründung.
- **Aus dem Schwarzen Loch retten (Whitelist) / Domain dauerhaft blockieren:** Speichert die Regel und übergibt gleichzeitig ein explizites Lern-Feedback an die Online-KI (`event_horizon_ai_model.json`).
- **QUBO-Merkmale jetzt optimieren:** Startet sofort einen asynchronen QUBO-SQA-Optimierungslauf.
- **KI-Modell zurücksetzen:** Setzt Online-Gewichte, Bigram-Zähler, QUBO-Maske und ADWIN-Drift-Status sauber auf Werkseinstellungen zurück.

### Technische Grenzen (Wissenschaftliche Ehrlichkeit)
- Event Horizon schützt auf der **DNS-Ebene (`127.0.0.1:53`)**. Direkte IP-Verbindungen ohne DNS-Abfrage oder Browser mit eigenem aktivem DNS-over-HTTPS (DoH), die den Windows-System-DNS umgehen, können nicht abgefangen werden.
- **QiML** bezeichnet ausschließlich klassische, auf der lokalen CPU ausgeführte quanten-inspirierte Optimierungs- und Kernel-Methoden (keinen Quantencomputer und kein Cloud-Training).

---

## 5. Tab 4: System & LAN

- Einzelschalter für **Max-Power-Profil**, **NIC-Stromsparmodi aus**, **RSS & TCP normal**, **WireGuard-Firewall-Schutz**, **schonende Telemetrie-Reduktion**, **Auto-MTU** und **30s-Watchdog**.
- **UAC-freier Autostart:** Registriert die isolierte Windows-Aufgabe `Win11_NetMax_AI_Edition_Autostart` (`AtLogOn`, `RunLevel Highest`, `--autostart --minimized`).

---

## 6. Wartung, Crash-Recovery & Spurlose Deinstallation

- **Automatisches Crash-Recovery:** Stürzt Windows während aktivem Event Horizon ab, erkennt Win11 NetMax AI Edition beim nächsten Start `%LOCALAPPDATA%\Win11NetMaxAI\event_horizon_dns_backup.json` und stellt die originalen DNS-Server automatisch wieder her.
- **Spurlose Deinstallation:**
  1. Klicke in der App auf **Safe Rollback** (und deaktiviere ggf. den Autostart-Schalter).
  2. Führe den Uninstaller aus (dieser prüft zusätzlich automatisch `event_horizon_dns_backup.json` in `%LOCALAPPDATA%\Win11NetMaxAI\`) oder lösche die Portable-EXE.
  3. Lösche bei Bedarf den lokalen Datenordner `%LOCALAPPDATA%\Win11NetMaxAI\`.
