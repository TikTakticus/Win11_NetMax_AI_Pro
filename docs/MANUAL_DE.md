<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (c) 2026 Tiktakticus -->

# Benutzerhandbuch (Deutsch) – Win11 NetMax Pro // WireGuard Unified Edition (v2.2.0)

Repository: `https://github.com/Tiktakticus/<REPO>`  
Lizenz: MIT License · Datenschutz: 100 % lokal, Zero-Phone-Home, Zero-MITM

---

## 1. Übersicht & Architektur
**Win11 NetMax Pro // WireGuard Unified Edition** besteht aus einer klar geteilten Dark-Theme-Oberfläche (`1240×820`, DPI-sicher 100 %–150 %):
- **Kopfzeile:** Zeigt App-Version, Administrator-/Lesemodus, Haupt-Buttons (**Alles starten**, **Safe Rollback**, **Anleitung**) sowie die Live-Metrikleiste (*MTU · Ping · Handshake*).
- **Linke Spalte (4 scrollbare Tabs):**
  1. **Dashboard** – Status-Ampeln, Tunnel-Auswahl & WireGuard-Kontrollzentrum
  2. **VPN-Optimizer** – Wissenschaftliche Pfad-MTU-Messung (PMTUD) & Konfigurations-Audit
  3. **Event Horizon DNS** – 100 % lokales KI-DNS-Blackhole (`127.0.0.1:53`)
  4. **System & LAN** – Windows-11-Feinsteuerung, Watchdog & UAC-freier Autostart
- **Rechte Spalte:** Große, farbcodierte Live-Diagnose-Konsole mit anonymisiertem **Log kopieren**, manuellem **Telemetrie**-Abruf und Direktzugriff auf die Log-Datei.

---

## 2. Tab 1: Dashboard & WireGuard-Steuerung
- **Status-Ampeln:** Zeigen live den Zustand von *Max Power*, *Physischer LAN-Karte*, *WireGuard-Tunnel* und *Autostart*.
- **Official WireGuard Service Sync:** NetMax Pro erkennt alle offiziellen Dienste (`WireGuardTunnel$<Name>`) inklusive DPAPI-verschlüsselter Profile (`.conf.dpapi`). Ein laufender Tunnel wird nahtlos übernommen, ohne dass du ihn in der originalen WireGuard-App deaktivieren musst; das grüne Taskleisten-Symbol bleibt synchron aktiv.
- **Buttons:**
  - **Alles starten (Power + VPN):** Führt die deterministische 5-Stufen-Boot-Sequenz aus (Max Power -> LAN-Karte -> Firewall -> Gateway-Ping -> WireGuard + Live-MTU-Sync).
  - **Starten / Neustarten / Stoppen:** Steuert gezielt den gewählten WireGuard-Tunnel.
  - **.conf importieren:** Kopiert eine bestehende WireGuard-Datei sauber ins Profilverzeichnis und setzt den Dienst auf Starttyp `Manual`.
  - **Safe Rollback:** Stellt Energieplan, NIC-Stromsparmodi, TCP, Firewall-Regel, Telemetrie-Richtlinie und Windows-DNS-Adapter-Einstellungen wieder her.

---

## 3. Tab 2: Wissenschaftlicher VPN-Optimizer (PMTUD)
1. Wähle als Quelle entweder den **aktiven Tunnel** oder eine lokale `.conf`-Datei.
2. Aktiviere bei Dual-Stack-/DSL-Anschlüssen die **IPv6-Reserve (80 B Overhead)** (Standard: aktiv).
3. Klicke auf **„Wissenschaftliche Analyse starten (PMTUD + Audit)“**:
   - Misst die maximale fragmentierungsfreie Pfad-MTU per binärer Suche (`ping.exe -n 1 -f -l`).
   - Berechnet die exakte Tunnel-MTU (`Pfad-MTU - 60 B` bzw. `Pfad-MTU - 80 B`).
   - Prüft `PersistentKeepalive` (Empfehlung `25 s`), `DNS` (DNS-Leak-Check), `PresharedKey` und `AllowedIPs`.
   - Zeigt einen **Qualitäts-Score (0–100)**, alle Vorher/Nachher-Diffs und eine strikt **`[REDACTED]`**-Vorschau (ohne Klartext-Schlüssel).
4. Klicke auf **„Wissenschaftliche Optimierung anwenden“**: Legt automatisch ein `.conf.bak`-Backup an und synchronisiert die Live-MTU sofort am Tunnel-Interface.

---

## 4. Tab 3: Event Horizon AI DNS-Blackhole
- **Grundprinzip:** Startet beim App-Start **nicht** automatisch (Zero-Phone-Home). Erst nach Klick auf **„Event Horizon starten (Port 53)“** bindet sich der lokale UDP/TCP-Stub-Resolver auf `127.0.0.1:53`, sichert zuvor die originalen Windows-DNS-Server in `%LOCALAPPDATA%\Win11NetMaxPro\event_horizon_dns_backup.json` und filtert lokalen DNS-Verkehr ohne Root-Zertifikate (Zero-MITM).
- **Schutzmodi:**
  - **Wissenschaftlich (Zero-Breakage):** Blockiert bekannte Tracker/Werbung, CNAME-Cloaker sowie KI-Treffer ab Score `>= 0.90` (`[KI-BLOCK]`). Mittlere Scores (`0.60–0.89`) werden als `[AUDIT]` markiert, aber nicht blind blockiert.
  - **KI-Strikt:** Blockiert auch mittlere KI-Scores (`>= 0.60`).
  - **Notfall-Kill-Switch:** Leitet alle externen Domains sofort auf `0.0.0.0` um; lokale Heimnetz-Adressen (`fritz.box`, `*.local`, `192.168.*`) bleiben erreichbar.
- **Verschlüsselter Upstream:** Quad9 DoH (`9.9.9.9`), Mullvad DoH, Cloudflare DoH (`1.1.1.1`) oder **WireGuard Tunnel-DNS** (Zero-Leak direkt über den VPN-Tunnel).
- **Auto-Kill-Switch bei WireGuard-Abbruch:** Aktiviert automatisch den Kill-Switch, falls der aktive WireGuard-Tunnel unerwartet abbricht, und hebt ihn bei Wiederverbindung selbstständig auf.
- **Lokale Offline-KI & 1-Klick-Rettung:** Gib eine beliebige Domain ein und klicke auf **„KI prüfen & erklären“**, um Entropie, DGA-/Typo-Squatting-Score und eine deutsche Erklärung zu erhalten (funktioniert auch offline ohne Port 53). Mit **„Aus dem Schwarzen Loch retten (Whitelist)“** schaltest du Fehlalarme dauerhaft frei; **„5 Min. pausieren“** unterbricht die Filterung kurzzeitig.
- **Zero-Breakage-Schutz:** Online-Banking (DACH & international), OCSP/CRL, NTP, Windows Update, Auth-Logins und lokale Router (`fritz.box`) sind ab Werk geschützt.

---

## 5. Tab 4: System & LAN
- Einzel-Schalter für **Max-Power-Profil**, **NIC-Stromsparmodi aus**, **RSS & TCP normal**, **WireGuard-Firewall-Schutz**, **schonende Telemetrie-Reduktion**, **Auto-MTU** und **30s-Watchdog**.
- **UAC-freier Autostart:** Registriert die Windows-Aufgabe `Win11_NetMax_WireGuard_Pro_Autostart` (`AtLogOn`, `RunLevel Highest`, `--autostart --minimized`), sodass dein PC ohne UAC-Popup direkt optimiert ins System-Tray startet.

---

## 6. Wartung, Crash-Recovery & Deinstallation
- **Automatisches Crash-Recovery:** Stürzt Windows während aktivem Event Horizon ab, erkennt Win11 NetMax Pro beim nächsten Start das aktive Backup (`event_horizon_dns_backup.json`) und stellt die Original-DNS-Server automatisch wieder her.
- **Spurlose Deinstallation:** Klicke zuerst auf **Safe Rollback** (und deaktiviere ggf. den Autostart-Schalter), führe anschließend den Uninstaller aus (oder lösche die Portable-EXE) und entferne bei Bedarf den lokalen Einstellungsordner `%LOCALAPPDATA%\Win11NetMaxPro\`.
