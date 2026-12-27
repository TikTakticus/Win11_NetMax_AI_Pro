# WIN11 NETMAX AI EDITION // WIREGUARD & EVENT HORIZON (`Win11_NetMax_WireGuard_Pro`)

![Windows 11](https://img.shields.io/badge/Platform-Windows%2011-0078D4?style=flat-square&logo=windows11&logoColor=white)
![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![WireGuard](https://img.shields.io/badge/VPN-WireGuard-88171A?style=flat-square&logo=wireguard&logoColor=white)
![Local DNS Filter](https://img.shields.io/badge/DNS-Event%20Horizon%20Local%20Filter-10B981?style=flat-square)
![License: MIT](https://img.shields.io/badge/Open%20Source-MIT%20License-F59E0B?style=flat-square)

Lokale Windows-11-Suite zur messbasierten Optimierung von **WireGuard-VPN-Tunneln**, **Underlay-PMTUD**, **Event Horizon DNS (`127.0.0.1:53`)** und transaktionalem **Safe Rollback** (Projektverzeichnis: `win11-netmax-ai-edition/`).

## Status
**Fertige EXE. Fehlerbehebungen laufen weiter. Da je nach Windows-11-Konfiguration, Netzwerkkarte oder Router-Setup noch Feinschliff nötig sein kann, werden die neuesten Fixes (`*.exe` & Quellcode) fortlaufend nachgereicht — Benutzung auf eigene Gefahr.**

---

## Zweck & Kernfunktionen

An Kabel-, DS-Lite-, PPPoE- oder CGNAT-Anschlüssen führt eine zu hoch eingestellte WireGuard-MTU (z. B. `1420 B` statt `1380 B`) häufig zu Paketfragmentierung, Verbindungsabbrüchen oder Einbrüchen beim Durchsatz. **Win11 NetMax AI Edition** löst dies wissenschaftlich ohne riskante Registry-Placebos:

1. **Transaktionale 8-Schritte-Symbiont-Pipeline (`OperationLock`):**
   Deterministische Ablaufsteuerung (`Isolation & Read-Only-Scan` → `Hardware-/Adapter-Prüfung` → `Heimnetz- & Config-Schutz` → `SHA-256 Pre-Flight-Snapshot` → `Underlay-PMTUD` → `Official WireGuard Sync & Live-MTU` → `Datenebenen-Verifikation` → `Event Horizon DNS & 3-Stufen-Gesundheitstest`) mit ehrlicher 4-Zeilen-Zusammenfassung (`[ERGEBNIS]`).
2. **Wissenschaftliche Underlay-PMTUD & Live-MTU Hot-Apply:**
   Binäre Don't-Fragment-Suche (`ping -f -l`) vor dem Tunnelstart mit harter RFC-8200-Untergrenze (`>= 1280 B`), Anti-Abwärtsspirale, Anti-Oszillationsschutz bei blockiertem ICMP-DF und Live-MTU-Synchronisation am Wintun-Interface — auch bei DPAPI-verschlüsselten `.conf.dpapi`-Profilen.
3. **Intelligenter Heimnetz-Schutz (FRITZ!Box-Loopback) & Quarantäne:**
   Erkennt Full-Tunnel zur eigenen FRITZ!Box im eigenen Heimnetz anhand von WAN-IPv4/Gateway, IPv6-`/56`-Präfix oder IPv6-ULA-DNS (ohne Split-Tunnel oder fremde FRITZ!Boxen fälschlich zu blockieren). Pausiert solche Profile zu Hause sauber (`PAUSIERT (HEIMNETZ-SCHUTZ)`), schützt das LAN-Internet und aktiviert den Tunnel erst in fremden Netzen (z. B. Handy-Hotspot). Tote Tunnel (`TUNNEL_KEIN_INTERNET`) landen automatisch in einer netzwerkspezifischen Quarantäne (`quarantined_tunnels`).
4. **Event Horizon DNS (`127.0.0.1:53`) & smarter Kill-Switch:**
   100 % lokaler UDP/TCP-DNS-Filter (Zero-MITM, Zero-Phone-Home) mit verschlüsseltem DoH/DoT-Upstream, Port-53-Fail-Safe, **LAN-Only-Modus** (bei Heimnetz-Schutz oder nach Auto-Rollback) sowie explizitem **Kill-Switch-Gating (`vpn_killswitch_armed` — nur scharf, wenn ein VPN-Tunnel wirklich `VERIFIED_ONLINE` ist)** und lokaler Online-KI/QiML.
5. **Transaktionales Safe Rollback & eigenständiges Notfall-Skript:**
   Atomare **SHA-256 Pre-Flight-Snapshots** (DNS inkl. echtem DHCP/Static-Status via TCPIP-Registry, IPv4/IPv6-MTU, Metriken, Energieplan, Registry, Firewall `Win11NetMaxAI_*`, binär-identische `.conf`-Sicherung), Post-Rollback-Verifizierung (`RESTORED_VERIFIED` / `SKIPPED_INACTIVE`), 25s-Totmannschalter sowie automatisches `EMERGENCY_ROLLBACK.ps1`/`.bat` (läuft komplett ohne Python).

---

## Wichtigste umgesetzte Fixes (Übersicht)

* **Kein fälschlicher Kill-Switch im Heimnetz / nach Auto-Rollback:** `vpn_killswitch_armed` bleibt im LAN-Only-Modus sowie bei unverifizierten oder per Auto-Rollback gestoppten Tunneln strikt aus; Event Horizon DNS startet sauber im LAN-Only-Modus statt das LAN abzuschneiden.
* **Ehrliche Status- & Watchdog-Logik:** `AUTO_ROLLBACK_NO_INTERNET` und `HOME_SHIELD` werden nicht mehr als `INAKTIV (MANUELL GESTOPPT)` überschrieben; der Watchdog prüft Quarantäne und Heimnetz *vor* manuellem Stopp, ist standardmäßig passiv (`watchdog_auto_reconnect=False`) und hat einen Circuit-Breaker (max. 2 Versuche) gegen Log-/Fehler-Fluten.
* **Synchrones WireGuard-Stoppen & `.conf.dpapi`-Metadaten-Cache:** Tunnel-Stopps laufen konsistent über `wireguard.exe /uninstalltunnelservice` mit **3-Wege-Verifizierung (`sc` + `wg` + `netsh`)**; Endpunkte, IPv6-ULA-DNS und Ziel-MTUs für `.conf.dpapi`-Profile werden lokal gecacht und beim App-Start ehrlich gegen laufende Hintergrund-Tunnel abgeglichen.
* **Windows-11-PowerShell- & Rollback-Fixes:** Rekursive Nullbyte-Bereinigung (`-replace '\x00'` statt `[char]0`) verhindert DNS-/Adapter-Restore-Fehler (`RESTORE_FAILED`); gestoppte Tunnel-Adapter werden bei der Rollback-Prüfung als `SKIPPED_INACTIVE` statt als Fehler markiert; veraltete `127.0.0.1`/`::1`-Loopback-Reste in Snapshots werden bereinigt; Check-Stufe 2 prüft DNS uncached mit korrekter Deadline-Auswertung.
* **Echte Datenebenen-Verifikation statt Blind-Check:** Handshake + Route reichen nicht mehr ohne TCP/443- und DNS-Durchsatz (`TUNNEL_KEIN_INTERNET` löst sofort Auto-Rollback aus); umgekehrt wird ein funktionierender Tunnel bei reiner ICMP-Blockade nicht fälschlich abgeworfen.
* **PMTUD- & Windows-Diagnose-Härtung:** Layer-2-Erkennung verwechselt Ethernet nicht mehr mit „Mobilfunk“; RFC-8899-Reprobe bei stillem Timeout; Schutz gegen `1380 ↔ 1360`-MTU-Oszillation; `RSS=null` wird sauber als nicht unterstützt gewertet; ohne Adminrechte wird `Program Files\WireGuard\Data\Configurations` nicht ohne Berechtigung gescannt (`WinError 5`-Fix).
* **Event Horizon Stability:** DoH-Bootstrap ohne Endlosschleife, 1.5s Internet-Gate, max. 2.5s Request-Timeout, RFC-8767 Serve-Stale-Fallback und Zero-Zombie-Logging nach `stop()`.
* **Datenschutz & Release-Schutz:** Automatische Key-/Pfad-Maskierung (`[REDACTED]`, `C:\Users\[USER]\`), vollständige `.gitignore`, RFC-5737-Dummy-Vorlage `examples/example.conf.template` und Pre-Upload-Prüfskript `scripts/check_before_github_upload.ps1`.

---

## Bedienungsanleitung & Dokumentation

Alle ausführlichen Anleitungen und Skripte befinden sich direkt im Projektordner [`win11-netmax-ai-edition/`](win11-netmax-ai-edition/):

* **[Haupt-README (Installation, Schnellstart mit Proton VPN Free, FRITZ!Box-Hinweis & FAQ)](win11-netmax-ai-edition/README.md)**
* **[Ausführliches Handbuch (Deutsch)](win11-netmax-ai-edition/docs/MANUAL_DE.md)** | **[English Manual](win11-netmax-ai-edition/docs/MANUAL_EN.md)**
* **[Vollständiges Changelog (alle Fixes im Detail)](win11-netmax-ai-edition/CHANGELOG.md)**
* **[Sicherheitspolitik & Datenschutz (`SECURITY.md`)](win11-netmax-ai-edition/SECURITY.md)** | **[Wissenschaftlicher Audit-Bericht (`SCIENTIFIC_AUDIT.md`)](win11-netmax-ai-edition/SCIENTIFIC_AUDIT.md)**

---

## Schnellstart (Kurzfassung)

1. Offiziellen **[WireGuard for Windows](https://www.wireguard.com/install/)**-Client installieren.
2. Für VPN **zu Hause am eigenen LAN/WLAN** ein externes WireGuard-Profil nutzen (z. B. **Proton VPN Free**: auf `account.protonvpn.com` anmelden → *Downloads* → *WireGuard-Konfiguration* → *Windows* → `.conf` herunterladen → in NetMax über **`.conf Import`** laden). *(Ein FRITZ!Box-Heimnetz-VPN wird zu Hause automatisch durch den Heimnetz-Schutz pausiert und aktiviert sich erst unterwegs im Handy-Hotspot/fremden WLAN.)*
3. App bzw. `win11-netmax-ai-edition\win11_suite\netmax_wireguard_app.py` **als Administrator** starten und auf **`Alles starten`** klicken.
4. Zum vollständigen Zurücksetzen jederzeit **`Safe Rollback`** in der App oder das lokal unter `%LOCALAPPDATA%\Win11NetMaxAI\snapshots\` erzeugte **`EMERGENCY_ROLLBACK.bat` / `.ps1`** ausführen.

## Lizenz & Hinweis
MIT License (siehe [`win11-netmax-ai-edition/LICENSE`](win11-netmax-ai-edition/LICENSE)). Nutzung ausschließlich auf eigenen oder ausdrücklich autorisierten Systemen auf eigene Gefahr.
