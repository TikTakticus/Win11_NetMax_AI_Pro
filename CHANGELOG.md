<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (c) 2026 Tiktakticus -->

# Changelog

Alle relevanten Änderungen an **Win11 NetMax Pro // WireGuard Unified Edition** werden in dieser Datei im Format [Keep a Changelog](https://keepachangelog.com/de/1.1.0/) und gemäß [Semantic Versioning](https://semver.org/) dokumentiert.

## [2.2.0] - 2026-12-15

### Hinzugefügt
- **Event Horizon AI DNS-Blackhole (Tab 3 – 100 % lokal, Zero-MITM, stdlib-only):**
  - Lokaler UDP+TCP DNS-Stub-Resolver (`127.0.0.1:53`) mit sofortigen `0.0.0.0`/`::`/NXDOMAIN-Antworten inkl. RFC 8914 Extended DNS Error (`15 Blocked` / `17 Filtered`).
  - High-Speed `ReversedDomainTrie` (`< 1 ms`), Zero-Breakage-Whitelist (Online-Banking, OCSP/CRL, NTP, Windows Update, Auth, `fritz.box`/LAN) und CNAME-Cloaking-Erkennung auf Upstream-Antworten.
  - Verschlüsselter DoH-Upstream (`9.9.9.9` Quad9, Mullvad, `1.1.1.1` Cloudflare) mit Bootstrap-Schleifenschutz sowie WireGuard Tunnel-DNS (Zero-Leak).
  - 100 % lokale Offline-KI-Engine (Shannon-Entropie DGA-Erkennung, lexikalische Tracker-Analyse, periodisches Beaconing, Punycode-/Levenshtein-Typo-Squatting) mit deutschem Erklärer und 1-Klick-Whitelist-Rettung.
  - WireGuard-Bridge mit optionalem automatischem Tunnel-Drop-Kill-Switch, 5-Minuten-Pause und Crash-Safe Windows-DNS-Backup/Recovery (`event_horizon_dns_backup.json`).
- **Wissenschaftlicher WireGuard-Config-Optimizer (Tab 2):**
  - Echte binäre Path-MTU-Messung (PMTUD), Protokoll-Overhead-Berechnung (60 B IPv4 / 80 B IPv6-Reserve), Qualitäts-Score (0–100), Vorher/Nachher-Diffs, strikt `[REDACTED]` Vorschau und automatisches `.conf.bak`-Backup.
- **Komplettes Rechts-, Dokumentations- & Multi-Platform-Release-Paket:**
  - Offline-Handbücher (`docs/MANUAL_DE.md`, `docs/MANUAL_EN.md`), `/legal/` (EULA/Disclaimer, DSGVO/TDDDG-Datenschutz, § 5 DDG Impressum), PE-Metadaten (`version_info.txt`), `--noupx` PyInstaller-Build, Inno Setup 6 (`setup.iss`), automatischer `SHA256SUMS.txt` + CycloneDX-1.5/SPDX-2.3-SBOM-Generator sowie fertige Upload-Vorlagen für GitHub Releases, Winget, Scoop, Chocolatey, Microsoft Store, PAD-XML 4.0 und Download-Portale.
- **42 automatisierte stdlib-only Unit- & Integrationstests** (`test_netmax_core.py` + `test_event_horizon_dns.py`).

### Geändert
- **Aufgeräumte, DPI-sichere 4-Tab-Oberfläche (`1240×820`)** mit großer farbcodierter Live-Diagnose-Konsole rechts und anonymisiertem *„Log kopieren“*.
- **Official WireGuard Service Sync & Live-MTU-Sync:** Übernimmt laufende offizielle WireGuard-Dienste (inkl. `.conf.dpapi`) nahtlos bei aktivem grünem Taskleisten-Symbol.
- **Saubere PowerShell-Logs & Handshake-Erkennung:** `$ProgressPreference = 'SilentlyContinue'` + CLIXML-Filter verhindern falsche RSS-Warnungen; `wg.exe show <tunnel> latest-handshakes` inkl. NAT-Loopback-Hinweis.

### Behoben
- DoH-Bootstrap-Rekursion bei aktivierter `127.0.0.1`-DNS-Umleitung verhindert.
- Reentrantes Locking (`RLock`) im Windows-DNS-Recovery-Manager verhindert Deadlocks beim automatischen Rollback.
- Companion-Web-App exportiert sämtliche Suite-, Event-Horizon- und EXE-Build-Dateien live aus `win11_suite/`.
