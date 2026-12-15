<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (c) 2026 Tiktakticus -->

# Win11 NetMax Pro // WireGuard Unified Edition (v2.2.0)

> **Privates, inoffizielles Open-Source-Projekt (MIT License)** von [Tiktakticus](https://github.com/Tiktakticus) — `https://github.com/Tiktakticus/<REPO>`  
> Vollständige Handbücher: [`../docs/MANUAL_DE.md`](../docs/MANUAL_DE.md) · [`../docs/MANUAL_EN.md`](../docs/MANUAL_EN.md)

---

## Funktionsübersicht (v2.2.0 · 4-Tab-UI + Live-Konsole)

1. **Tab „Dashboard“:** Status-Ampeln, 1-Klick-Start (*Alles starten*), *Safe Rollback*, Official WireGuard Service Sync (grünes Taskleisten-Symbol bleibt stabil aktiv), `.conf`-Import & automatischer Live-MTU-Sync (auch für `.conf.dpapi`).
2. **Tab „VPN-Optimizer“:** Echte binäre Path-MTU-Messung (PMTUD), Protokoll-Overhead-Berechnung (60 B IPv4 / 80 B IPv6-Reserve), Qualitäts-Score (0–100), Vorher/Nachher-Diffs, strikt `[REDACTED]` Vorschau und automatisches `.conf.bak`-Backup.
3. **Tab „Event Horizon DNS“:** 100 % lokales, legales DNS-Blackhole (`127.0.0.1:53`, Zero-MITM, Zero-Phone-Home) mit High-Speed-Domain-Trie, Zero-Breakage-Whitelist (Banking, OCSP, NTP, Windows Update, `fritz.box`/LAN), CNAME-Cloaking-Erkennung, verschlüsseltem DoH- (`9.9.9.9` / Mullvad / `1.1.1.1`) oder WireGuard-Tunnel-DNS-Upstream, 100 % Offline-KI (Shannon-Entropie, DGA, Beaconing, Typo-Squatting), deutschem Erklärer, 1-Klick-Whitelist-Rettung, Auto-Kill-Switch bei WireGuard-Abbruch und Crash-Safe Windows-DNS-Backup.
4. **Tab „System & LAN“:** Deterministische 5-Stufen-Boot-Sequenz (Max-Power-Profil, physische LAN-Karte ohne Energiespar-Drosselung, Firewall-Regel mit Localhost-Schutz, ICMP-Gateway-Check, 30s-Watchdog) & UAC-freier Autostart per Aufgabenplanung.
5. **Große Live-Diagnose-Konsole rechts:** Farbcodierte Echtzeit-Ausgabe mit automatisch anonymisiertem *„Log kopieren“*.

---

## Schnellstart & 1-Klick-EXE-Build

- **Standalone-EXE kompilieren (empfohlen):** `1_KLICK_BUILD_EXE.bat` per Doppelklick starten -> erzeugt `Win11_NetMax_WireGuard_Pro.exe` (ohne UPX, mit PE-Metadaten aus `version_info.txt`) sowie `SHA256SUMS.txt`, `sbom.cdx.json` und `sbom.spdx.json`.
- **Sofortiger Direktstart (ohne EXE-Build):** `Start_Direct_Admin.bat` per Doppelklick starten.
- **Installer erstellen (optional, Inno Setup 6):** `setup.iss` mit Inno Setup kompilieren (inkl. automatischer DNS-Wiederherstellung bei Deinstallation).

---

## Hash-Prüfung, Tests & Datenschutz

- **Tests lokal ausführen:** `python -m unittest discover -s tests -p "test_*.py" -v`
- **SHA-256 prüfen:** `Get-FileHash .\Win11_NetMax_WireGuard_Pro.exe -Algorithm SHA256`
- **Datenschutz & Recht:** Strikt Zero-Phone-Home beim Start und im Leerlauf; Details in `../legal/PRIVACY.md`, `../legal/EULA_AND_DISCLAIMER_DE_EN.md`, `SECURITY.md`, `THIRD_PARTY_NOTICES.md` und `LICENSE`.
- **Markenhinweis:** *WireGuard®* ist eine eingetragene Marke von Jason A. Donenfeld. *Windows 11®* ist eine Marke der Microsoft Corporation.
