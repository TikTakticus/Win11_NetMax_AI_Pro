# Win11 NetMax Pro // WireGuard Unified Edition – Release Notes (v2.2.0)

Öffentliche Open-Source-Veröffentlichung von **Win11 NetMax Pro // WireGuard Unified Edition (v2.2.0)** (Windows-11-Desktop-App & Companion-Web-App) unter der MIT-Lizenz (`Copyright (c) 2026 Tiktakticus`, Repository: `https://github.com/Tiktakticus/<REPO>`).

---

## Highlights in v2.2.0

- **Aufgeräumte, DPI-sichere 3-Tab-UI & Live-Konsole:**
  - Neues, responsives Split-Layout (`1240×820`, `minsize 1020×700`, sauber skalierend bei 100 %–150 % Windows-DPI) mit drei klar getrennten Arbeitsbereichen: **„Dashboard & Steuerung“**, **„Wissenschaftlicher VPN-Optimizer“** und **„Windows-Netzwerk & System“**.
  - Große, dauerhaft sichtbare, farbcodierte **Live-Diagnose-Konsole rechts** inkl. **„Log kopieren“** (automatisch bereinigt & anonymisiert), manuellem **„Telemetrie“**-Button und Direktzugriff auf die Log-Datei.
- **Official WireGuard Service Sync & Live-MTU-Sync:**
  - Direkte Zusammenarbeit mit dem offiziellen Windows-Dienst (`WireGuardTunnel$<Name>`) und verschlüsselten `.conf.dpapi`-Profilen – das grüne WireGuard-Taskleisten-Symbol bleibt dauerhaft synchron und bereits laufende Tunnel werden ohne Verbindungsabbruch übernommen.
  - Automatischer **Live-MTU-Sync** am aktiven Wintun-Interface (z. B. `1360 B`), der die Ziel-MTU auch nach externen Tunnel-Neustarts selbstständig wieder nachzieht.
- **Wissenschaftlicher WireGuard-Config-Optimizer:**
  - Echte Path-MTU-Messung (binäre Suche per `ping.exe -n 1 -f -l`), exakte Overhead-Berechnung (**60 B** IPv4 / **80 B** Dual-Stack), Keepalive-/DNS-/PresharedKey-/AllowedIPs-/Jitter-Audit, Qualitäts-Score (0–100), strikt `[REDACTED]` Config-Vorschau und automatisches `.conf.bak`-Backup.
- **Saubere Log- & Handshake-Auswertung:**
  - PowerShell-Aufrufe unterdrücken CLIXML-Fortschritts-Streams (`$ProgressPreference = 'SilentlyContinue'` + `strip_powershell_clixml_progress()`), sodass keine störenden gelben CLIXML-Warnungen mehr auftreten.
  - Exakte Handshake-Erkennung über `C:\Program Files\WireGuard\wg.exe` (`wg.exe show <tunnel> latest-handshakes` inkl. `show all`-Fallback), klare Anzeige (`vor X s` bzw. `Kein Handshake`) und einmaliger beruhigender Heimnetz-/NAT-Loopback-Hinweis im Log sowie in der `?`-Anleitung.
- **Datenschutz, Zero-Phone-Home & Sicherheits-Härtung:**
  - **0 unaufgeforderte externe HTTPS-Aufrufe** beim App-Start und im Hintergrund-Watchdog – die öffentliche IP-Abfrage (`api.ipify.org` / `icanhazip.com`) erfolgt ausschließlich auf explizite Nutzeraktion.
  - `sanitize_log_text()` maskiert alle WireGuard-Schlüssel (`PrivateKey`, `PresharedKey`, `PublicKey`, 44-Zeichen-Base64) als `[REDACTED]` / `[REDACTED_KEY]` und anonymisiert Benutzerpfade automatisch zu `C:\Users\[USER]\` (in Log-Datei, Crash-Log und Zwischenablage).
  - Gehärtete `.gitignore` (Root & `win11_suite/`) sowie strikter Pre-Push-Schutz in `netmax-pre-push-finalize.ps1` (Abbruch mit `Exit 1` bei sensiblen Dateien oder echten Secrets im Git-Index/Staging).
- **Gehärteter Windows-EXE-Build & Live-Web-Companion:**
  - `1_KLICK_BUILD_EXE.bat` (inkl. `build_log.txt`, `python -m PyInstaller`, `--collect-all "customtkinter"`, garantierter Fehler-Pause) und `Start_Direct_Admin.bat` (sofortiger Fallback ohne PyInstaller) mit `CRLF` und `NON_ASCII=0`.
  - Companion-Web-App speist alle Downloads live aus `win11_suite/` ohne statische Kopien.

---

## Sicherheits-, Lizenz- & Qualitäts-Audit (v2.2.0)

| Prüfbereich | Ergebnis | Prüfstatus |
|---|---|---|
| Python-Syntaxprüfung (`py_compile`) | `win11_suite/netmax_wireguard_app.py` und `win11_suite/tests/test_netmax_core.py` fehlerfrei kompiliert | `[Per Tool verifiziert]` |
| Automatisierte Unit-Tests (`unittest`, stdlib-only) | **27/27 Tests bestanden**, 0 Fehler, 0 Warnungen (inkl. Official Service Sync, Scientific Optimizer/PMTUD, `[REDACTED]` & `C:\Users\[USER]\`, Zero-Phone-Home, CLIXML-Filter & Handshake-Parser) | `[Per Tool verifiziert]` |
| Companion-Web-App Build, TypeScript & Dependency-Audit | `compile_applet` (Vite-Build), `lint_applet` (`tsc --noEmit`) fehlerfrei; `bun audit`: 0 Schwachstellen (261 Pakete) | `[Per Tool verifiziert]` |
| Byte-Encoding & Skript-Prüfung (`.bat` / `.ps1`) | `Start_Direct_Admin.bat`, `1_KLICK_BUILD_EXE.bat` & `netmax-pre-push-finalize.ps1`: durchgehend `CRLF` und `NON_ASCII=0` | `[Per Tool verifiziert]` |
| Vollständiger Secret-, Privacy- & Artefakt-Scan | 0 echte WireGuard-Keys, 0 Base64-44-Strings außerhalb synthetischer Tests, 0 echte LAN-/VPN-IPs, 0 DynDNS/MyFRITZ!, 0 Benutzerpfade, 0 E-Mails/Tokens, 0 `*.exe`/`*.conf`/`*.conf.bak`/`*.dpapi`/`*.log`-Artefakte | `[Per Tool verifiziert]` |
| Lizenz, Copyright & Dokumentation | `LICENSE` & `win11_suite/LICENSE` (MIT © 2026 Tiktakticus), `README.md`, `win11_suite/README.md`, `SECURITY.md`, `THIRD_PARTY_NOTICES.md` & `package.json` vollständig auf v2.2.0 abgeglichen | `[Per Tool verifiziert]` |
| Windows-11-Laufzeitverhalten (GUI, UAC, EXE, WireGuard) | 5-Stufen-Boot-Sequenz, Live-MTU-Sync (`1420 -> 1360`), 3-Tab-UI & PyInstaller-EXE auf realem Windows 11 getestet; abschließender Test der neuen CLIXML-/Handshake- & Pre-Push-Anpassungen lokal unter Windows 11 empfohlen | `[Statisch geprüft]` |

---

## Lokale Abschluss-Checkliste vor `git push`

- [ ] `<REPO>` per `.\netmax-pre-push-finalize.ps1 -RepoName "DEIN-REPO-NAME"` ersetzen (vorab Dry-Run mit `-WhatIf`; prüft gleichzeitig Encoding, Git-Index & Staging auf Secrets).
- [ ] Optional abschließend `python -m unittest discover -s win11_suite/tests -p "test_*.py" -v` und `npm run build` ausführen.
- [ ] Mit `git status --ignored` verifizieren, dass keine lokalen Artefakte (`dist/`, `.venv_build/`, `*.exe`, `build_log.txt`, echte `*.conf`, `*.conf.bak`, `*.dpapi`, `*.log`) gestaged sind.
