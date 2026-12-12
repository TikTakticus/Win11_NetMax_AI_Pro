# NetMax WireGuard Suite – Release Notes (v1.0.0 – Initial Public Release)

Erste öffentliche Open-Source-Veröffentlichung der **NetMax WireGuard Suite** (Windows-11-Desktop-App & Companion-Web-App) unter der MIT-Lizenz (`Copyright (c) 2026 Tiktakticus`).

---

## Highlights & Compliance

- **Einheitliche Open-Source-Lizenzierung:** Standard-MIT-Lizenz (`LICENSE`, `win11_suite/LICENSE`) sowie durchgängige SPDX-MIT-Header in allen `.py`-, `.ts`-, `.tsx`-, `.ps1`- und `.bat`-Quelldateien.
- **Datenschutz & VPN-Hygiene:** Vollständiger Regex-Scan mit **0 Treffern** für WireGuard-Schlüssel, private/VPN-IP-Bereiche, Secrets oder lokale Benutzerpfade; Beispielkonfigurationen liegen ausschließlich als `wireguard.example.conf` mit RFC-5737-Dummy-Werten vor; Logs werden über `sanitize_log_text` bereinigt.
- **Rechtliche Transparenz in beiden Oberflächen:**
  - **Windows-11-Desktop-App (`win11_suite/netmax_wireguard_app.py`):** Footer-Hinweis, Button `Info / Lizenz` und thread-sicherer `LegalInfoDialog` (Single-Instance-Guard, `transient`/`lift`/`focus_force`, `_schedule_ui`).
  - **Companion-Web-App (`src/components/LegalModal.tsx`):** Footer mit `Rechtliches / Lizenz`-Button sowie per `localStorage` einmalig bestätigbares First-Start-/Rechtsmodal.
  - **Kernhinweise in beiden UIs:** MIT © 2026 Tiktakticus („AS IS“), WireGuard®-Markenabgrenzung (kein offizielles WireGuard®- oder Microsoft-Produkt), Warnhinweis zu Admin-/Netzwerkeingriffen (Backup von `.conf`-Dateien empfohlen) sowie rein lokale Verarbeitung ohne Telemetrie.
- **Gehärteter Windows-Build:** `1_KLICK_BUILD_EXE.bat` und `Start_Direct_Admin.bat` mit `chcp 65001 >nul`, `NON_ASCII=0`, durchgängigem `"%~dp0"`-Quoting, UAC-Abbruchbehandlung, `.venv_build`-Bootstrap, Python-`>= 3.14`-Warnung und `--collect-all "customtkinter"`.

---

## Sicherheits-, Lizenz- & Qualitäts-Audit

| Prüfbereich | Ergebnis | Prüfstatus |
|---|---|---|
| Python-Syntaxprüfung (`py_compile`) | `win11_suite/netmax_wireguard_app.py` und `win11_suite/tests/test_netmax_core.py` fehlerfrei kompiliert | [Per Tool verifiziert] |
| Automatisierte Unit-Tests (`unittest`, stdlib-only) | 13/13 Tests bestanden, 0 Fehler, 0 Warnungen | [Per Tool verifiziert] |
| Companion-Web-App Build & TypeScript-Check | `compile_applet` (Vite-Build) und `lint_applet` (`tsc --noEmit`) fehlerfrei | [Per Tool verifiziert] |
| Byte-Encoding & PyInstaller-Check (`.bat`) | `Start_Direct_Admin.bat` & `1_KLICK_BUILD_EXE.bat`: `NON_ASCII=0`, `chcp 65001 >nul`, `"%~dp0"`-Quoting, `--collect-all "customtkinter"` und Python-`>= 3.14`-Warnung vorhanden | [Per Tool verifiziert] |
| Erweiterter Regex-Vollscan (Secrets, VPN-Keys, IPs, E-Mails, Pfade, Lizenzreste) | 0 Treffer für Base64-WG-Keys, `AIza*`/`sk-*`/`ghp_*`/`PRIVATE KEY`, `192.168.*`, `172.16–31.*`, `10.*`, `100.64.0.0/10`, IPv6-ULA, DynDNS, E-Mails, lokale Benutzerpfade und widersprüchliche Lizenztexte | [Per Tool verifiziert] |
| Lizenz, Copyright & SPDX-MIT-Header | `LICENSE` & `win11_suite/LICENSE` einheitlich MIT © 2026 Tiktakticus; `SPDX_MISSING=[]` über alle `.py`-, `.ts`-, `.tsx`-, `.ps1`- und `.bat`-Dateien; `package.json` auf MIT / `Tiktakticus` / `<REPO>` abgeglichen | [Per Tool verifiziert] |
| Binär-, Cache-, Secret- & Bild-Artefakte | 0 `*.exe`/`*.apk`/`*.pyc`, 0 `__pycache__`/`.venv_build`/`build`-Verzeichnisse, 0 echte `*.conf`/`*.wg`/`*.log`/`.env`-Dateien, 0 Bilddateien (kein EXIF-/GPS-Risiko, keine `ASSETS_CREDITS.md` erforderlich); `dist/` per `.gitignore` ausgeschlossen | [Per Tool verifiziert] |
| GitHub-Standarddateien & Dokumentation | `.gitignore` (Root & `win11_suite/`), `README.md`, `SECURITY.md` (inkl. `sanitize_log_text` & Issue/PR-Warnung) und `THIRD_PARTY_NOTICES.md` vollständig abgeglichen | [Per Tool verifiziert] |
| Rechtliche Hinweise in Windows-11-GUI (`LegalInfoDialog` & Footer) | Alle 4 Kernhinweise, Footer (`MIT © 2026 Tiktakticus · Kein offizielles WireGuard®-Produkt · Nutzung auf eigene Gefahr`), Button `Info / Lizenz`, Single-Instance-Guard, `transient`/`lift`/`focus_force` und `_schedule_ui` im Code geprüft; reales Windows-11-GUI-Rendering nicht live ausgeführt | [Statisch geprüft] |
| Rechtliche Hinweise in Companion-Web-App (`LegalModal` & Footer) | Footer mit `Rechtliches / Lizenz`-Button sowie per `localStorage` einmalig bestätigbares First-Start-/Rechtsmodal mit allen 4 Kernhinweisen gebaut und typgeprüft; interaktiver Browser-Klicktest nicht live ausgeführt | [Statisch geprüft] |
| Windows-11-Laufzeitverhalten (CMD, UAC, PyInstaller-EXE, DPI) | Reale Ausführung von `Start_Direct_Admin.bat`, `1_KLICK_BUILD_EXE.bat`, UAC-Elevation/Abbruch, `CREATE_NO_WINDOW`, PowerShell-UTF-8 und DPI-Skalierung unter nativem Windows 11 ausstehend | [Statisch geprüft] |

---

## Lokale Abschluss-Checkliste vor dem Release-Tag

- [ ] `<REPO>` über `.\netmax-pre-push-finalize.ps1 -RepoName "DEIN-REPO-NAME"` durch den finalen GitHub-Repository-Namen ersetzen (vorab Dry-Run mit `-WhatIf`).
- [ ] `Start_Direct_Admin.bat` und `1_KLICK_BUILD_EXE.bat` unter Windows 11 in einem Pfad mit Leerzeichen & Klammern testen (z. B. `C:\Temp\NetMax Test (v1)\`), inkl. UAC-Abbruch und frischem `.venv_build`-Bootstrap.
- [ ] Gebaute `Win11_NetMax_WireGuard_Pro.exe` isoliert in einem leeren Ordner ohne `.venv_build` starten.
- [ ] In der Windows-11-GUI prüfen: `Info / Lizenz`-Dialog (Single-Instance-Guard), Schließen während laufendem Scan (kein `TclError`/Restprozess), kein Konsolen-Flackern (`CREATE_NO_WINDOW`), Umlaute im Log und Darstellung bei 125 % / 150 % DPI.
- [ ] Vor `git push` mit `git status --ignored` prüfen, dass keine lokalen Artefakte (`dist/`, `.venv_build/`, `*.exe`, echte `*.conf`, `*.log`) gestaged sind.
