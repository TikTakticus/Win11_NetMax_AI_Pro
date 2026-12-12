# Sicherheitsrichtlinie (Security Policy)

## Projektstatus
**Win11 NetMax Pro // WireGuard Unified Edition** ist ein privates, unabhängiges, nicht-kommerzielles Open-Source-Hobby-Projekt unter der MIT-Lizenz (`Copyright (c) 2026 Tiktakticus`, Repository: `https://github.com/Tiktakticus/<REPO>`).

---

## Umgang mit Administratorrechten (UAC) & Systemänderungen
- Reine Diagnose- und Lese-Funktionen (Erststart-Scan, Adapter-Auslesen, Anleitung) funktionieren ohne Administratorrechte.
- Schreibende System- und Netzwerkfunktionen (Windows-Energiepläne, Netzwerkkarten-Stromsparparameter, Firewall-Allow-Regel, WireGuard-Dienststeuerung, Windows-Aufgabenplanung) erfordern Administratorrechte (UAC) und erfolgen auf eigene Gefahr.
- Alle Windows-Änderungen sind über den eingebauten **Safe Rollback** sowie die automatisch unter `%LOCALAPPDATA%\Win11NetMaxPro\backups` abgelegten Sicherungen nachvollziehbar und rückgängig machbar. Vor Änderungen wird eine Sicherung bestehender `.conf`-Dateien sowie ein Windows-Wiederherstellungspunkt empfohlen.
- Das Tool ist ausschließlich für eigene oder ausdrücklich autorisierte Systeme und Netzwerke bestimmt.

---

## Schutz von Schlüsseln & Logs (`sanitize_log_text`)
- WireGuard-Schlüssel (`PrivateKey`, `PresharedKey`, `PublicKey`) sowie Tokens/Passwörter werden niemals an Dritte übertragen und durch `sanitize_log_text` in Logs, Crash-Reports und beim Kopieren in die Zwischenablage automatisch durch `[REDACTED]` (bzw. `[REDACTED_KEY]` bei freistehenden 44-Zeichen-Base64-Keys) ersetzt. Zusätzlich werden lokale Benutzerpfade automatisch auf `C:\Users\[USER]\` anonymisiert.
- Beim App-Start und im Leerlauf erfolgen keinerlei automatische externe HTTPS-Abfragen (Zero-Phone-Home); die optionale öffentliche IP-Prüfung erfolgt ausschließlich auf explizite Nutzeraktion.
- **Wichtige Warnung für Issues & Pull Requests:** Poste **niemals** echte `*.conf`- oder `*.wg`-Dateien, unbereinigte `netmax_wg.log`-Logs, `user_config.json`-Dateien, reale öffentliche IP-Adressen, DynDNS-Hostnamen oder private Zugangsdaten in öffentlichen Issues, Kommentaren oder Pull Requests!
- Die `.gitignore` schließt `*.conf` (Ausnahme `!*.example.conf`), `*.conf.bak`, `*.wg` (Ausnahme `!*.example.wg`), `*.dpapi`, `*.conf.dpapi`, `*.key`, `*.pem`, `user_config.json`, `backups/`, `.env`, `build_log.txt`, `crash_log.txt`, `crash_startup.log` und `*.log` standardmäßig aus. Das Skript `netmax-pre-push-finalize.ps1` prüft zusätzlich Git-Index und Staging-Bereich und bricht bei Funden mit Exit-Code `1` ab.

---

## Sicherheitslücken verantwortungsvoll melden
Falls du eine Sicherheitslücke im Code (z. B. Befehlsinjektion, fehlerhafte Berechtigungsprüfung oder unbeabsichtigtes Logging sensibler Daten) entdeckst:

1. **Veröffentliche keine ausnutzbaren Details in öffentlichen Issues.**
2. Melde die Schwachstelle vertraulich über **GitHub Security Advisories** unter:
   `https://github.com/Tiktakticus/<REPO>/security/advisories/new`
3. Für allgemeine, nicht-kritische Härtungsvorschläge kannst du ein reguläres Issue unter `https://github.com/Tiktakticus/<REPO>/issues` eröffnen.
