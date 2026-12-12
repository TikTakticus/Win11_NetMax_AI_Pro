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
- WireGuard-Schlüssel (`PrivateKey`, `PresharedKey`, `PublicKey`) werden niemals an Dritte übertragen und durch `sanitize_log_text` im Logger automatisch maskiert (sowohl Schlüssel-Wert-Direktiven als auch freistehende 44-Zeichen-Base64-Keys).
- **Wichtige Warnung für Issues & Pull Requests:** Poste **niemals** echte `*.conf`- oder `*.wg`-Dateien, unbereinigte `netmax_wg.log`-Logs, `user_config.json`-Dateien, reale öffentliche IP-Adressen, DynDNS-Hostnamen oder private Zugangsdaten in öffentlichen Issues, Kommentaren oder Pull Requests!
- Die `.gitignore` schließt `*.conf` (Ausnahme `!*.example.conf`), `*.wg` (Ausnahme `!*.example.wg`), `*.conf.dpapi`, `*.key`, `*.pem`, `user_config.json`, `backups/`, `.env` und `*.log` standardmäßig aus. Prüfe vor jedem `git push` trotzdem deinen Arbeitsbaum mit `git status`.

---

## Sicherheitslücken verantwortungsvoll melden
Falls du eine Sicherheitslücke im Code (z. B. Befehlsinjektion, fehlerhafte Berechtigungsprüfung oder unbeabsichtigtes Logging sensibler Daten) entdeckst:

1. **Veröffentliche keine ausnutzbaren Details in öffentlichen Issues.**
2. Melde die Schwachstelle vertraulich über **GitHub Security Advisories** unter:
   `https://github.com/Tiktakticus/<REPO>/security/advisories/new`
3. Für allgemeine, nicht-kritische Härtungsvorschläge kannst du ein reguläres Issue unter `https://github.com/Tiktakticus/<REPO>/issues` eröffnen.
