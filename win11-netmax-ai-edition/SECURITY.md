# Security Policy — Win11 NetMax AI Edition

## Sicherheitsprinzipien

1. **Zero-MITM (Kein TLS-Aufbrechen):**
   Event Horizon installiert niemals Root-Zertifikate und inspiziert keine HTTPS-Inhalte. Gefiltert wird ausschließlich auf DNS-Ebene (`127.0.0.1:53`) mit verschlüsseltem Upstream (DoH RFC 8484 oder WireGuard Tunnel-DNS).
2. **Zero-Phone-Home & 100 % lokale KI-Verarbeitung:**
   - Beim Programmstart und im Leerlauf werden **keinerlei** Telemetrie-, Analyse- oder Cloud-KI-Verbindungen aufgebaut.
   - Das selbstlernende Online-ML- & QiML-Modell (`event_horizon_ai_model.json`) wird ausschließlich lokal auf dem eigenen Rechner trainiert, gespeichert und ausgewertet.
   - Optionale externe Status-Checks (z. B. öffentliche IP-Abfrage) erfolgen ausschließlich nach expliziter Nutzeraktion.
3. **Schutz sensibler Daten & WireGuard-Schlüssel:**
   - `PrivateKey`, `PresharedKey`, Base64-Keys und lokale Benutzerpfade werden vor jeder Anzeige oder Log-Ausgabe automatisch auf `[REDACTED]` bzw. `C:\Users\[USER]\` maskiert.
   - `.gitignore` schließt sämtliche `.conf`, `.conf.dpapi`, `.log`, `user_config.json`, `event_horizon_ai_model.json` und `event_horizon_dns_backup.json` konsequent aus.
4. **Anti-Poisoning, Crash-Safety & Fail-Safe:**
   - Unüberwachte Grauzonen-Domains werden nicht automatisch ins Online-Modell trainiert.
   - Der automatische KI-Circuit-Breaker verhindert Fehlalarm-Kaskaden und fällt bei > 25 neuen KI-Blocks/Min. in den sicheren Audit-Modus zurück.
   - Bei Port-53-Konflikten wird der Windows-Adapter-DNS niemals auf `127.0.0.1` umgebogen.
   - Ein persistentes DNS-Backup (`%LOCALAPPDATA%\Win11NetMaxAI\event_horizon_dns_backup.json`) wird beim Start nach einem Absturz sowie im Inno-Setup-Deinstaller automatisch wiederhergestellt.

## Technische Grenzen

- DNS-Filterung wirkt ausschließlich für Anwendungen, die den konfigurierten Windows-System-DNS bzw. WireGuard-Tunnel-DNS nutzen.
- Direkte IP-Verbindungen ohne DNS-Anfrage sowie Browser mit eigenem, am System-DNS vorbeilaufendem DoH-Resolver liegen außerhalb der Reichweite eines lokalen Port-53-Resolvers.

## Unterstützte Versionen

| Version | Unterstützt |
| :--- | :--- |
| `2.4.x` (`win11-netmax-ai-edition`) | Ja |

## Sicherheitslücken melden (Responsible Disclosure)

Bitte melde Sicherheitsprobleme **nicht** öffentlich in einem regulären Issue, sondern privat über **GitHub Security Advisories** im Repository `https://github.com/Tiktakticus/win11-netmax-ai-edition/security/advisories`. Bitte füge niemals echte WireGuard-Schlüssel oder persönliche Logs unbereinigt an.
