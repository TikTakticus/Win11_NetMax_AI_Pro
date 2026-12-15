# Sicherheitsrichtlinie / Security Policy (EU-CRA Ready)

## Projektstatus & Unterstützte Versionen
**Win11 NetMax Pro // WireGuard Unified Edition** ist ein privates, unabhängiges, nicht-kommerzielles Open-Source-Projekt unter der MIT-Lizenz (`Copyright (c) 2026 Tiktakticus`, Repository: `https://github.com/Tiktakticus/<REPO>`).

| Version | Sicherheits-Updates | Status |
| :--- | :---: | :--- |
| **2.2.x** (inkl. Event Horizon AI DNS-Blackhole) | ✅ Aktiv | Aktuelle Hauptversion |
| **< 2.2.0** | ❌ Eingestellt | Bitte auf v2.2.0 aktualisieren |

---

## Sicherheitsarchitektur (Defense-in-Depth)
- **Prinzip der geringsten Rechte:** Der Start erfolgt lesend (`asInvoker`, Zero-Phone-Home; Event Horizon DNS startet standardmäßig **AUS**). Schreibende System-, WireGuard- und Port-53-Aktionen erfordern explizite Benutzeraktion & UAC-Administratorrechte.
- **Zero-MITM & Crash-Safe DNS-Recovery:** Event Horizon installiert niemals Root-Zertifikate und bricht keinen HTTPS-Verkehr auf. Vor jedem DNS-Umschalten wird ein persistentes JSON-Backup (`%LOCALAPPDATA%\Win11NetMaxPro\event_horizon_dns_backup.json`) angelegt und beim Start, beim Beenden, per **Safe Rollback** sowie bei Deinstallation automatisch wiederhergestellt.
- **Automatische Log- & Clipboard-Anonymisierung (`sanitize_log_text`):** WireGuard-Schlüssel (`PrivateKey`, `PresharedKey`, `PublicKey`, freistehende 44-Zeichen-Base64-Keys) sowie lokale Benutzerpfade werden in Logs, Crash-Reports und der Zwischenablage automatisch durch `[REDACTED]` bzw. `C:\Users\[USER]\` ersetzt.
- **Kein UPX & Reproduzierbare Integrität:** Offizielle Releases werden strikt ohne UPX/Obfuskation erstellt und mit `SHA256SUMS.txt` sowie CycloneDX- (`sbom.cdx.json`) und SPDX-SBOM (`sbom.spdx.json`) ausgeliefert.

---

## Integrität & SHA-256-Prüfung (Windows PowerShell)
Prüfe jede heruntergeladene EXE vor dem ersten Start:

```powershell
Get-FileHash .\Win11_NetMax_WireGuard_Pro.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

Die ausgegebene SHA-256-Prüfsumme muss zeichengenau mit dem Eintrag in `SHA256SUMS.txt` übereinstimmen.

---

## Sicherheitslücken verantwortungsvoll melden (Responsible Disclosure)
Falls du eine Schwachstelle entdeckst (z. B. Befehlsinjektion, DNS-Parser-Fehler, fehlerhafte Berechtigungsprüfung oder unbeabsichtigtes Logging sensibler Daten):

1. **Veröffentliche keine ausnutzbaren Details in öffentlichen GitHub-Issues.**
2. Melde die Schwachstelle vertraulich über **GitHub Security Advisories**:  
   `https://github.com/Tiktakticus/<REPO>/security/advisories/new`
3. **Warnung für reguläre Bug-Reports:** Teile niemals echte `*.conf`-Dateien, unbereinigte Logs, private IP-Adressen oder DynDNS-Hostnamen in öffentlichen Issues. Nutze vor dem Teilen immer die integrierte Schaltfläche **„Log kopieren“** oder `tools/github-clean/CLEAN_FOR_GITHUB.bat`.
