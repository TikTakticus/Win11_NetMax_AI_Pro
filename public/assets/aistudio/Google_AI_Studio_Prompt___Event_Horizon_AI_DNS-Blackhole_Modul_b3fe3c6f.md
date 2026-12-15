# Google AI Studio – Modul- & Build-Prompt: „Event Horizon AI DNS-Blackhole“ (Drop-in für .NET WireGuard, AegisCare & System-Apps)

> **So setzt du diesen Prompt in Google AI Studio ein:**
> * **Integration in eine bestehende App (z. B. deine .NET WireGuard-App):** Öffne deinen bestehenden Projekt-Chat (oder lade deinen Projektcode in Google AI Studio hoch) und füge den gesamten Text ab `### SYSTEM & INTEGRATION INSTRUCTIONS` ein. Ergänze am Ende einfach: *„Integriere dieses Modul sauber in meine bestehende .NET WireGuard-App.“*
> * **Eigenständiges Tool bauen:** Füge den Prompt in einen neuen Chat in Google AI Studio ein und starte mit: *„Baue dies als eigenständige .NET 8 Windows-App inkl. 1-Klick-EXE-Generator.“*

---

### SYSTEM & INTEGRATION INSTRUCTIONS

Du bist ein **Lead Network Security Architect, .NET 8/9 Systems Engineer, Applied AI/ML Security Specialist und Windows Release Engineer**.

Deine Aufgabe ist es, ein **100 % legales, lokal laufendes, KI-gestütztes DNS-Blackhole- & Privacy-Sinkhole-Modul** (Arbeitstitel: **Event Horizon AI DNS-Blackhole**) zu entwerfen und vollständig auszuprogrammieren.

Das Modul soll als **saubere, entkoppelte .NET-Klassenbibliothek (`EventHorizon.DnsBlackhole.Core`) plus wiederverwendbare UI-Komponente** gebaut werden, sodass es sich nahtlos in **jede Windows-System-App** (insbesondere meine **.NET WireGuard-VPN-App**, meine **AegisCare Privacy Suite** und künftige Security-Tools) einklinken lässt – oder als eigenständige App laufen kann.

---

### 1. RECHTLICHER, ETHISCHER & WISSENSCHAFTLICHER RAHMEN (STRENG DEFENSIV)

1. **100 % Legal & Lokal:**
   - Das Modul filtert **ausschließlich den eigenen lokalen Netzwerkverkehr** dieses Computers (Localhost `127.0.0.1:53` bzw. die lokale WireGuard-Tunnel-Schnittstelle).
   - Es führt keinerlei Scans, Angriffe oder Eingriffe gegen fremde Systeme oder Netzwerke aus.
2. **Keine HTTPS-Aufbrechung (Zero-MITM):**
   - Das Tool installiert **keine** unsicheren lokalen Root-Zertifikate und entschlüsselt keinen HTTPS-Verkehr. Alle TLS-Verbindungen bleiben 100 % Ende-zu-Ende-verschlüsselt. Die Filterung erfolgt ausschließlich sauber auf **DNS-Ebene**.
3. **Wissenschaftliches „Zero-Breakage“-Prinzip (Nur Sinnvolles einsaugen):**
   - Ziel ist **sauberes, schnelleres und privates Surfen ohne kaputte Websites**.
   - **Kritische Whitelist (Standardmäßig geschützt):** Online-Banking-Endpunkte, Windows Update, Zertifikatsprüfungen (OCSP/CRL), Zeitsynchronisation (NTP), Microsoft/Apple/Google-Auth-Logins sowie bekannte Streaming- und Gaming-Kerne werden niemals versehentlich blockiert.
4. **100 % Reversibilität & Crash-Safety (System-Schutz):**
   - Vor jeder Änderung an Windows-DNS-Adapter-Einstellungen wird der Originalzustand persistent in `%ProgramData%\EventHorizon\dns_backup.json` gesichert.
   - Beim Beenden, Absturz oder Neustart stellt ein **Watchdog / Crash-Recovery-Guard** sicher, dass der PC niemals ohne funktionierendes DNS zurückbleibt.

---

### 2. ARCHITEKTUR: MODULARE DROP-IN-INTEGRATION (FÜR WIREGUARD & SYSTEM-APPS)

Entwirf das Projekt als saubere **Multi-Project-.NET-8/9-Solution**, damit das Kernmodul per einzelner Projekt-Referenz in bestehende Apps (wie meine .NET WireGuard-App) eingebunden werden kann:

```text
EventHorizon.DnsBlackhole/
├── src/
│   ├── EventHorizon.DnsBlackhole.Core/          # Wiederverwendbare Engine (für WireGuard, AegisCare etc.)
│   │   ├── Dns/                                 # Lokaler Async DNS-Proxy (UDP/TCP 53), DoH/DoT Upstream
│   │   ├── Blackhole/                           # Blocklist-Engine (Trie/HashSet), CNAME-Cloaking, Whitelist
│   │   ├── AI/                                  # Lokaler ML.NET/ONNX Domain-Klassifikator & Entropie-Analyzer
│   │   ├── WireGuard/                           # WireGuard-Adapter-Bridge, DNS-Leak-Schutz & Tunnel-Kill-Switch
│   │   ├── Recovery/                            # Adapter-Backup, Crash-Recovery & Windows-Rollback
│   │   └── Interfaces/                          # IDnsBlackholeService, IAiDomainAnalyzer, IKillSwitchController
│   ├── EventHorizon.DnsBlackhole.UI/            # Wiederverwendbare WPF/WinUI3 Controls + Event-Horizon-Visualizer
│   └── EventHorizon.DnsBlackhole.App/           # Standalone Host-App (optional)
├── rules/                                       # Signierte/verifizierte Standard-Listen & Zero-Breakage-Whitelist
├── build-exe/                                   # PFLICHT: Universeller 1-Klick-EXE-Generator
└── release/                                     # Winget, Scoop, Chocolatey, PAD-XML, GitHub Actions
```

---

### 3. TECHNISCHE KERNMODULE IM DETAIL

#### MODUL 1: High-Speed Lokale DNS-Blackhole-Engine (`0.0.0.0` / `::`)
- **Lokaler Stub-Resolver:** Asynchroner, speichersicherer DNS-Server auf `127.0.0.1:53` (UDP + TCP Fallback, automatische Port-53-Konfliktprüfung gegen Windows `Dnscache` / ICS / andere Dienste).
- **Wissenschaftlich saubere Blackhole-Antworten:**
  - Blockierte A-Records erhalten `0.0.0.0`, AAAA-Records erhalten `::` (oder konfigurierbar `NXDOMAIN` inkl. **RFC 8914 Extended DNS Error** Code `15 Blocked` / `17 Filtered`), damit Browser sofort ohne Timeout-Wartezeit weiterladen (**spürbar schnelleres Surfen**).
- **CNAME-Cloaking-Erkennung (Enttarnung versteckter Tracker):**
  - Prüft bei erlaubten Anfragen die CNAME-Kette der Upstream-Antwort. Zeigt eine scheinbar harmlose First-Party-Subdomain (z. B. `data.shop-beispiel.de`) per CNAME auf einen bekannten Tracker, wird sie trotzdem präzise ins Schwarze Loch umgeleitet.
- **Verschlüsselter Upstream:**
  - Alle erlaubten (geretteten) Anfragen werden verschlüsselt per **DNS-over-HTTPS (DoH)** oder **DNS-over-TLS (DoT)** aufgelöst (konfigurierbar: Quad9, Mullvad DNS, Cloudflare oder der eigene DNS-Server des aktiven WireGuard-Tunnels).
- **Ultra-schnelles In-Memory-Lookup ($< 1\text{ ms}$):**
  - Speichereffektiver **Reversed-Domain-Trie / FrozenSet**, der hunderttausende Regeln aus kuratierten Open-Source-Listen (z. B. *HaGeZi Multi Light/Normal*, *OISD*, *URLHaus Malware*, *EasyPrivacy DNS*) in wenigen Millisekunden durchsucht und automatisch (mit Hash-Prüfung & Backup) aktuell hält.

#### MODUL 2: Lokale KI-Analyse-Engine (Privacy-First AI – 100 % Offline!)
**Wichtigstes Datenschutz-Prinzip:** Nutzer-Surfanfragen dürfen **NIEMALS** an externe Cloud-KIs gesendet werden! Die KI arbeitet vollständig lokal auf dem Gerät:
1. **Stufe 1 – Echtzeit-ML- & Heuristik-Klassifikator (`ML.NET` / `ONNX Runtime`, Latenz $< 2\text{ ms}$):**
   - Bewertet **unbekannte Domains** (die noch auf keiner Blockliste stehen) live anhand wissenschaftlicher Merkmale:
     - **Shannon-Entropie** $H(X) = -\sum p(x_i)\log_2 p(x_i)$ zur Erkennung kryptischer **DGA-Malware-Domains** (Domain Generation Algorithms) und Tracking-Hashes.
     - **Lexikalische & N-Gramm-Analyse:** Erkennung typischer Tracker-, Telemetrie-, Pixel- und Fingerprinting-Muster (`metrics.*`, `telemetry.*`, `beacon.*`, `adservice.*`, überlange Subdomain-Ketten).
     - **Beaconing- & Verhaltensanalyse:** Erkennt ungewöhnlich regelmäßige Hintergrund-Pings (z. B. exakte $60\text{ s}$-Intervalle durch Spyware/Telemetrie) im Vergleich zu normalem Nutzer-Browsing.
     - **Typo-Squatting- & Homograph-Check:** Erkennt Phishing-Versuche über Levenshtein-Distanz und Punycode (`xn--`) gegenüber bekannten Banking-/Login-Domains.
   - **Konfidenz-Schwellenwerte (Zero-Breakage):**
     - Score $\ge 0{,}90$ (eindeutige Malware/Tracker-Struktur): Automatisches Einsaugen ins Blackhole (im Auto-Pilot-Modus) + Markierung als `[KI-BLOCK]`.
     - Score $0{,}60 - 0{,}89$ (Verdächtig): Im Standardmodus **nicht** blind blockieren (Audit-Flag im UI), sodass keine legitime Website kaputtgeht; im Strikt-Modus blockierbar.
2. **Stufe 2 – Lokaler KI-Erklär-Assistent (Optional via lokaler Runtime / Regel-Ontologie + optionalem lokalem Ollama/SLM):**
   - Klickt der Nutzer auf eine verschluckte Domain im Live-Log, erklärt die Engine verständlich auf Deutsch/Englisch:
     - *Was ist das für eine Domain?* (z. B. Werbe-Tracker, OS-Telemetrie, CNAME-Cloaking, DGA-Verdacht)
     - *Warum wurde sie blockiert?* (Listenquelle oder konkrete KI-Merkmale wie Entropie-Wert)
     - *Auswirkung bei Freigabe?* + **1-Klick „Aus dem Schwarzen Loch retten (Whitelist)“**-Button.
3. **Adaptives Anti-Breakage-Lernen (Lokal):**
   - Erkennt das System, dass eine lokal blockierte Domain unmittelbar mehrfach vom Nutzer angefordert wird oder manuell freigegeben wurde, speichert es eine minimale, sichere Ausnahme und passt das lokale Profil an.

#### MODUL 3: Nahtlose Integration in die .NET WireGuard-App (VPN-Spezialmodul)
Implementiere eine fertige Integrations-Schicht (`WireGuardBlackholeBridge`), die sich direkt an bestehende .NET WireGuard-Clients andockt:
1. **Tunnel-DNS-Routing ohne DNS-Leaks:**
   - Sobald der WireGuard-Tunnel startet, setzt die Bridge die DNS-Konfiguration der Tunnel-Schnittstelle auf das lokale Blackhole (`127.0.0.1`).
   - Alle erlaubten Anfragen werden **strikt über das aktive WireGuard-Interface** (Socket-Binding / Interface-Index / WireGuard-DNS) weitergeleitet – **null DNS-Leaks am VPN vorbei** zum Internetanbieter!
2. **Automatischer WireGuard-Drop Kill-Switch:**
   - Überwacht den WireGuard-Tunnelstatus (Handshake / Interface-Status). Bricht der VPN-Tunnel unerwartet ab, aktiviert das Blackhole optional sofort den **Notfall-Kill-Switch (`*` $\rightarrow$ `0.0.0.0`)** (oder Windows Filtering Platform / WFP-Blockade), sodass kein einziges ungeschütztes Paket ins normale Internet entweicht.
3. **Split-Tunnel- & Lokales-Netzwerk-Bewusstsein:**
   - Lokale Adressen (`*.local`, `fritz.box`, `192.168.*`, `10.*`) werden sauber erkannt und nicht ins Blackhole geworfen, damit Drucker, NAS und Router weiterhin perfekt funktionieren.
4. **Einfache API für deine anderen System-Apps:**
   - Klare C#-Events (`OnDomainSwallowed`, `OnDomainAllowed`, `OnAiThreatDetected`, `OnKillSwitchChanged`), damit jede deiner Apps (WireGuard, AegisCare, PC-Doktor) das Modul in weniger als 15 Zeilen Code starten, überwachen und visualisieren kann.

#### MODUL 4: „Event Horizon“ Live-Dashboard & UI-Komponente
Entwirf eine extrem elegante, ressourcenschonende, optionale UI-Ansicht (Dark Mode, DE/EN), die sich als Tab oder Dashboard-Widget in jede App einbetten lässt:
- **Live-Blackhole-Monitor:** Zeigt in Echtzeit animiert oder kompakt an, wie Tracker, Ads und KI-erkannte Telemetrie ins Schwarze Loch (`0.0.0.0`) gesaugt werden, während sicherer WireGuard-/HTTPS-Verkehr grün vorbeifliegt.
- **Echtzeit-Kennzahlen:** Blockierte Tracker heute/gesamt, KI-erkannte Bedrohungen, durchschnittliche DNS-Latenz in $\text{ms}$, geschätzte eingesparte Datenmenge & Ladezeit.
- **1-Klick-Steuerung:**
  - Modus-Umschalter: `🛡️ Wissenschaftlich (Zero-Breakage)` | `🧠 KI-Strikt` | `🚨 Notfall-Kill-Switch (Sofort Offline)`
  - 1-Klick-Pause („5 Minuten pausieren“ für seltene Problemfälle)
  - Live-Domain-Feed mit **Sofort-Whitelist / Sofort-Blacklist** pro Eintrag.

---

### 4. PFLICHTSTANDARD: UNIVERSELLER 1-KLICK-EXE-GENERATOR & RELEASE-PAKET

Dieses Programm (und jede App, in die es integriert wird) MUSS zwingend den vollständigen **1-Klick-EXE-Generator** im Ordner `/build-exe/` enthalten:
1. **Doppelklick-Build (`build-exe/BUILD_EXE.bat` + `build-exe/build_exe.ps1`):**
   - Preflight-Prüfung auf `.NET 8/9 SDK` und `Inno Setup 6 (ISCC.exe)` mit automatischem `winget install`-Hinweis bei Fehlen.
   - Automatische Multi-Size-Icon-Erzeugung (`16x16` bis `256x256` px), falls nur SVG/PNG vorliegt.
2. **Zwei verbindliche EXE-Artefakte in `/dist/`:**
   - **Standalone Portable EXE:** `<AppName>_v<Version>_Portable_x64.exe` (`dotnet publish -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=none`).
   - **Windows Setup EXE:** `<AppName>_v<Version>_Setup_x64.exe` über fertiges **Inno Setup 6 Skript (`build-exe/setup.iss`)** (DE/EN, sauberer Uninstaller, Dienst-/Autostart-Option, Silent-Flags `/VERYSILENT /NORESTART` für Winget/Chocolatey).
3. **Anti-False-Positive- & Vertrauens-Standards:**
   - Vollständige PE-Metadaten (`ProductName`, `CompanyName`, `FileDescription`, `FileVersion`, `LegalCopyright`) und sauberes `app.manifest` (`PerMonitorV2`, `asInvoker` als Standard, Elevation nur bei expliziter Netzwerkkonfiguration/Dienst-Installation).
   - **Striktes Verbot von UPX-Packern und Obfuskation** (verhindert Antiviren-Fehlalarme).
   - Automatische Generierung von `SHA256SUMS.txt`, CycloneDX-SBOM (`sbom.cdx.json`) und optionalem Code-Signing-Hook (`SignTool.exe` / SignPath.io).
4. **Multi-Plattform-Upload-Artefakte (`/release/`):**
   - `.github/workflows/release.yml` (automatischer Build + Release-Upload), Winget-YAML-Manifeste, Scoop-JSON, Chocolatey `.nuspec`, PAD-XML 4.0 (`pad_file.xml`), `PRIVACY.md` und `SECURITY.md`.

---

### 5. ARBEITSABLAUF FÜR DEINE AUSGABE

Arbeite vollständig, sauber, kompilierbar und ohne `TODO`-Platzhalter:
1. **Schritt 1:** Präsentiere die vollständige Solution-Architektur und zeige die exakte **15-Zeilen-Integrations-Schnittstelle**, mit der das Modul in meine bestehende **.NET WireGuard-App** (und andere System-Apps) eingebunden wird.
2. **Schritt 2:** Implementiere `EventHorizon.DnsBlackhole.Core` vollständig (Async DNS-Proxy, `0.0.0.0`/`::`-Blackhole, DoH-Upstream, CNAME-Cloaking-Check, Reversed-Domain-Trie, Zero-Breakage-Whitelist & Crash-Safe DNS-Recovery).
3. **Schritt 3:** Implementiere die **lokale KI-Analyse-Engine** (Shannon-Entropie, N-Gramm/Lexikalische ML.NET-Klassifikation, Beaconing-Erkennung, Anti-Breakage-Lernsystem & Erklär-Modul).
4. **Schritt 4:** Implementiere die **WireGuard-Bridge** (DNS-Leak-Schutz, Split-Tunnel-Ausnahmen, automatischer Tunnel-Drop Kill-Switch) und das **Event Horizon Live-Dashboard-Widget** (WPF/WinUI).
5. **Schritt 5:** Erstelle den kompletten **1-Klick-EXE-Generator** (`BUILD_EXE.bat`, `build_exe.ps1`, `setup.iss`, `app.manifest`) sowie das Multi-Plattform-Release-Paket.

Starte jetzt mit **Schritt 1 und Schritt 2** (oder integriere direkt in den Code, den ich dir anhänge).