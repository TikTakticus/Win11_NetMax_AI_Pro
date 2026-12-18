# Win11 NetMax AI Edition // WireGuard & Self-Learning Event Horizon (v2.4.0)

[![Version](https://img.shields.io/badge/version-2.4.0-7c3aed.svg)](CHANGELOG.md)
[![Platform](https://img.shields.io/badge/platform-Windows%2011%20x64-0ea5e9.svg)](#quickstart)
[![License: MIT](https://img.shields.io/badge/license-MIT-16a34a.svg)](LICENSE)
[![Zero Telemetry](https://img.shields.io/badge/telemetry-ZERO%20(100%25%20local)-059669.svg)](SECURITY.md)
[![AI Engine](https://img.shields.io/badge/AI%20Core-100%25%20Python%20stdlib-2563eb.svg)](SCIENTIFIC_AUDIT.md)

**Win11 NetMax AI Edition** ist ein eigenständiges, vollständig vom klassischen `Win11 NetMax Pro` (v2.2/v2.3) isoliertes Open-Source-Repository für Windows 11. Es kombiniert die bewährte 5-Stufen-Netzwerk- & WireGuard-Steuerung mit der neu entwickelten, **100 % lokalen, selbstlernenden Event Horizon Online-ML & QiML DNS-Blackhole-Engine (`v2.4.0-ml`)** — komplett ohne Cloud-KI, ohne Telemetrie und ohne schwere ML-Abhängigkeiten (`stdlib-only`).

---

## Abgrenzung zur Classic-Edition (Windows-Parallelbetrieb-Isolation)

Die Classic-Edition (`Win11 NetMax Pro`) und die neue **Win11 NetMax AI Edition** nutzen strikt getrennte System- und Laufzeitkennungen, sodass Konfigurationen, Modelle, Installer und Autostart-Aufgaben einander **niemals überschreiben**:

| Komponente | Classic-Edition (`Win11 NetMax Pro`) | **AI Edition (`win11-netmax-ai-edition`)** |
| :--- | :--- | :--- |
| Benutzerdaten & Modell | `%LOCALAPPDATA%\Win11NetMaxPro` | `%LOCALAPPDATA%\Win11NetMaxAI` (Unix: `~/.win11_netmax_ai`) |
| Single-Instance Mutex | `Global\Win11NetMaxProWireGuardUnifiedMutex` | `Global\Win11NetMaxAiEditionUnifiedMutex` |
| Autostart-Task | `Win11_NetMax_WireGuard_Pro_Autostart` | `Win11_NetMax_AI_Edition_Autostart` |
| Firewall-Regel | `Win11NetMaxPro_WireGuard_Out_UDP` | `Win11NetMaxAI_WireGuard_Out_UDP` |
| Inno Setup `AppId` | `{8F94C8E2-4C6B-4C7A-9D1A-2B9E6D4F1102}` | `{B3D91F4A-7E2C-4A81-9F60-4C2E8A1D7B24}` |
| Installationsordner | `%ProgramFiles%\Win11NetMaxPro` | `%ProgramFiles%\Win11NetMaxAI` |
| EXE- & Setup-Dateien | `Win11_NetMax_WireGuard_Pro.exe` | `Win11_NetMax_AI_Pro.exe` / `Win11_NetMax_AI_v2.4.0_Portable_x64.exe` |

> **Physik-/OS-Grenze bei Parallelbetrieb:** Port 53 (UDP/TCP) auf `127.0.0.1` und aktive WireGuard-Dienste existieren windowsweit nur einmal. Beide Editionen können problemlos parallel installiert sein; es darf jedoch immer nur **eine** der beiden gleichzeitig Port 53 binden. Ein versehentlicher Doppelstart wird vom eingebauten **Port-53-Fail-Safe** automatisch abgefangen (`Pausiert (Port-Konflikt)` — Adapter-DNS bleibt dabei unangetastet).

---

## Architektur: Selbstlernende Event Horizon AI & QiML Engine (`v2.4.0-ml`)

Die gesamte Intelligenz läuft lokal auf der CPU in reinem Python (`stdlib-only`, `< 0.5 ms` im DNS-Hot-Path):

1. **10-dimensionaler Feature-Extraktor (`LocalAiDomainAnalyzer`):**
   Normierte Shannon-Entropie, maximale Label-Länge, Ziffernanteil, Vokal-Defizit, online gelernter Zeichen-Bigramm-Surprisal (`OnlineBigramLanguageModel`), Tracker-/Telemetrie-Lexikalik, Subdomain-Tiefe & Gesamtlänge (DNS-Tunneling), Typo-Squatting (Levenshtein) & Punycode (`xn--`), periodisches Beaconing (`BeaconingDetector`) sowie Record-Typ (`TXT`/`NULL`/`ANY`) + Burstiness.
2. **Online-SGD-Klassifikator + Quantum-Inspired Random-Fourier-Kernel-Embedding (QiML):**
   Kombiniert lineare Online-Logistik-Gewichte mit einer 16-dimensionalen trigonometrischen Random-Fourier-Abbildung $\phi(x) = \sqrt{2/D}\cos(\Omega x + b)$ für nicht-lineare Trenngrenzen.
3. **Direktes Lernen aus Nutzer-Feedback:**
   - **„Aus dem Schwarzen Loch retten (Whitelist)“** trainiert sofort gegen Fehlalarme (Label `0`) und aktualisiert das Bigramm-Sprachmodell.
   - **„Domain dauerhaft blockieren“** und enttarntes **CNAME-Cloaking** trainieren neue Bedrohungsmuster (Label `1`).
4. **Anti-Poisoning-Gate & Auto-Block-Circuit-Breaker:**
   - Unüberwachte Grauzonen-Domains (`0.22 < heuristic_score < 0.85`) werden **niemals** automatisch trainiert.
   - Mehr als 25 neue KI-Blocks innerhalb von 60 Sekunden öffnen automatisch für 5 Minuten den **Circuit-Breaker** (sicherer Audit-Modus; statische Blockliste bleibt aktiv).
5. **Asynchroner Quantum-Inspired QUBO-Feature-Optimierer (`QuboFeatureOptimizer`):**
   Löst per **Simulated Quantum Annealing (SQA / Path-Integral-Replikas)** im Hintergrund-Thread ein symmetrisches QUBO-Problem (Fisher-Trennschärfe vs. paarweise Merkmals-Redundanz) — ohne jemals Port 53 zu blockieren.
6. **ADWIN-Concept-Drift-Detektor:**
   Erkennt abrupte Verteilungsänderungen im DNS-Score-Strom und dämpft veraltete Kernel-Gewichte automatisch.
7. **Persistentes lokales Modell:**
   Speichert Gewichte, Welford-Statistiken, QUBO-Maske und Bigramme atomar in `%LOCALAPPDATA%\Win11NetMaxAI\event_horizon_ai_model.json`.

> **Wissenschaftliche Redlichkeit:** Alle QiML-Verfahren (Random-Fourier-Kernel-Embedding & Path-Integral-QUBO/SQA) laufen deterministisch auf klassischer CPU. Es handelt sich um etablierte mathematische Optimierungs- und Kernel-Methoden — keine Quantenhardware und keine Esoterik. Details & reale Benchmarks siehe [`SCIENTIFIC_AUDIT.md`](SCIENTIFIC_AUDIT.md).

---

## Übernommene Schutz- & Netzwerk-Kernfunktionen (v2.3+ gehärtet)

- **Port-53-Fail-Safe:** Erkennt belegende PID/Prozess/Dienst vor dem Bind, pausiert sauber ohne DNS-Mutation und dedupliziert Log-Einträge.
- **Kill-Switch-Grace-Period (`maintenance_lock`):** Verhindert Kill-Switch-Fehlalarme während 5-Stufen-Sequenz, Tunnel-Neustart, Optimizer-Lauf und Safe Rollback.
- **Globaler reentranter `OperationLock`:** Verhindert Race-Conditions zwischen Watchdog, Auto-Sync und 5-Stufen-Sequenz.
- **Drittanbieter-VPN-Isolation:** Schützt fremde unverwaltete VPN-Clients (z. B. `mbvpn`) vor automatischer Übernahme oder Beendigung.
- **Intelligenter Stufe-4-Gateway-Check:** Wechselt bei stummem ICMP (z. B. Full-Tunnel/Firewall) nach max. 5 Versuchen auf ARP/TCP-Fallback.
- **PMTUD-Anti-Abwärtsspirale & RFC-8200-Minimum:** Harte Untergrenze `>= 1280 B`, kein doppelter 80-B-Abzug bei aktivem Tunnel, vollständige CLIXML-Filterung.

---

## Quickstart

### 1. Selbsttest & Testsuite ausführen (ohne Adminrechte)
```powershell
python win11_suite/event_horizon_dns.py --selftest
python -W error -m unittest discover -s win11_suite/tests -v
```

### 2. Direktstart auf Windows 11 (empfohlen bei Python 3.11–3.15)
Doppelklick auf `win11_suite\Start_Direct_Admin.bat` (legt isoliertes `.venv_build` mit nur 4 Laufzeitpaketen an: `customtkinter`, `pystray`, `pillow`, `psutil`).

### 3. Standalone-EXE & Inno-Setup-Installer bauen
- **1-Klick-EXE:** `win11_suite\1_KLICK_BUILD_EXE.bat` -> erzeugt `Win11_NetMax_AI_Pro.exe` + `SHA256SUMS.txt` + CycloneDX/SPDX-SBOM.
- **Universal-Pipeline (Portable + Setup):** `build-exe\BUILD_EXE.bat` -> erzeugt `dist\Win11_NetMax_AI_v2.4.0_Portable_x64.exe` und (mit Inno Setup 6) `dist\Win11_NetMax_AI_v2.4.0_Setup_x64.exe`.

---

## Dokumentation, Sicherheitsgrenzen & Rechtliche Hinweise

- **Handbücher & Audit:** [`docs/MANUAL_DE.md`](docs/MANUAL_DE.md) · [`docs/MANUAL_EN.md`](docs/MANUAL_EN.md) · [`SCIENTIFIC_AUDIT.md`](SCIENTIFIC_AUDIT.md) · [`SECURITY.md`](SECURITY.md) · [`CHANGELOG.md`](CHANGELOG.md) · [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)
- **DNS-Ebene:** Event Horizon filtert Namensauflösung über den lokalen DNS-Resolver (`127.0.0.1:53`). Direkte Verbindungen zu hartkodierten IP-Adressen oder browser-interne DoH-Server, die den System-DNS umgehen, liegen technisch außerhalb von Port 53.
- **Lizenz:** MIT © 2026 Tiktakticus ([`LICENSE`](LICENSE)).
- **Markenhinweis:** „WireGuard“ ist eine eingetragene Marke von Jason A. Donenfeld. „Windows 11“ ist eine Marke der Microsoft Corporation. Unabhängiges, nicht-kommerzielles Open-Source-Projekt ohne Gewährleistung („AS IS“).
