# Changelog — Win11 NetMax AI Edition

Alle wesentlichen Änderungen an **Win11 NetMax AI Edition** (`win11-netmax-ai-edition`) werden in dieser Datei dokumentiert.

## [2.4.0] - 2026-12-18

### Neu (Eigenständige KI-Edition)
- **Event Horizon Self-Learning AI & QiML Engine (`v2.4.0-ml`, 100 % stdlib-only):**
  - 10-dimensionaler Feature-Extraktor inkl. online gelerntem Zeichen-Bigramm-Surprisal (`OnlineBigramLanguageModel`), DNS-Tunneling-Signalen (`TXT`/`NULL`/`ANY` & Subdomain-Tiefe), Typo-Squatting, Punycode, Beaconing und Burstiness.
  - Online-SGD-Klassifikator kombiniert mit 16-dimensionalem Quantum-Inspired Random-Fourier-Kernel-Embedding ($\phi(x) = \sqrt{2/D}\cos(\Omega x + b)$).
  - Direktes Online-Lernen aus Nutzer-Feedback („Retten (Whitelist)“ -> Label `0`, „Dauerhaft blockieren“ & CNAME-Cloaking -> Label `1`) mit striktem Anti-Poisoning-Gate für Grauzonen.
  - Asynchroner Quantum-Inspired QUBO-Feature-Optimierer (`QuboFeatureOptimizer`, Simulated Quantum Annealing mit Path-Integral-Replikas).
  - ADWIN-Concept-Drift-Detektor und automatischer KI-Circuit-Breaker (> 25 neue KI-Blocks/Min. -> 5 Min. Safe-Audit-Modus).
  - Persistente, atomare Modellspeicherung in `%LOCALAPPDATA%\Win11NetMaxAI\event_horizon_ai_model.json` inkl. CLI-Selbsttest (`--selftest`).
- **UI-Erweiterungen im Tab `Event Horizon DNS`:**
  - Neue KPI-Zeile für `SELBSTLERNENDE KI (SAMPLES / FEEDBACK)` (inkl. Circuit-Breaker-Warnstatus) und `QIML-QUBO / ADWIN-DRIFT`.
  - Neue Steuerbuttons `QUBO-Merkmale jetzt optimieren` (asynchron) und `KI-Modell zurücksetzen` (mit Bestätigungsdialog).
- **Vollständige Windows- & Repository-Isolation gegenüber `Win11 NetMax Pro`:**
  - Getrennte Kennungen (`%LOCALAPPDATA%\Win11NetMaxAI`, `Global\Win11NetMaxAiEditionUnifiedMutex`, `Win11_NetMax_AI_Edition_Autostart`, `Win11NetMaxAI_WireGuard_Out_UDP`, Inno-Setup-`AppId` `{B3D91F4A-7E2C-4A81-9F60-4C2E8A1D7B24}`, `Win11_NetMax_AI_Pro.exe`).
- **Qualitätssicherung & Wissenschaftlicher Prüfbericht:**
  - GitHub-Actions-CI-Workflow (`.github/workflows/ci.yml`), erweiterte Testsuite (`TestSelfLearningOnlineAiAndQiML` + Laufzeit-Isolationstests) und [`SCIENTIFIC_AUDIT.md`](SCIENTIFIC_AUDIT.md).

### Übernommene Stabilitäts- & Sicherheitshärtungen (v2.3-Basis)
- Event Horizon Port-53-Konflikterkennung mit PID-/Dienst-Diagnose, Fail-Safe `Pausiert (Port-Konflikt)` ohne DNS-Mutation und Log-Deduplizierung.
- Kill-Switch-Grace-Period (`maintenance_lock`) bei geplanten Netzwerk- & Tunnel-Operationen.
- Globaler reentranter `OperationLock` gegen Watchdog-/Auto-Sync-Race-Conditions sowie Isolation fremder Drittanbieter-VPNs (z. B. `mbvpn`).
- Intelligenter Stufe-4-Gateway-Check (ARP/TCP-Fallback nach max. 5 stummen ICMP-Versuchen).
- PMTUD-Anti-Abwärtsspirale mit hartem RFC-8200-Minimum `>= 1280 B` und vollständiger CLIXML-Log-Filterung.
