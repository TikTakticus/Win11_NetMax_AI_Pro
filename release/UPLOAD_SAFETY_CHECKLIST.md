<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (c) 2026 Tiktakticus -->

# Upload-Sicherheits- & Anti-False-Positive-Checkliste

Vor jedem öffentlichen Release (GitHub, Winget, Scoop, Chocolatey, SourceForge, FossHub, Heise, MajorGeeks, Microsoft Store) bitte diese Punkte prüfen – oder automatisiert per `.\release\verify_release.ps1` testen:

---

## 1. Zero-False-Positive-Build-Regeln
- [x] **Kein UPX / kein Packer / keine Obfuskation:** `1_KLICK_BUILD_EXE.bat` und `.github/workflows/release.yml` erzwingen `--noupx`.
- [x] **Vollständige Windows PE-Metadaten:** `win11_suite/version_info.txt` wird per `--version-file` fest in die EXE eingebettet (`ProductName`, `CompanyName`, `FileDescription`, `FileVersion`, `LegalCopyright`).
- [x] **Kein stiller System-Eingriff beim Start:** App startet strikt im Lesemodus; Event Horizon DNS-Blackhole startet erst nach explizitem Klick.
- [x] **Keine Secrets oder echte Konfigurationsdaten im Repo:** Automatisch prüfbar über `netmax-pre-push-finalize.ps1`.

## 2. Integrität, SBOM & Supply-Chain (EU CRA)
- [x] `SHA256SUMS.txt` für alle veröffentlichten EXEs generiert (`win11_suite/generate_release_artifacts.py`).
- [x] Maschinenlesbare SBOMs (`sbom.cdx.json` + `sbom.spdx.json`) dem Release beigefügt.
- [x] GitHub Build Provenance Attestation (`actions/attest-build-provenance`) im Release-Workflow aktiviert.
- [x] Pflichtdokumente im Repo vorhanden: `LICENSE`, `SECURITY.md`, `THIRD_PARTY_NOTICES.md`, `legal/PRIVACY.md`, `legal/EULA_AND_DISCLAIMER_DE_EN.md`.

## 3. VirusTotal & Microsoft Defender / SmartScreen Freigabe
1. Lade die fertig gebaute EXE vor der Veröffentlichung bei **VirusTotal** hoch und prüfe das Ergebnis (Ziel: 0 echte Funde).
2. Falls eine brandneue, noch unsignierte PyInstaller-EXE initial eine SmartScreen- oder Defender-Heuristik-Meldung zeigt:
   - Reiche die Datei als Softwareentwickler direkt bei **Microsoft Security Intelligence (WDSI)** ein:  
     `https://www.microsoft.com/en-us/wdsi/filesubmission` -> *Software developer* -> *Incorrectly detected as malware/PUA* -> Link zum öffentlichen GitHub-Release & `SHA256SUMS.txt` beifügen.
   - Microsoft analysiert die Datei meist binnen 12–48 Stunden und fügt den Hash zur offiziellen Allowlist hinzu.

## 4. Kostenloses Open-Source Code-Signing (Empfohlen für SmartScreen-Reputation)
- **SignPath.io (kostenlos für offene Open-Source-Projekte):** Verbindet sich direkt mit GitHub Actions (`.github/workflows/release.yml`) und signiert reproduzierbare Builds automatisch mit einem vertrauenswürdigen Zertifikat.
- **Azure Trusted Signing:** Kostengünstige Microsoft-Lösung für Einzelentwickler/Unternehmen mit sofortiger SmartScreen-Reputation.

## 5. Automatisierte Vorab-Prüfung
```powershell
powershell -ExecutionPolicy Bypass -File .\release\verify_release.ps1 -DistDir .\win11_suite
```
