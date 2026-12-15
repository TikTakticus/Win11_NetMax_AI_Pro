<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (c) 2026 Tiktakticus -->

# Endbenutzer-Lizenzvereinbarung (EULA) & Haftungsausschluss / End-User License & Disclaimer

> **Hinweis / Notice:** Diese Vorlage dokumentiert die rechtlichen Rahmenbedingungen dieses privaten Open-Source-Projekts. Bei kommerzieller Weitergabe oder geschäftlicher Nutzung sollte der Text vorab juristisch geprüft werden.

---

## Deutsch (DE)

### 1. Geltungsbereich & Lizenz
**Win11 NetMax Pro // WireGuard Unified Edition (inkl. Event Horizon AI DNS-Blackhole)** wird als freies Open-Source-Projekt unter der **MIT-Lizenz** (siehe `LICENSE` im Projekt-Stammverzeichnis) bereitgestellt. Durch Herunterladen, Kompilieren oder Ausführen der Software akzeptierst du die Bedingungen der MIT-Lizenz sowie die folgenden Sicherheitshinweise.

### 2. Ausschließlich defensiver, lokaler & legaler Einsatz (§ 202a–c StGB)
- Diese Software dient **ausschließlich** zur Optimierung, Absicherung und lokalen DNS-Privatsphäre auf **eigenen Windows-11-Geräten**, für die du die ausdrückliche Nutzungs- und Administrationsberechtigung besitzt.
- Das Modul **Event Horizon AI DNS-Blackhole** filtert ausschließlich lokalen DNS-Verkehr (`127.0.0.1:53` bzw. die lokale WireGuard®-Schnittstelle) auf ausdrückliche Aktivierung des Nutzers.
- Die Software führt **keinerlei** Angriffe, Scans, Umgehungen von Zugangssicherungen oder Manipulationen an fremden Netzwerken, Servern oder Drittgeräten durch.

### 3. Zero-MITM & Transport-Integrität
- Die Software installiert **keinerlei** lokale Root-Zertifikate und bricht keinen HTTPS-/TLS-Verkehr auf. Alle verschlüsselten Verbindungen bleiben Ende-zu-Ende-verschlüsselt.

### 4. Kein Ersatz für vollständige Sicherheitssoftware & Haftungsausschluss („AS IS“)
- Die Software und ihre lokale Offline-KI-Heuristik sind **kein Ersatz** für eine vollständige Endpoint-Security-Lösung, Antivirensoftware, Systemupdates oder eine Hardware-Firewall.
- Es besteht **keine Gewähr** für eine 100 %-ige Erkennung sämtlicher Werbung, Tracker, Phishing-Seiten oder Schadsoftware und keine Gewähr für die dauerhafte Erreichbarkeit einzelner Websites bei strengen Filterregeln.
- Vor Änderungen an Windows-Netzwerk- oder DNS-Adapter-Einstellungen legt die Software lokale Backups an (`%LOCALAPPDATA%\Win11NetMaxPro\`) und bietet **Safe Rollback** sowie ein automatisches Crash-Recovery. Dennoch erfolgt die Nutzung auf eigene Gefahr; eine Haftung für Datenverlust, Systemausfälle oder Folgeschäden wird im Rahmen der MIT-Lizenz ausgeschlossen, soweit gesetzlich zulässig.

### 5. Markenrechtlicher Hinweis
*WireGuard®* ist eine eingetragene Marke von Jason A. Donenfeld. *Windows®* und *Microsoft®* sind Marken der Microsoft Corporation. Dieses Projekt ist ein unabhängiges, inoffizielles Open-Source-Community-Projekt und steht in keiner geschäftlichen Verbindung zu den genannten Rechteinhabern.

---

## English (EN)

### 1. Scope & License
**Win11 NetMax Pro // WireGuard Unified Edition (including Event Horizon AI DNS-Blackhole)** is provided as free open-source software under the **MIT License** (see root `LICENSE`). By downloading, building, or running this software, you agree to the MIT License and the disclaimers below.

### 2. Strictly Defensive, Local & Authorized Use (CFAA / German StGB § 202a–c)
- This software is designed **exclusively** for optimizing, hardening, and filtering local DNS privacy on **your own Windows 11 machines** where you hold explicit administrative authorization.
- **Event Horizon AI DNS-Blackhole** operates strictly on local DNS traffic (`127.0.0.1:53` / local WireGuard® tunnel interface) only when explicitly started by the user.
- It performs **no** external network scanning, exploitation, credential harvesting, or unauthorized access to third-party systems.

### 3. Zero-MITM & Transport Integrity
- This software installs **no** local Root CA certificates and never decrypts or intercepts HTTPS/TLS traffic. End-to-end TLS encryption remains intact.

### 4. Disclaimer of Warranty ("AS IS")
- This software and its local offline heuristic AI module are **not a replacement** for full endpoint protection, antivirus software, OS security updates, or a network firewall.
- No guarantee is made for 100% detection of all trackers, phishing domains, or malware.
- Local backups (`%LOCALAPPDATA%\Win11NetMaxPro\`), Safe Rollback, and crash-recovery guards are provided to prevent DNS lockout. Nevertheless, the software is provided **"AS IS"**, without warranty of any kind, to the maximum extent permitted by applicable law.

### 5. Trademark Notice
*WireGuard®* is a registered trademark of Jason A. Donenfeld. *Windows®* and *Microsoft®* are trademarks of Microsoft Corporation. This is an independent, unofficial open-source project.
