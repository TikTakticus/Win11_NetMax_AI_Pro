<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (c) 2026 Tiktakticus -->

# GitHub Repository Metadaten & Release-Notes (v2.2.0)

Repository: `https://github.com/Tiktakticus/<REPO>`

---

## GitHub „About“ (max. 350 Zeichen, sofort kopierbar)

**Deutsch:**
> 100 % lokale, telemetriefreie Windows-11-Suite (MIT) fuer maximale Netzwerkstabilitaet, Official WireGuard Service Sync (gruenes Tray-Symbol + Live-MTU-Sync), Wissenschaftlichen PMTUD-VPN-Optimizer, Safe Rollback und das integrierte Event Horizon AI DNS-Blackhole (Zero-MITM, CNAME-Cloaking-Schutz, DoH & Crash-Safe DNS-Recovery).

**English:**
> 100% local, zero-telemetry Windows 11 network & WireGuard suite (MIT): Official WireGuard Service Sync (green tray icon + live MTU sync), Scientific binary-search PMTUD Optimizer, Safe Rollback, and integrated Event Horizon local AI DNS-Blackhole (Zero-MITM, CNAME-cloaking defense, encrypted DoH & crash-safe DNS recovery).

---

## Empfohlene GitHub Topics (14 Tags)
`windows-11`, `wireguard`, `vpn`, `pmtud`, `mtu-optimizer`, `dns-blackhole`, `local-ai`, `doh`, `privacy`, `zero-telemetry`, `adblocker`, `cname-cloaking`, `customtkinter`, `open-source`

---

## Kopierfertige GitHub Release-Notes (`v2.2.0`)

### Highlights in v2.2.0
- **Neu: Event Horizon AI DNS-Blackhole (Tab 3):** 100 % lokaler UDP/TCP-DNS-Filter (`127.0.0.1:53`, Zero-MITM, Zero-Phone-Home) mit High-Speed-Domain-Trie, Zero-Breakage-Whitelist (Banking, OCSP, NTP, Windows Update, `fritz.box`/LAN), CNAME-Cloaking-Schutz, DoH-Upstreams (`9.9.9.9` Quad9 / Mullvad / `1.1.1.1` Cloudflare) & WireGuard Tunnel-DNS, lokaler Offline-KI (DGA-Entropie, Beaconing, Typo-Squatting, deutscher Erklärer & 1-Klick-Whitelist-Rettung), optionalem Auto-Kill-Switch bei VPN-Abbruch und Crash-Safe Windows-DNS-Backup.
- **Wissenschaftlicher VPN-Optimizer (Tab 2):** Echte binäre Path-MTU-Messung (PMTUD), 60 B / 80 B Overhead-Berechnung, Score (0–100), strikt `[REDACTED]` Vorschau und automatisches `.conf.bak`-Backup.
- **Official WireGuard Service Sync & 4-Tab-UI:** DPI-sichere 4-Tab-Oberfläche (`1240×820`) mit großer farbcodierter Live-Konsole rechts, nahtloser Übernahme laufender `.conf.dpapi`-Profile (grünes Tray-Symbol bleibt aktiv) und automatischem Live-MTU-Sync.
- **Supply-Chain & Anti-False-Positive-Standard:** Kompiliert mit `--noupx` und vollständigen PE-Metadaten, ausgeliefert mit `SHA256SUMS.txt`, CycloneDX-1.5-SBOM (`sbom.cdx.json`), SPDX-2.3-SBOM (`sbom.spdx.json`) und GitHub Build Provenance Attestation.

### SHA-256 Integritätsprüfung (PowerShell)
```powershell
Get-FileHash .\Win11_NetMax_WireGuard_Pro.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```
