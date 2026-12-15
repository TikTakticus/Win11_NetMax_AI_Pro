<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (c) 2026 Tiktakticus -->

# Mitwirken / Contributing

Vielen Dank für dein Interesse an **Win11 NetMax Pro // WireGuard Unified Edition** (`https://github.com/Tiktakticus/<REPO>`).

## Grundregeln für Beiträge
1. **Strikt lokal, defensiv & Zero-Phone-Home:** Keine Telemetrie, keine versteckten Netzwerkaufrufe beim App-Start, keine Root-Zertifikate (Zero-MITM).
2. **Kein UPX / keine Obfuskation:** Alle Build-Skripte bleiben transparent, reproduzierbar und rein ASCII (`.bat` / `.ps1` mit CRLF).
3. **Geheimnisschutz:** Niemals echte WireGuard-`.conf`-Dateien, Schlüssel (`PrivateKey`/`PresharedKey`), persönliche IPs oder Benutzerpfade committen.
4. **Tests vor jedem Pull Request ausführen:**
   ```bash
   python -W error -m unittest discover -s win11_suite/tests -p "test_*.py" -v
   npm run lint
   npm run build
   ```
5. **Lizenz:** Mit dem Einreichen eines Pull Requests erklärst du dich einverstanden, dass dein Beitrag unter der **MIT-Lizenz** (`LICENSE`) steht.
