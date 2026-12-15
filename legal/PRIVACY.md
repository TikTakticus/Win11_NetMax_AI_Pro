<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (c) 2026 Tiktakticus -->

# Datenschutzerklärung (DSGVO & TDDDG) / Privacy Policy (GDPR)

**Stand / Effective:** 2026  
**Projekt / Project:** Win11 NetMax Pro // WireGuard Unified Edition (inkl. Event Horizon AI DNS-Blackhole)  
**Verantwortlicher / Maintainer:** `[DEIN NAME / ANSCHRIFT / E-MAIL]` (siehe `legal/IMPRINT_TEMPLATE_DE.md`)

---

## 1. Null-Telemetrie-Garantie (Zero-Phone-Home) / Zero-Telemetry Guarantee
- **DE:** Diese Anwendung erhebt, speichert extern oder übermittelt **keinerlei** personenbezogene Daten, DNS-Verläufe, WireGuard-Schlüssel, Nutzungsstatistiken, Absturzberichte oder Gerätekennungen an den Entwickler oder an Dritte. Beim App-Start und im Leerlauf finden **keine automatischen ausgehenden Internetverbindungen** statt.
- **EN:** This application collects, stores externally, or transmits **zero** personal data, DNS histories, WireGuard keys, usage analytics, crash telemetry, or device identifiers to the developer or any third party. On startup and while idle, **no automatic outbound internet connections** are made.

---

## 2. 100 % Lokale Offline-KI (EU AI Act Transparenz) / 100% Local Offline AI
- **DE:** Die KI-gestützte Domain-Analyse in **Event Horizon AI DNS-Blackhole** (Shannon-Entropie, lexikalische Tracker-Erkennung, Beaconing-Analyse, Punycode-/Levenshtein-Typo-Squatting) läuft **vollständig lokal auf deiner CPU**. Es werden niemals Domain-Anfragen an Cloud-KIs oder externe APIs gesendet. Jeder KI-Treffer wird transparent als `[KI-BLOCK]` oder `[AUDIT]` ausgewiesen, auf Deutsch erklärt und kann jederzeit per 1-Klick überstimmt werden (*Human-in-the-Loop*).
- **EN:** All AI domain classification in **Event Horizon AI DNS-Blackhole** executes **100% locally on your CPU**. No queries are ever transmitted to cloud AI APIs. Every AI verdict is transparently labeled (`[KI-BLOCK]` / `[AUDIT]`), explained locally, and overridable with one click (*Human-in-the-Loop*).

---

## 3. Vollständige Liste aller möglichen ausgehenden Verbindungen / Complete Outbound Connection Matrix

Ausgehende Verbindungen erfolgen **ausschließlich** durch explizite Nutzeraktion:

| Funktion / Feature | Ziel / Destination | Auslöser / Trigger | Zweck & Datenschutz / Purpose |
| :--- | :--- | :--- | :--- |
| **Event Horizon Upstream (DoH)** | Vom Nutzer gewählt: `dns.quad9.net`, `dns.mullvad.net` oder `cloudflare-dns.com` (HTTPS Port 443) | Nur wenn Nutzer Event Horizon explizit startet | Verschlüsselte Auflösung erlaubter DNS-Anfragen (RFC 8484). Blockierte Domains verlassen das Gerät **nicht**. |
| **Event Horizon WireGuard-DNS** | Lokaler DNS-Server im aktiven WireGuard-Tunnel (z. B. Router-/VPN-IP) | Nur bei gewähltem Modus „WireGuard Tunnel-DNS“ | Zero-Leak DNS direkt über den eigenen VPN-Tunnel. |
| **Gateway-/Tunnel-Ping & PMTUD** | Lokales LAN-Gateway bzw. konfigurierter Ping-Zielhost (Standard `1.1.1.1`) | Klick auf Boot-Sequenz, Tunnel-Start oder PMTUD-Analyse | Reiner ICMP-Erreichbarkeits- & Pfad-MTU-Test. |
| **Externe IP-Prüfung (optional)** | `api.ipify.org` / `icanhazip.com` (HTTPS) | **Nur** auf expliziten Klick auf „Telemetrie / Externe IP prüfen“ oder nach 5-Stufen-Boot | Anzeige der aktuellen öffentlichen Exit-IP zur VPN-Prüfung (neutraler User-Agent). |

---

## 4. Lokale Datenspeicherung & Löschung / Local Storage & Deletion
Alle lokalen Konfigurations- und Sicherungsdateien verbleiben ausschließlich auf deinem Gerät unter `%LOCALAPPDATA%\Win11NetMaxPro\`:
- `user_config.json` (Dashboard-Schalter)
- `event_horizon_state.json` (gewählter Schutzmodus, benutzerdefinierte Whitelist/Blacklist)
- `event_horizon_dns_backup.json` (temporäre Sicherung der Original-Windows-DNS-Einstellungen für Crash-Recovery)
- `netmax_wireguard.log` (automatisch anonymisiertes Betriebsprotokoll; sensible Schlüssel und Benutzerpfade werden vor dem Schreiben maskiert)

Der Live-DNS-Feed im Tab **Event Horizon DNS** wird ausschließlich im flüchtigen Arbeitsspeicher (RAM-Ringpuffer, max. 250 Einträge) gehalten und beim Beenden verworfen. Alle lokalen Dateien lassen sich jederzeit vollständig entfernen, indem der Ordner `%LOCALAPPDATA%\Win11NetMaxPro\` gelöscht wird.

---

## 5. Rechte betroffener Personen (DSGVO Art. 15–21)
Da der Entwickler keinerlei personenbezogene Daten verarbeitet oder speichert, liegen dort keine personenbezogenen Datensätze vor. Bei Fragen zum Datenschutz erreichst du den Maintainer über die im Impressum bzw. in `SECURITY.md` hinterlegte Kontaktadresse.
