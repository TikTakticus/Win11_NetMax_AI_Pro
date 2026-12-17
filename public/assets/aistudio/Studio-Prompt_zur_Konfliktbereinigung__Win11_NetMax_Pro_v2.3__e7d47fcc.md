# Studio-Prompt: Behebung von Dienst- & Routing-Konflikten in WIN11 NETMAX PRO // WIREGUARD UNIFIED EDITION

## Kontext & Problemanalyse (aus `netmax_wg.log`)
Im Live-Betrieb auf Windows 11 (Realtek PCIe GbE, FRITZ!Box 6591 Cable, Gateway `192.168.178.1`) treten folgende reproduzierbare Konflikte zwischen Systemdiensten, Drittanbieter-VPNs und internen NetMax-Modulen auf:

1. **Event Horizon DNS-Blackhole (`127.0.0.1:53`) → `[WinError 10013]`**
   - Der Bind auf `127.0.0.1:53` schlägt mit `WinError 10013` fehl (Port bereits durch anderen Prozess/Dienst belegt oder durch Windows-Firewall/ICS/Hyper-V/DNS-Client blockiert).
   - Zusätzlich triggert der Kill-Switch bei Tunnel-Neustarts oder kurzzeitigen Drops sofort ein DNS-Blackhole (`0.0.0.0`), was auch den eigenen Gateway-Check und Reconnects behindert.

2. **Tunnel-Ping-Pong & fehlende Dienste (`mbvpn`, `mbvpn 1`, `wg_config`, `wg_config_3_`)**
   - Parallel existierende Tunnel-Profile (insbesondere Drittanbieter-`.conf.dpapi` wie `mbvpn` / `mbvpn 1`) werden vom Auto-Sync aufgegriffen, obwohl der zugehörige Windows-Dienst `WireGuardTunnel$mbvpn` teils nicht existiert (`ObjectNotFound`).
   - Der Konflikt-Schutz beendet laufende Tunnel im Hintergrund, während gleichzeitig Watchdog oder Benutzer den jeweils anderen Tunnel starten (Race-Condition zwischen `Auto-Sync`, `Watchdog`, `5-Stufen-Sequenz` und `Optimizer`).

3. **Selbstblockade beim Gateway-Stabilitätstest (`192.168.178.1`)**
   - Nach `Safe Rollback`, aktivem Kill-Switch oder während ein Full-Tunnel (`0.0.0.0/0`) aktiv ist, schlägt `ICMP 192.168.178.1` 30 Sekunden lang fehl.
   - Die 5-Stufen-Sequenz und der Watchdog brechen dadurch Stufe 5 komplett ab, obwohl Internet/LAN grundsätzlich vorhanden sein könnten (oder der eigene Kill-Switch/Tunnel das lokale Gateway wegfiltert).

4. **Rekursive PMTUD-Abwärtsspirale**
   - Der `PMTUD`-Scanner misst `1.1.1.1` *durch den bereits aktiven WireGuard-Tunnel* und zieht erneut `80 B` Overhead ab. Ergebnis: Die MTU schrumpft bei jedem Lauf weiter (`1380 -> 1325 -> 1317 -> 1237 -> 1200`).
   - Wenn `ICMP-DF` blockiert ist, wird blind `1360 B` gesetzt und die Live-MTU ständig hin- und hergeschrieben.

---

## Konkrete Entwicklungsaufgaben (Pflicht-Anforderungen)

### 1. Event Horizon DNS: Port-53-Konflikterkennung & sicheres Lifecycle-Management
- **Vor dem Socket-Bind auf `127.0.0.1:53`:** Prüfen, welcher Prozess/Dienst Port 53 (UDP/TCP) aktuell belegt (z. B. via `Get-NetUDPEndpoint -LocalPort 53` / `netstat -ano`).
- Klare, einmalige Log-Meldung mit PID & Prozessname ausgeben statt unkontrolliertem Error-Spam.
- **Fail-Safe:** Wenn Port 53 blockiert ist (`WinError 10013` / `10048`), DNS-Einstellungen des Adapters **nicht** auf `127.0.0.1` umleiten und Event Horizon sauber im Status `Pausiert (Port-Konflikt)` belassen.
- **Kill-Switch-Grace-Period:** Bei geplantem Tunnel-Neustart, 5-Stufen-Sequenz, Optimizer-Lauf oder `Safe Rollback` den Kill-Switch automatisch für den Zeitraum der Operation (`maintenance_lock`) stummschalten, damit keine Falsch-Alarme (`[KILL-SWITCH] abgebrochen!`) ausgelöst werden.

### 2. Zentraler Mutex & saubere Trennung von WireGuard-Profilen
- **Ein einziger globaler Operations-Lock (`threading.RLock` / State-Machine)** für: `5-Stufen-Sequenz`, `Watchdog-Reconnect`, `Optimizer`, `Auto-Sync` und `Safe Rollback`. Wenn ein Vorgang läuft, darf der Watchdog nicht parallel dazwischenfunken.
- **Profil-Whitelist / Ignorier-Liste:** Im Auto-Sync nur Profile automatisch übernehmen, die explizit in NetMax verwaltet oder vom Nutzer freigegeben sind. Fremd-VPN-Dienste (z. B. `mbvpn*`, wenn als extern erkannt) **nicht** automatisch töten oder umschreiben, sondern nur eine Warnung im Log/UI anzeigen.
- **Dienst-Existenz-Prüfung vor `Get-Service`:** Vor jedem `Start-Service` / `Restart-Service` prüfen, ob `WireGuardTunnel$<name>` existiert und ob die `.conf` bzw. `.conf.dpapi` vorhanden ist. Falls nicht → sauberer Abbruch mit Hinweis statt PowerShell-CLIXML-Fehler.

### 3. Intelligenter Gateway-Check (Stufe 4)
- Vor dem ICMP-Ping auf das Standard-Gateway (`192.168.178.1`):
  1. Prüfen, ob ein aktiver VPN-Tunnel mit `AllowedIPs = 0.0.0.0/0` oder ein aktiver Kill-Switch lokale Pings blockiert.
  2. Falls `Ethernet` im Zustand `Up` ist und eine gültige IPv4-Adresse besitzt, nach maximal 5 erfolglosen ICMP-Versuchen (statt 30s!) auf einen **Fallback-Check** umschalten (z. B. ARP-Eintrag für `192.168.178.1` oder TCP-Connect auf Port 80/443 des Routers / `1.1.1.1`).
- Verhindert, dass ein laufender Tunnel oder ein temporär stummes ICMP den gesamten Watchdog lahmlegt.

### 4. PMTUD-Scanner gegen Abwärtsspirale absichern
- **Untergrenze & Tunnel-Erkennung:** Wenn gerade ein WireGuard-Tunnel aktiv ist, darf die gemessene Pfad-MTU **nicht** blind als physische WAN-MTU interpretiert und erneut um `80 B` reduziert werden.
- Entweder:
  - Vor der Messung den Nutzer informieren / Messung über das physische Interface (`Ethernet`) binden, **oder**
  - Eine harte Sicherheits-Untergrenze (Floor) für IPv4/IPv6-WireGuard erzwingen: **Minimum `1280 B`** (RFC-Minimum für IPv6), Default-Empfehlung für Kabel/DS-Lite **`1360–1380 B`**.
- **Anti-Spam für PowerShell:** Bei `Enable-NetAdapterRss` und `Get-Service` den Output sauber ohne CLIXML-Progress-Streams (`$ProgressPreference = 'SilentlyContinue'`) ausführen.

---

## Akzeptanzkriterien (Definition of Done)
- [ ] Keine `WinError 10013`-Fehler-Schleifen mehr im Log; belegter Port 53 wird sauber mit Prozessname gemeldet.
- [ ] Keine Race-Conditions mehr zwischen `Watchdog`, `Auto-Sync` und `5-Stufen-Sequenz`.
- [ ] `mbvpn` (Drittanbieter) und `wg_config` (FRITZ!Box) schaukeln sich nicht mehr gegenseitig ab.
- [ ] `PMTUD` senkt die MTU nicht mehr iterativ unter `1280 B`.
- [ ] Keine rohen `#< CLIXML`-Blöcke mehr in `netmax_wg.log`.