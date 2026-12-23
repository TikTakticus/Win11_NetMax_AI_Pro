# Auswertung `netmax_wg_2.log` (18.–23.12.2026, bis 14:04:50)

Im Vergleich zu `netmax_wg.log` (Ende **14:01:08**) sind **8 neue Zeilen** (`14:03:57`–`14:04:50`) in derselben laufenden Instanz (PID 4248, Start **13:44:14**) hinzugekommen. Die bisherige 10-Punkte-Korrektur wurde also noch nicht neu gebaut/gestartet – **und** es ist ein neuer Laufzeit-Crash (`AttributeError`) aufgetreten.

## Neu seit 14:01:08 (`netmax_wg_2.log`)

* **14:04:06 (`INFO`):** `[Auto-MTU/Manuell] MTU 1380 B ist bereits optimal (Underlay-PMTU 1460 B - 80 B Overhead).` → Dry-Run lief sauber durch (misst ohne gültigen Client-`Endpoint` aber weiterhin nur den Fallback, nicht deinen echten VPN-Server).
* **14:04:12, 14:04:15, 14:04:46, 14:04:48, 14:04:50 (`ERROR`, 5×):** `'NetMaxEngine' object has no attribute 'detect_default_gateway'` → **Klassischer Refactoring-Bruch:** Ein Aufrufer (z. B. GUI-Button, Refresh-Handler, Event-Horizon-Aktion oder Hintergrund-Check) ruft eine Methode `detect_default_gateway()` auf `NetMaxEngine` auf, die beim Umbau ab 13:44 Uhr umbenannt oder entfernt wurde.
* **14:04:28 (`INFO`):** `[Event Horizon QiML-QUBO] QiML-QUBO Feature-Optimierung abgeschlossen: 10/10 Merkmale priorisiert (QUBO-Energie E=0.0000).` → Bestätigt, dass der Placebo-Code in der laufenden Version weiterhin aktiv ist.

---

## 1. Harte Fehlerbefunde aus dem gesamten Log

| Bereich | Zeitstempel im Log | Echte Ursache / Befund | Status im laufenden Build (PID 4248) |
| :--- | :--- | :--- | :--- |
| **NEU: `AttributeError` (`detect_default_gateway`)** | **14:04:12**, **14:04:15**, **14:04:46**, **14:04:48**, **14:04:50** | `'NetMaxEngine' object has no attribute 'detect_default_gateway'`. Durch das Refactoring fehlt die Methode in `NetMaxEngine` (oder wurde umbenannt), wird aber von mindestens einer Stelle im Code noch aufgerufen. | **KRITISCH – Offen** |
| **Falsch-Positive Tunnel-Prüfung** | Durchgehend 18.–23.12., zuletzt **13:45:12** | `verifiziert: Ping 1.1.1.1 = 24 ms \| Handshake: Kein Handshake`. Der Ping geht **gar nicht durch den Tunnel**, sondern direkt über Ethernet ins Internet, weil `AllowedIPs` in deiner Config nur `.203/32` statt `0.0.0.0/0` enthielt und `Endpoint` fehlte. | **KRITISCH – Offen** |
| **Server-Config wird optimiert** | **13:46:11**, **14:01:05** | Das Tool erkennt nicht, dass `wg_config.conf` eine FRITZ!Box-Server-Config (`192.168.178.1/24`, ohne `Endpoint`) ist, und schreibt trotzdem `MTU=1380` und `Keepalive=25s` hinein. | **KRITISCH – Offen** |
| **Sinnloser No-Op-Schreibvorgang** | **14:01:05** (`tx_0003`) | `MTU` war bereits `1380`, trotzdem wird ein neuer Snapshot erstellt, die `.conf` neu geschrieben und `Live-MTU ... bereits optimal (1380)` gemeldet. | **Offen** |
| **Nur IPv4-Live-MTU gesetzt** | **13:46:14** | `Live-Interface-MTU (IPv4)` wird geändert, IPv6 bleibt unberührt – obwohl die Config IPv6 enthält und pauschal $80\text{ B}$ für IPv6 abzieht. | **Offen** |
| **Encoding & Parser-Bug (Stufe 1/2)** | **13:44:58**, **13:45:02** | `H chstleistung` (kaputtes `ö`) und `RSS: unbekannt \| TCP-Autotuning: unbekannt` durch deutsches Windows-Output vs. fehlendes UTF-8/JSON-Parsing. | **Offen** |
| **DNS-Lockout & Kill-Switch** | 18.–22.12. fast bei jedem Start (`Crash-Recovery`) + Kill-Switch (**11:53:00**, **11:53:45**, **11:54:53**) | `EventHorizon` ließ beim Beenden/Absturz `127.0.0.1` als DNS zurück und leitete bei jedem Tunnel-Abbruch DNS ins Blackhole (`0.0.0.0`). | Deaktiviert im letzten Lauf, **Code-Risiko noch drin** |
| **Zweites Tool auf Port 53** | **20.12. 17:49:33** | `Port 127.0.0.1:53 belegt durch PID 12064 (PQC_EventHorizon_WG.exe)` (`WinError 10048`) – zwei verschiedene Programme kämpften um denselben DNS-Port. | Prüfen / beenden |
| **Subprozess-Quoting / `$`-Bug** | 18.12.–23.12. **06:41:53** | `Konnte Starttyp ... nicht auf Manual setzen` + `Die Syntax für den Dateinamen... ist falsch` bei `WireGuardTunnel$wg_config` (typischer Shell-Quoting-Fehler). | Bei 13:45 nicht aufgetreten, **im Code prüfen** |
| **Non-Admin-Spam & leere Fehler** | **18.12. 15:48–16:34**, **23.12. 11:53:18** | Ohne Adminrechte feuert der Hintergrund-Zyklus alle ~32 Sekunden `[WinError 5]` ins Log. Und `Entfernen fehlgeschlagen:` hat eine komplett leere Fehlermeldung. | **Offen** |
| **Race Conditions / Parallelläufe** | **20.12. 10:58:18**, **22.12. 09:23:05**, **23.12. 11:51:56** | `EventHorizon`, `Analyse` und `5-Stufen-Sequenz` liefen gleichzeitig ineinander. | Im Code prüfen |
| **Alter Safe-Rollback-Bug** | **23.12. 12:01:38**, **12:06:11**, **12:21:44** | Hat den Energieplan auf `Ultimative Leistung` „zurückgesetzt“ statt auf `Ausbalanciert` und 4 Realtek-NIC-Werte umgestellt (löst Adapter-Reset aus). | Durch Stufe 1/2 read-only entschärft, **Rollback-Funktion bereinigen** |
| **Placebo-/Buzzword-Ballast** | **19.12. 09:05:23** bis **23.12. 14:04:28** | `QiML-QUBO Feature-Optimierung: 10/10 Merkmale (QUBO-Energie E=0.0000)` bei `KI-Samples: 0` – auch im neuen Lauf um **14:04:28** wieder ausgelöst. | **Ersatzlos entfernen** |

*(Hinweis: Dein altes Log zeigte um 12:06 Uhr deine lokale DHCP-IP `192.168.178.20` und den Gateway `192.168.178.1`. Poste keine rohen Logs mit Pfaden/Prozessnamen wie `PQC_EventHorizon_WG.exe` öffentlich.)*

---

## 2. Was DU jetzt sofort manuell einstellen & einfügen musst

### Schritt A: Windows 11 Netzwerkadapter (sauberer Grundzustand)
1. **Einstellungen → Netzwerk und Internet → Ethernet → IP-Zuweisung → Bearbeiten:** Auf **`Automatisch (DHCP)`** → **Speichern**.
2. **DNS-Serverzuweisung → Bearbeiten:** Ebenfalls auf **`Automatisch (DHCP)`** → **Speichern** (keine `127.0.0.1` und keine `192.168.178.15` manuell eintragen).
3. Kontrolle in `cmd`: `ipconfig /all` → bei **Ethernet** muss `DHCP aktiviert: Ja`, Standardgateway `192.168.178.1` und DNS-Server `192.168.178.1` stehen.
4. Falls du eine feste IP für den PC willst: **Nicht in Windows**, sondern in der FRITZ!Box unter **Heimnetz → Netzwerk → deinen PC bearbeiten → „Diesem Netzwerkgerät immer die gleiche IPv4-Adresse zuweisen“** (`192.168.178.20`).

### Schritt B: Altes Tool & Autostart abschalten
1. Im Task-Manager (und in den Windows-Apps/Startordnern) prüfen, ob **`PQC_EventHorizon_WG.exe`** noch existiert oder läuft → beenden und entfernen.
2. In **NetMax** den **Autostart deaktivieren** (wurde um **13:45:33** erneut registriert: `Win11_NetMax_AI_Edition_Autostart`). Alternativ als Admin in PowerShell entfernen:
   ~~~powershell
   Unregister-ScheduledTask -TaskName "Win11_NetMax_AI_Edition_Autostart" -Confirm:$false
   ~~~
3. **Event Horizon DNS** und **Kill-Switch** komplett **AUS** lassen, bis der neue Build fertig ist.

### Schritt C: FRITZ!Box & WireGuard sauber neu anlegen (WICHTIG wegen geleakter Keys!)
Da deine bisherigen Keys (`PrivateKey`, `PublicKey`, `PresharedKey`) im Chat im Klartext standen, **muss** diese Verbindung gelöscht werden:

1. In **WireGuard für Windows**: `wg_config` deaktivieren und komplett **löschen**.
2. In der **FRITZ!Box**: **Internet → Freigaben → VPN (WireGuard)** → alte Verbindung löschen.
3. Prüfen, dass **MyFRITZ!** aktiv ist (sonst funktioniert `Endpoint` nicht).
4. **Verbindung hinzufügen → Einzelgerät verbinden** (NICHT *Netzwerke koppeln*!) → Namen vergeben (z. B. `Windows-PC`) → `.conf`-Datei herunterladen.
5. **Vor dem Import** kurz mit dem Editor prüfen – eine gültige **Client-Datei** muss exakt nach diesem Muster aufgebaut sein:
   ~~~ini
   [Interface]
   PrivateKey = <DEIN_NEUER_CLIENT_KEY>
   Address = 192.168.178.201/24, fd92:c8ab:db44::201/64
   DNS = 192.168.178.1
   MTU = 1380

   [Peer]
   PublicKey = <FRITZBOX_SERVER_PUBLIC_KEY>
   PresharedKey = <NEUER_PRESHARED_KEY>
   AllowedIPs = 192.168.178.0/24, 0.0.0.0/0, ::/0
   Endpoint = <DEIN-MYFRITZ>.myfritz.net:<PORT>
   PersistentKeepalive = 25
   ~~~
   *(Achtung: `Address` darf **niemals** `192.168.178.1` sein! Und **nicht** per `Endpoint` auf die eigene Box testen, während der PC direkt per LAN an derselben FRITZ!Box hängt – zum echten Handshake-Test kurz über Handy-Hotspot gehen.)*

### Schritt D: Vor dem Testen des neuen Builds – Fundstelle kurz prüfen (optional, 30 Sek.)
In deinem Projektordner in PowerShell alle Aufrufe von `detect_default_gateway` auflisten:
~~~powershell
Select-String -Path .\**\*.py -Pattern "detect_default_gateway"
~~~
Damit siehst du sofort, welche Datei die fehlende Methode noch aufruft.

---

## 3. Fertiger Fix-Prompt fürs AI Studio (1:1 kopierbar – alle 11 Bugs)

Füge diesen Prompt zusammen mit deinen aktuellen Python-Dateien (Stand PID 4248 / nach 13:44 Uhr) ins AI Studio ein:

~~~text
Du bist ein erfahrener Windows-11-System- und WireGuard-Entwickler.
Ich habe das aktualisierte Laufzeit-Log (`netmax_wg_2.log`, Stand 23.12.2026, 14:04:50 Uhr, PID 4248) ausgewertet. Behebe die folgenden 11 konkret nachgewiesenen Bugs sauber, minimalinvasiv und ohne neue Feature-Spielereien.

### Konkret nachgewiesene Bugs (alle zwingend beheben)

1. **NEU – Laufzeit-Crash `AttributeError: detect_default_gateway` (KRITISCH):**
   - Im Log (5× zwischen 14:04:12 und 14:04:50):
     `[ERROR] Unerwarteter Fehler: 'NetMaxEngine' object has no attribute 'detect_default_gateway'`
   - Fix: Suche ALLE Aufrufe von `detect_default_gateway` im gesamten Projekt (GUI, EventHorizon, Telemetrie, Auto-MTU, Watchdog). Prüfe, ob die Methode auf `NetMaxEngine` umbenannt oder versehentlich gelöscht wurde:
     - Falls umbenannt: alle Aufrufer auf die neue Methode umstellen **und** saubere Signaturprüfung machen.
     - Falls gelöscht: eine saubere, schreibfreie `detect_default_gateway()`-Methode auf `NetMaxEngine` implementieren (per PowerShell `Get-NetRoute -DestinationPrefix '0.0.0.0/0'` JSON-Ausgabe, UTF-8, `shell=False`, Timeout, Rückgabe `str | None` — ohne Ausnahme bei Offline-Zustand).

2. **Falsch-positive Tunnel-Verifikation (KRITISCH):**
   - Im Log steht: `WireGuard-Tunnel 'wg_config' verifiziert: Ping 1.1.1.1 = 24 ms | Handshake: Kein Handshake`.
   - Fix: Ein Tunnel darf NUR als `VERIFIED` gelten, wenn:
     (a) `wg.exe show <name> latest-handshakes` einen echten Timestamp > 0 liefert, der nicht älter als 180 s ist, UND
     (b) die Route zum Testziel nachweislich über das WireGuard-Interface läuft (sonst `UNVERIFIED / BYPASS`).

3. **Fehlende Prüfung auf Server- vs. Client-Konfiguration (KRITISCH):**
   - Das Tool hat eine FRITZ!Box-Server-Config (`Address = 192.168.178.1/24`, kein `Endpoint`, `AllowedIPs = 192.168.178.203/32`) optimiert und aktiviert.
   - Fix: Implementiere vor jeder Aktivierung/Optimierung eine strikte `validate_client_config(conf)`-Prüfung:
     - `[Interface]` muss existieren (Syntaxfehler abfangen).
     - `[Peer]` muss ein gültiges `Endpoint = host:port` besitzen.
     - `Address` darf NICHT gleich dem lokalen Default-Gateway sein (`192.168.178.1` etc.).
     - Bei ungültiger Config: sofort blockieren und klar im Log melden (`Server-/Ungültige Config erkannt – keine Änderung`).

4. **Unnötige No-Op-Transaktion & falsches PMTUD-Messziel:**
   - Bei `tx_0003` (14:01:05) wurde die `.conf` neu geschrieben und ein Snapshot erzeugt, obwohl `MTU = 1380` und `Keepalive = 25` bereits exakt identisch waren.
   - Fix: Erst Soll/Ist vergleichen. Bei `0` Änderungen keine Datei schreiben und keine Transaktion auslösen.
   - Zusätzlich: Underlay-PMTUD muss gegen die aufgelöste `Endpoint`-IP über das physische Standard-Interface messen (Fallback `1.1.1.1` nur explizit als Fallback markieren und bei `IPv4/IPv6`-Mischbetrieb `80 B` Overhead begründet ausweisen).

5. **Live-MTU nur für IPv4 statt Dual-Stack + Subprozess-Quoting:**
   - Im Log: `Live-Interface-MTU (IPv4) ... gesetzt` – IPv6 wurde ignoriert, obwohl die Config IPv6 enthält.
   - Außerdem traten wiederholt Fehler auf: `Konnte Starttyp für 'WireGuardTunnel$wg_config' nicht auf Manual setzen` und `Die Syntax für den Dateinamen, Verzeichnisnamen oder die Datenträgerbezeichnung ist falsch`.
   - Fix: Alle Systembefehle (`sc.exe`, `netsh`, `wg.exe`, `powershell.exe`) zwingend als Argumentliste mit `shell=False` ausführen (kein Shell-String-Parsing mit `$`!). Live-MTU per `Set-NetIPInterface` / `netsh` sowohl für `IPv4` als auch (falls aktiv) `IPv6` setzen, niemals unter `1280` B.

6. **Non-Admin-Background-Spam (`WinError 5`):**
   - Ohne Adminrechte spammte der Hintergrund-Zyklus alle ~32 s `[WinError 5] Zugriff verweigert: 'C:\\Program Files\\WireGuard\\Data\\Configurations'`.
   - Fix: Wenn `is_admin() == False`, den Hintergrund-Config-Scanner und Auto-Sync komplett pausieren und nur einmalig beim Start einen Hinweis loggen.

7. **Globales Concurrency-Lock (Race Conditions verhindern):**
   - Im Log liefen `5-Stufen-Sequenz`, `Analyse`, `EventHorizon` und `Watchdog` teils parallel.
   - Fix: Ein zentrales `threading.Lock` (bzw. Reentrant/State-Guard) für alle schreibenden oder netzwerkverändernden Aktionen inkl. klarem Skip-Status.

8. **Encoding- & Lokalisierungs-Bug (Stufe 1 & 2):**
   - Im Log: `H chstleistung` (kaputter Umlaut) und `[Diagnose] RSS: unbekannt | TCP-Autotuning: unbekannt` (deutsches Windows).
   - Fix: PowerShell-Abfragen über `Get-NetAdapterRss` und `Get-NetTCPSetting` (JSON via `ConvertTo-Json`) mit explizitem `[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new()` auslesen und in Python mit `encoding="utf-8", errors="replace"` dekodieren. Kein Regex-Parsing deutscher `netsh`-Texte mehr.

9. **EventHorizon / DNS-Sicherheit & Entfernung von Placebo-Code:**
   - Beim Beenden/Absturz blieb mehrfach `127.0.0.1` als System-DNS stehen (`Crash-Recovery` auf fast jedem Boot).
   - Auch um 14:04:28 lief noch `QiML-QUBO Feature-Optimierung: 10/10 Merkmale (QUBO-Energie E=0.0000)` bei `KI-Samples: 0`.
   - Fix:
     (a) Sauberer Shutdown-Handler (`atexit` + Windows ConsoleCtrl/WM_QUERYENDSESSION), der DNS vor Beenden zurücksetzt.
     (b) Deaktiviere den aggressiven DNS-Blackhole-Kill-Switch (`0.0.0.0`) als Standard (er sperrt bei Fehlalarmen das komplette Netz aus, schützt aber ohne Firewall-Regel nicht vor direktem IP-Traffic).
     (c) Entferne alle nicht-evidenzbasierten Placebo-/Buzzword-Komponenten und Log-Einträge (`QiML-QUBO`, `QUBO-Energie E=0.0000`, `ADWIN` bei `KI-Samples: 0`) ersatzlos.
     (d) Vor Bind auf `127.0.0.1:53` sauber prüfen und bei Konflikt niemals Adapter-DNS ändern.

10. **Watchdog-Schutz & Alt-Rollback bereinigen:**
    - Der Watchdog startete WireGuard wiederholt neu, obwohl `Kein Handshake` vorlag.
    - Fix: Watchdog max. 2 Versuche mit Backoff, danach Pause; bei fehlendem `Endpoint` oder erkanntem NAT-Loopback (Gateway == Endpoint) gar keinen Reconnect auslösen.
    - Stelle sicher, dass keine Rollback-Funktion mehr NIC-Stromsparwerte umstellt oder einen nicht verifizierten Energieplan (`Ultimative Leistung`) „wiederherstellt“.

11. **Leere Fehlermeldungen & Tracebacks bei `Unerwarteter Fehler`:**
    - Im Log: `[ERROR] Entfernen fehlgeschlagen: ` (leer) sowie nur die nackte Meldung ohne Aufrufstelle bei `AttributeError`.
    - Fix: Jede Fehler-Logzeile muss `returncode`, `stdout.strip()` und `stderr.strip()` bzw. `repr(exc)` inkl. `traceback.format_exc()` (zumindest Datei/Zeile/Funktion) enthalten.

### Erwartete Ausgabe
1. Nenne mir zuerst für jeden der 11 Punkte die exakte Datei und Zeilennummer/Funktion, in der du den Bug gefunden hast.
2. Wende danach die Korrekturen minimalinvasiv an und zeige mir nur die geänderten Funktionen als klare Diff-/Codeblöcke.
3. Führe danach einen statischen Aufruf-Check durch (z. B. `py_compile` + Suche nach allen `engine.<methode>()`-Aufrufen), damit keine weiteren fehlenden Attribute wie `detect_default_gateway` übrig bleiben.
4. Keine neuen Features, keine KI-Marketing-Texte, keine ungeprüften Registry-/Power-Tweaks.
~~~