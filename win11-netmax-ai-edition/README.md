# Win11_NetMax_WireGuard_Pro

Lokales Windows-11-Tool zum Prüfen und Anpassen von WireGuard-Client-Konfigurationen und MTU-Werten.

## Status
**In Überarbeitung** – aktuell kein fertiges EXE-Release. Vor einer neuen Veröffentlichung werden Fehlerbehebungen, die Client-Config-Prüfung und die Rollback-Funktion bereinigt.

## Zweck
An Anschlüssen mit DS-Lite/CGNAT bremst eine zu hohe MTU WireGuard-Verbindungen oft aus. Das Tool misst die Pfad-MTU, schlägt einen passenden Wert vor und legt vor Änderungen ein lokales Backup an.

## Geplante / vorhandene Funktionen
- Pfad-MTU-Messung per Don't-Fragment-Ping
- Anzeige von Latenz, Jitter und Paketverlust
- Lokale Backups vor Änderungen an WireGuard-Dateien
- Protokollierung in einer lokalen Log-Datei

## Änderungen am System
- Anpassung der MTU in der ausgewählten WireGuard-`.conf`-Datei und am WireGuard-Interface
- Optionale Firewall-Regel für ausgehenden WireGuard-UDP-Verkehr
- Für Live-Änderungen werden Administratorrechte benötigt.

## Lizenz
MIT
