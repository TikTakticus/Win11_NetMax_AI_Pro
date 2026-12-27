# Win11_NetMax_WireGuard_Pro

Lokales Windows-11-Tool zum Prüfen und Anpassen von WireGuard-Client-Konfigurationen und MTU-Werten.

## Status
**Fertige EXE. Fehlerbehebungen Laufen weiter. Leider griffen einige Elemte nicht richtig im System, die neuesten Fixes (*.exe) lade ich immer nach mit der Warnung " Benutzung auf eigene Gefahr "

## Zweck
An Anschlüssen mit DS-Lite/CGNAT bremst eine zu hohe MTU WireGuard-Verbindungen oft aus. Das Tool misst die Pfad-MTU, schlägt einen passenden Wert vor und legt vor Änderungen ein lokales Backup an.

## Vorhandene Funktionen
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
