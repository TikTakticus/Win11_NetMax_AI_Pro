# GitHub Komplett-Paket zum 1:1 Einfügen (`chrisbinda99-a11y` / `TikTakticus`)

Alles in Reihenfolge von oben nach unten. Einfach Link anklicken, alten Text mit `Strg + A` → `Entf` löschen, Block einfügen, speichern. Auf dem Profil mit trockenem `TikTakticus`-Charakter – in den einzelnen Repos strikt sachlich, ohne KI-Marketing und ohne Altlasten.

---

## 1. Profil-Bio ändern (1 Minute)

**Direktlink:** https://github.com/settings/profile

Feld **Bio** komplett ersetzen durch *(129 Zeichen – passt unter GitHubs 160-Zeichen-Limit)*:

~~~text
TikTakticus | Lokale Tools für Windows 11 & Android. Erst messen, dann ändern, immer mit Backup. Ohne Telemetrie und Cloud-Zwang.
~~~

Unten auf **Update profile** klicken.

---

## 2. Profil-README ersetzen (1 Minute)

**Direktlink:** https://github.com/chrisbinda99-a11y/chrisbinda99-a11y  
Dort auf `README.md` klicken → rechts oben auf das **Stift-Symbol** → `Strg + A` → `Entf` → einfügen:

~~~markdown
# TikTakticus

Lokale Open-Source-Tools für Windows 11 und Android – ohne Cloud-Konto, ohne Telemetrie und ohne „Bitte akzeptieren Sie vorher 400 Werbepartner“.

**Die Taktik:** Erst schauen, dann anfassen, immer mit Backup. Spart Nerven, unnötige Router-Neustarts und Ratespiele bei der Fehlersuche.

## Aktuelle Projekte
- **Win11_NetMax_WireGuard_Pro** *(Python)* – Prüft und setzt WireGuard-Profile und MTU-Werte unter Windows. *(In Überarbeitung – gerade beim Großreinemachen)*
- **AegisHorizon-Ultimate-System-Network-Suite** *(.NET / TypeScript)* – Datenschutz-Einstellungen und Systemdiagnose lokal unter Windows. *(In Überarbeitung)*
- **NetMax-Pro-Android** *(Kotlin)* – Android-App für WireGuard-Diagnose und -Profile.
- **BT-Sanitizer-Pro** *(TypeScript)* – Findet und räumt alte Bluetooth-Geräteleichen unter Windows auf (mit Dry-Run und Backup).
- **HausmeisterKompass-Pro** *(TypeScript)* – Offline-Nachschlagewerk für Hausmeister (Fachliches, Deeskalation, Arbeitszeit).

## Spielregeln
- Nutzung auf eigene Verantwortung.
- Wo *In Überarbeitung* dransteht, gibt es bewusst noch kein fertiges Release – lieber erst im eigenen Alltag stabil kriegen.
- Fehlerberichte, Pull Requests und trockene Kritik sind willkommen.

Lizenz: MIT (sofern im jeweiligen Repo nicht anders angegeben).
~~~

*(Falls du ein Projekt unten auf Privat stellst, lösche hier einfach die passende `- **...**`-Zeile.)*  
Oben rechts auf **Commit changes...** → im Fenster nochmal **Commit changes** klicken.

---

## 3. Doppelte & alte Repos auf Privat stellen (2 Minuten)

In jedem dieser Links ganz nach unten zu **Danger Zone** scrollen → **Change repository visibility** → **Change to private**:

* **Alte/parallele NetMax-Version:**  
  https://github.com/chrisbinda99-a11y/Win11-Netmax-AI-Edition/settings
* **Doppelte Aegis-Version** *(falls du `AegisHorizon` behältst)*:  
  https://github.com/chrisbinda99-a11y/AegisCare-Suite/settings
* **Browser-Baustelle `Aether`** *(falls nicht aktiv genutzt)*:  
  https://github.com/chrisbinda99-a11y/Aether/settings

Alle übrigen Repos in der Übersicht kurz durchscrollen und alles Unfertige genauso auf **Private** stellen:  
https://github.com/chrisbinda99-a11y?tab=repositories

---

## 4. Angepinnte Kacheln neu setzen (1 Minute)

**Direktlink:** https://github.com/chrisbinda99-a11y  
Rechts über den Kacheln auf **Customize your pins** klicken:

* **Anhaken:** `Win11_NetMax_WireGuard_Pro`, `AegisHorizon-Ultimate-System-Network-Suite`, `NetMax-Pro-Android`, `BT-Sanitizer-Pro` *(und optional `HausmeisterKompass-Pro`)*.
* **Abwählen:** `Aether`, `AegisCare-Suite`, `Win11-Netmax-AI-Edition`.
* Auf **Save pins** klicken.

---

## 5. Alle öffentlichen Repos bereinigen (About, Topics & README)

Hier bewusst **ohne** Witze – bei Tools mit Admin-Rechten zählt reine Nachvollziehbarkeit. Bei jedem Repo zwei Handgriffe:
1. Rechts bei **About** aufs **Zahnrad** → `Description` + `Topics` ersetzen → **Save changes**.
2. `README.md` öffnen → **Stift-Symbol** → `Strg + A` → `Entf` → Block einfügen → **Commit changes...**.

---

### Repo 1: `Win11_NetMax_WireGuard_Pro`
**Link:** https://github.com/chrisbinda99-a11y/Win11_NetMax_WireGuard_Pro

**About (Description):**
~~~text
Windows-Tool zur Diagnose und MTU-Anpassung von WireGuard-Profilen (in Überarbeitung).
~~~

**Topics:**
~~~text
windows wireguard python mtu
~~~

**README.md:**
~~~markdown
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
~~~

---

### Repo 2: `AegisHorizon-Ultimate-System-Network-Suite`
**Link:** https://github.com/chrisbinda99-a11y/AegisHorizon-Ultimate-System-Network-Suite

**About (Description):**
~~~text
Lokales Windows-Tool für Datenschutz-Einstellungen und Systemdiagnose (in Überarbeitung).
~~~

**Topics:**
~~~text
windows dotnet typescript privacy
~~~

**README.md:**
~~~markdown
# AegisHorizon-Ultimate-System-Network-Suite

Lokales Desktop-Tool für Windows 10/11 (x64) zum Prüfen und Anpassen von System-, Datenschutz- und Netzwerkeinstellungen ohne Cloud-Zwang und ohne Telemetrie.

## Status
**In Überarbeitung.** Vor Einsatz auf Produktivsystemen bitte Änderungen prüfen und nur nach eigenem Backup anwenden.

## Funktionen (Überblick)
- Lokale Übersicht und Anpassung ausgewählter Windows-Datenschutz-Einstellungen
- System- und Netzwerkdiagnose
- Sicherung vor Änderungen (Rollback)

## Voraussetzungen
- Windows 10/11 (x64)
- Administratorrechte für systemnahe Einstellungen

## Hinweis
Nutzung auf eigene Verantwortung. Fehlerberichte bitte über GitHub Issues melden.

## Lizenz
MIT
~~~

---

### Repo 3: `NetMax-Pro-Android`
**Link:** https://github.com/chrisbinda99-a11y/NetMax-Pro-Android

**About (Description):**
~~~text
Android-App zur Diagnose und Verwaltung von WireGuard-Profilen.
~~~

**Topics:**
~~~text
android kotlin wireguard vpn
~~~

**README.md:**
~~~markdown
# NetMax-Pro-Android

Android-Begleitapp (Kotlin) für WireGuard-Profile und einfache Netzwerkdiagnose – lokal und ohne Telemetrie.

## Status
In Entwicklung. Nutzung auf eigene Verantwortung.

## Funktionen (Überblick)
- Diagnose-Ansicht für aktive Netzwerk- und VPN-Verbindungen
- Verwaltung von WireGuard-Einstellungen

## Hinweise
Keine Cloud-Konten, keine Tracking-Dienste.

## Lizenz
MIT
~~~

---

### Repo 4: `BT-Sanitizer-Pro`
**Link:** https://github.com/chrisbinda99-a11y/BT-Sanitizer-Pro

**About (Description):**
~~~text
Windows-Tool zum Prüfen und Entfernen alter Bluetooth-Geräteeinträge (mit Backup).
~~~

**Topics:**
~~~text
windows bluetooth typescript diagnostics
~~~

**README.md:**
~~~markdown
# BT-Sanitizer-Pro

Windows-Tool zur Diagnose von Bluetooth-Problemen und zum Entfernen veralteter Bluetooth-Geräteeinträge.

## Funktionen (Überblick)
- Erkennung alter / nicht mehr verbundener Bluetooth-Einträge (Ghost-Geräte)
- Dry-Run-Modus (erst prüfen, dann ändern)
- Automatisches Backup vor Änderungen
- Lokal, ohne Telemetrie

## Änderungen am System
Greift je nach gewählter Aktion auf Windows-Bluetooth-Geräteeinträge, ComDB-Ports und zugehörige Einstellungen zu. Für Eingriffe werden Administratorrechte benötigt.

## Hinweis
Nutzung auf eigene Verantwortung. Vor Änderungen zuerst im Dry-Run testen.

## Lizenz
MIT
~~~

---

### Repo 5: `HausmeisterKompass-Pro`
**Link:** https://github.com/chrisbinda99-a11y/HausmeisterKompass-Pro

**About (Description):**
~~~text
Offline-Assistent für Hausmeister (Nachschlagewerk, Deeskalation, Arbeitszeit).
~~~

**Topics:**
~~~text
typescript offline pwa utility
~~~

**README.md:**
~~~markdown
# HausmeisterKompass-Pro

Offline-fähiges Nachschlage-, Lern- und Arbeitszeit-Tool für Hausmeister in Wohnanlagen.

## Funktionen (Überblick)
- Fach- und Rechts-Nachschlagewerk
- Deeskalations- und Praxis-Hilfen
- Arbeitszeit-Übersicht
- Offline nutzbar, ohne Cloud-Zwang

## Hinweis
Alle rechtlichen Hinweise dienen nur zur Orientierung und ersetzen keine Rechtsberatung.

## Lizenz
MIT
~~~

---

### Repo 6: `Aether` *(nur falls es öffentlich bleibt – sonst oben auf Privat)*
**Link:** https://github.com/chrisbinda99-a11y/Aether

**About (Description):**
~~~text
Lokales Tool für Browser-Datenschutz-Einstellungen (in Überarbeitung).
~~~

**Topics:**
~~~text
browser privacy html
~~~

**README.md:**
~~~markdown
# Aether

Lokales Tool zur Prüfung und Verwaltung von Browser-Datenschutz-Einstellungen.

## Status
**In Überarbeitung.**

## Lizenz
MIT
~~~

---

## 6. Optional: AI-Studio-Prompt (falls du später den echten Code-Stand in eine Repo-README holen willst)

Falls du für eines der Repos später den exakten Startbefehl und die echte Dateiliste ergänzen willst, lade die Repo-Dateien ins AI Studio und füge das hier ein:

~~~text
Schreibe eine nüchterne, kurze README.md (maximal 30 Zeilen, Deutsch) ausschließlich auf Basis der echten Dateien in diesem Projekt.
Regeln:
- Keine Emojis, keine Badges, keine Witze.
- Verbotene Wörter: KI/AI, wissenschaftlich, Ultimate, Pro-Marketing, Event Horizon, Quantum, QUBO, BSI, EU-CRA, Snake Oil, Zero-RAM, Revolution, maximal.
- Exakt diese 5 Überschriften:
  1. Zweck (2 Sätze)
  2. Aktueller Stand / Vorhandene Funktionen (nur echte, im Code funktionierende Punkte)
  3. Was am System geändert wird (Registry, Firewall, Netzwerkadapter, Dateien – ehrlich auflisten)
  4. Starten (Voraussetzungen + exakter Startbefehl laut Code)
  5. Status & Einschränkungen (z. B. ob ein Release existiert oder noch Fehler bekannt sind)
~~~