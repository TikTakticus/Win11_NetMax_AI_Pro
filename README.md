# Win11 NetMax AI Edition (Version 2.4.2)

![Windows 11](https://img.shields.io/badge/Platform-Windows%2011-0078D4?style=flat-square&logo=windows11&logoColor=white)
![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![WireGuard](https://img.shields.io/badge/VPN-WireGuard-88171A?style=flat-square&logo=wireguard&logoColor=white)
![License: MIT](https://img.shields.io/badge/Open%20Source-MIT%20License-F59E0B?style=flat-square)

> **Kurzer Hinweis vorab:** Das Programm legt vor jeder Änderung automatisch eine Sicherung deiner Windows-Einstellungen an. Wenn etwas nicht passt, setzt ein einziger Klick alles wieder auf deinen vorherigen Stand zurück.

---

## 1. Was macht Win11_NetMax_AI_Pro eigentlich?

**Win11 NetMax AI Edition** ist eine aufgeräumte Schaltzentrale für deine Internetverbindung unter Windows 11. Du steuerst damit dein **WireGuard-VPN** (ein geschützter Datentunnel für deinen Internetverkehr) und deinen lokalen **Werbe- und Tracker-Filter** an einem Ort – und schaltest per **1-Klick-Gaming-Modus** sofort auf eine freie Direktleitung für Online-Spiele um. Ein eingebautes Sicherheitsnetz verhindert typische Einstellungsfehler und stellt im Notfall per Knopfdruck alles wieder her.

---

## 2. Die wichtigsten Funktionen (einfach erklärt)

### Neues randloses All-in-One-Cockpit
* **Alles auf einen Blick:** Keine verschachtelten Einzelfenster mehr. Oben siehst du deine Live-Werte (`SYSTEM`, `PING`, `MTU`, `CPU/RAM`), darunter die großen Hauptknöpfe, in der Mitte 3 klare Spalten (**Tunnel & Verbindung**, **Live-Telemetrie & Leitung** mit Live-Ping-Kurve, **Schutz, DNS & Module**) und ganz unten das auf- und zuklappbare Live-Protokoll.
* **Passt sich deinem Bildschirm an:** Das Fenster erkennt automatisch deine Bildschirmgröße und deine Windows-Skalierung (100 %, 125 %, 150 % oder 175 %) und passt Schriften sowie Abstände an, damit nichts über den Rand ragt.
* **Steuerung:** Mit **`F11`** (oder dem Knopf oben rechts) wechselst du zwischen Vollbild und normalem Fenster. Über die obere Leiste ziehst du das Fenster an eine andere Stelle, **`—`** schickt es ins **System-Tray** (die kleine Symbolleiste neben der Windows-Uhr) und **`✕`** beendet es sauber.
* **Klassik-Ansicht als Reserve:** Falls du lieber das alte Fenster nutzen möchtest, klicke unten rechts auf **`Klassik-UI`** (für den nächsten Start) oder starte das Programm mit `--classic-ui`.

### 1-Klick Gaming-Modus (`AN / AUS`)
Online-Spiele melden oft *„Verbindung zum Server nicht möglich“*, wenn noch ein VPN, ein Proxy (eine Art Umleitungs-Server) oder ein strenger Filter dazwischenhängt.
* **Klick auf `AN`:** Das Programm merkt sich zuerst deinen kompletten aktuellen Zustand. Danach pausiert es laufende WireGuard-VPNs (außer du setzt den Haken bei **`VPN anlassen`**), stoppt Tor und Windows-Proxies, pausiert den lokalen DNS-Filter, stellt wieder dein normales Router-DNS ein und leert den DNS-Zwischenspeicher.
* **Automatische Paketgröße für Kabel & DS-Lite:** Das Programm prüft deine Leitung und stellt bei Bedarf im laufenden Betrieb (ohne dein Internet kurz zu trennen) die passende **MTU** (`1460` – die optimale Paketgröße für deine Internetleitung, damit keine Datenpakete zerstückelt werden) ein. Zusätzlich werden laufende Windows-Update-Downloads kurz pausiert und der Windows-Spielmodus aktiviert.
* **Echte Prüfung statt bloßer Anzeige:** Erst wenn Windows wirklich bestätigt, dass VPN, Proxy, DNS, MTU und Ping sauber sind, wird die Anzeige grün. Klemmt noch etwas, erscheint direkt der Knopf **`Jetzt automatisch beheben`** (und du kannst die Leitung jederzeit mit **`Leitung prüfen`** neu testen).
* **Klick auf `AUS`:** Alles (MTU, DNS, pausierte Dienste, dein vorheriges VPN und der DNS-Filter) wird automatisch wieder in den Zustand vor dem Spielen zurückgesetzt.

### Auto-Konfliktschutz (User-Fehler-Schutz)
* Standardmäßig **AN** – du musst dir keine technischen Abhängigkeiten merken.
* Schaltest du gegensätzliche Dinge ein, greift der Schutz sofort ein: Startest du z. B. Tor während des Gaming-Modus, wird der Gaming-Modus sauber beendet. Stoppst du dein VPN von Hand, wird ein hängender Not-Aus-Schalter entschärft und verwaiste Proxy- oder DNS-Reste werden automatisch aufgeräumt.

### WireGuard-Steuerung & Auto-MTU
* **Links im Cockpit (`TUNNEL & VERBINDUNG`):** Wähle dein VPN-Profil aus und nutze **`Start`**, **`Stop`**, **`Neustart`** oder **`Import`** (lädt eine `.conf`-Zugangsdatei sicher verschlüsselt in WireGuard, ohne deine geheimen Schlüssel zu verändern).
* **`Watchdog aktiv`:** Verbindet dein VPN automatisch wieder, falls die Leitung kurz weg war.
* **`Live-MTU-Sync` & `PMTUD messen`:** Misst die beste Paketgröße (**MTU**) für deine Leitung aus und wendet sie im laufenden Betrieb an.
* **`Profil schützen (Pin)` & `Aufräumen`:** Markiere Profile für unterwegs (z. B. deine eigene FRITZ!Box) als geschützt. Mit **`Aufräumen`** löscht das Programm kaputte oder doppelte Profile – aber nur, wenn dein Internet nachweislich läuft.

### Event Horizon DNS-Filter
* **Was ist DNS?** Sozusagen das Telefonbuch des Internets: Es übersetzt Namen wie `beispiel.de` in Zahlenadressen.
* **Was macht der Filter?** Er läuft direkt auf deinem PC (`127.0.0.1`), blockiert Werbung, Tracker und bekannte Schad-Adressen und leitet normale Anfragen verschlüsselt weiter. Du schaltest ihn rechts unter **`Übersicht`** mit einem Klick ein/aus oder öffnest **`DNS`** für Details.
* **Spiele-Schutz inklusive:** Wenn ein VPN nur ältere IPv4-Adressen unterstützt, fängt der Filter ins Leere laufende IPv6-Anfragen ab, damit Spiele nicht mit Timeouts hängen bleiben. Ein optionaler Not-Aus-Schalter sperrt nur dann, wenn ein laufendes VPN unerwartet abreißt.

### Onion-Routing (Tor – optional, standardmäßig AUS)
* **Was ist Tor / Onion-Routing?** Deine Internetanfragen werden verschlüsselt über mehrere Stationen umgeleitet, damit Webseiten deine echte Adresse nicht sehen.
* Du findest den eigenen **`AN / AUS`**-Schalter rechts unter **`Übersicht`** bzw. im Reiter **`Tor`** (nutzt eigene lokale Ports ab `127.0.0.1:9060+`, stört also keinen parallel installierten Tor Browser).
* **Wichtiger Hinweis:** Tor ist fürs **anonyme Surfen** gedacht – **nicht fürs Online-Gaming**, weil der Umweg den Ping erhöht und Spieleserver Tor blockieren. Im Gaming-Modus wird Tor deshalb automatisch pausiert.

### Safe Rollback & Notfall-Skript
* **`Safe Rollback` (oben in der Leiste):** Ein Klick setzt deine gespeicherten Windows-Netzwerkeinstellungen (DNS, Paketgröße, Firewall-Regeln) wieder auf den Originalzustand zurück.
* **Notfall-Skript ohne App:** Vor Änderungen erstellt das Programm automatisch das unabhängige Skript **`EMERGENCY_ROLLBACK.bat`** (im Ordner `%LOCALAPPDATA%\Win11NetMaxAI\snapshots` sowie optional auf dem Desktop als `Win11NetMaxAI_EMERGENCY_ROLLBACK.bat`), mit dem du alles auch dann zurücksetzen kannst, wenn die App nicht startet.

---

## 3. Was du vorher brauchst & Schnellstart

### Was du vorher brauchst
1. **Windows 11** (64-Bit).
2. **Administratorrechte** für Änderungen an VPN, DNS und Netzwerkkarte. *(Ohne Admin-Rechte startet das Programm automatisch im sicheren **Lesemodus**: Du kannst System-Scan, Live-Werte und Anleitung nutzen, aber nichts am System verstellen.)*
3. **Optional:** Das offizielle Programm **[WireGuard für Windows](https://www.wireguard.com/install/)** und eine `.conf`-Datei von deinem VPN-Anbieter (z. B. Proton VPN, Mullvad oder deine FRITZ!Box), wenn du die VPN-Funktionen nutzen willst.
4. **Nur ohne fertige `.exe`:** **Python 3.10 oder neuer** von [python.org](https://www.python.org/downloads/) (bei der Installation unten den Haken bei **„Add python.exe to PATH“** setzen).

### Schnellstart in 3 Schritten

**Schritt 1: Herunterladen**
* Lade dir unter **„Releases“** rechts auf GitHub die fertige `.exe`-Datei herunter **oder** klicke oben auf **`Code` → `Download ZIP`** und entpacke den Ordner.

**Schritt 2: Als Administrator starten**
* **Mit fertiger `.exe`:** Rechtsklick auf die `.exe` → **„Als Administrator ausführen“** → mit **„Ja“** bestätigen.
* **Aus dem entpackten Ordner (ohne Befehle zu tippen):** Öffne `win11-netmax-ai-edition\win11_suite\` und mache einen Doppelklick auf **`Start_Direct_Admin.bat`**. Das Skript fragt nach Admin-Rechten, richtet beim allerersten Start automatisch alle nötigen Pakete ein und öffnet danach direkt das Cockpit.
* *(Alternativ per Eingabeaufforderung als Administrator im Ordner `win11_suite`: `python netmax_wireguard_app.py` – oder `python netmax_wireguard_app.py --classic-ui` für die alte Oberfläche.)*

**Schritt 3: Loslegen**
* **Zum Zocken:** Klicke oben links auf **`GAMING-MODUS: AUS`**, warte kurz auf das grüne Signal – fertig. Nach dem Spielen einfach wieder auf **`AN`** klicken, um den Normalzustand herzustellen.
* **Für VPN & Werbeblocker:** Importiere links über **`Import`** deine WireGuard-`.conf`-Datei und klicke oben auf **`Alles starten`**.

---

## 4. Alltags-Tipps & „Wenn mal was klemmt“

* **Spiel startet nach Gaming-Modus AN trotzdem nicht?**
  Wenn ein Spiel-Launcher (z. B. Steam, Netmarble, Battle.net, Riot) schon **vor** dem Einschalten des Gaming-Modus lief, merkt er sich manchmal noch die alte VPN- oder Proxy-Leitung. Beende den Launcher kurz komplett (auch über das kleine Symbol neben der Windows-Uhr) und starte ihn neu.
* **Warum pausiert mein FRITZ!Box-VPN zu Hause?**
  Ein VPN zu deiner eigenen FRITZ!Box ist für **unterwegs** gedacht (z. B. Hotel-WLAN oder Handy-Hotspot). Im eigenen Heimnetz würdest du dich sozusagen selbst von innen anrufen und dein Internet blockieren. Schütze das Profil einfach mit **`Profil schützen (Pin)`** und teste es unterwegs über einen Handy-Hotspot.
* **Oben steht `LESEMODUS` und die Schalter reagieren nicht:**
  Schließe das Programm und starte die `.exe` bzw. `Start_Direct_Admin.bat` per Rechtsklick → **„Als Administrator ausführen“**.
* **Du willst einfach alles wieder auf Windows-Standard zurücksetzen?**
  Klicke oben in der App auf **`Safe Rollback`**. Falls die App nicht mehr aufgeht: Drücke **`Windows-Taste + R`**, gib `%LOCALAPPDATA%\Win11NetMaxAI\snapshots` ein, drücke **`Enter`** und starte **`EMERGENCY_ROLLBACK.bat`** per Rechtsklick als Administrator (oder nutze `Win11NetMaxAI_EMERGENCY_ROLLBACK.bat`, falls auf dem Desktop abgelegt).

---

## 5. Datenschutz, Lizenz, Copyright & rechtlicher Hinweis

* **Alles bleibt lokal:** Das Programm sendet keine Surfdaten, keine Protokolle und keine VPN-Schlüssel an fremde Server. Einstellungen, Sicherungen und Logs (`netmax_wg.log`) liegen lokal unter `%LOCALAPPDATA%\Win11NetMaxAI\`. Beim Kopieren des Logs werden Schlüssel und dein Windows-Benutzername automatisch geschwärzt.
* **Weitere Unterlagen:** [Ausführliches Handbuch (DE)](win11-netmax-ai-edition/docs/MANUAL_DE.md) · [Manual (EN)](win11-netmax-ai-edition/docs/MANUAL_EN.md) · [Änderungsliste](win11-netmax-ai-edition/CHANGELOG.md) · [Sicherheitshinweise](win11-netmax-ai-edition/SECURITY.md)
* **Copyright:** `Copyright © 2026 Tiktakticus`
* **Lizenz:** **Veröffentlicht unter der MIT-Lizenz** (vollständiger Lizenztext in [`LICENSE`](./LICENSE)). Du darfst dieses Programm kostenlos nutzen, kopieren und anpassen – solange der Copyright-Hinweis (`Tiktakticus`) erhalten bleibt.
* **Rechtlicher Hinweis & Haftung:** Nutzung auf eigenen Geräten auf eigene Gefahr, ohne Gewährleistung. Falls externe Dienste, Datenquellen, Bibliotheken oder Marken Dritter (z. B. Microsoft, WireGuard®, Proton oder The Tor Project) genutzt oder genannt werden, liegen deren Rechte bei den jeweiligen Eigentümern; es besteht keine offizielle Verbindung zu diesen Anbietern.
