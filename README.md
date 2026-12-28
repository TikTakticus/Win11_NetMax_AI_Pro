# Win11 NetMax AI Edition (Version 2.4.2)

![Windows 11](https://img.shields.io/badge/Platform-Windows%2011-0078D4?style=flat-square&logo=windows11&logoColor=white)
![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![WireGuard](https://img.shields.io/badge/VPN-WireGuard-88171A?style=flat-square&logo=wireguard&logoColor=white)
![License: MIT](https://img.shields.io/badge/Open%20Source-MIT%20License-F59E0B?style=flat-square)

> **Ehrlicher Hinweis vorab:** Das Programm wird laufend weiter gepflegt (fertige `.exe` und Quellcode). Da jeder Windows-11-PC, jede Netzwerkkarte und jeder Router etwas anders eingestellt ist, werden regelmäßig Fehler behoben. Die Nutzung erfolgt auf eigene Gefahr – das Programm legt aber vor jeder Änderung automatisch eine Sicherung an, mit der du alles wieder zurücksetzen kannst.

---

## Was macht das Ding eigentlich?

Mit diesem Programm läuft dein **WireGuard-VPN** (sozusagen ein geschützter Datentunnel für deine Internetverbindung) unter Windows 11 deutlich stabiler, weil es automatisch die passende Paketgröße für deine Leitung ausmisst und kaputte oder doppelte Profile für dich aufräumt. Außerdem bringt es einen eigenen **DNS-Filter** (das „Telefonbuch“ des Internets, das Namen wie `google.de` in Zahlenadressen übersetzt) mit, der Werbung und Schnüffel-Dienste direkt auf deinem PC blockiert und Verbindungsabbrüche in Spielen verhindert. Wenn irgendetwas nicht klappt, macht ein einziger Klick alle Änderungen sofort wieder rückgängig.

---

## Was du vorher brauchst

Du brauchst kein Programmierwissen. Auf deinem PC muss nur das hier vorhanden sein:

1. **Windows 11** (64-Bit) mit **Administratorrechten** (also das Benutzerkonto, mit dem du auch Programme installieren darfst).
2. **Das offizielle Programm [WireGuard für Windows](https://www.wireguard.com/install/):** Einfach herunterladen und normal installieren.
3. **Eine VPN-Zugangsdatei (`.conf`-Datei):** Das ist sozusagen die Eintrittskarte von deinem VPN-Anbieter (z. B. kostenlos von **Proton VPN Free**, oder von Mullvad, Windscribe oder deiner eigenen FRITZ!Box).
4. **Python 3.10 oder neuer** (nur nötig, wenn du das Programm nicht als fertige `.exe`-Datei startest): Kostenlos unter [python.org](https://www.python.org/downloads/) herunterladen. **Wichtig bei der Installation:** Unten das Häkchen bei **„Add python.exe to PATH“** setzen.

---

## Schritt-für-Schritt-Start

### Schritt 1: Das Programm herunterladen

* **Wenn du eine fertige `.exe` unter „Releases“ (rechts auf dieser GitHub-Seite) siehst:** Lade die `.exe`-Datei herunter und speichere sie in einem eigenen Ordner (z. B. `C:\Tools\NetMax`).
* **Wenn du den Projekt-Ordner herunterladen willst:**
  1. Klicke oben rechts auf dieser GitHub-Seite auf den grünen Button **`Code`**.
  2. Klicke auf **`Download ZIP`**.
  3. Öffne deinen `Downloads`-Ordner, mache einen **Rechtsklick** auf die heruntergeladene ZIP-Datei und wähle **„Alle extrahieren...“** (entpacken).

### Schritt 2: Das Programm als Administrator starten

* **Bei der fertigen `.exe`:** Rechtsklick auf die `.exe`-Datei → **„Als Administrator ausführen“** → bei der Windows-Nachfrage auf **„Ja“** klicken.
* **Beim entpackten Projekt-Ordner (ohne Befehle zu tippen):**
  1. Öffne den entpackten Ordner `win11-netmax-ai-edition` → dann den Unterordner `win11_suite`.
  2. Mache einen **Doppelklick** auf **`Start_Direct_Admin.bat`**.
  3. Bestätige die Windows-Nachfrage („Möchten Sie zulassen, dass diese App Änderungen vornimmt?“) mit **„Ja“**.
  4. Beim allerersten Start lädt das Skript kurz die nötigen Bausteine automatisch herunter und öffnet danach direkt das Programmfenster.

### Schritt 3: Eine kostenlose VPN-Zugangsdatei holen (falls du noch keine hast)

Wenn du zu Hause am normalen WLAN oder LAN-Kabel über ein VPN surfen möchtest, kannst du zum Beispiel **Proton VPN Free** nutzen:

1. Melde dich kostenlos auf **[account.protonvpn.com](https://account.protonvpn.com)** an.
2. Klicke links im Menü auf **„Downloads“** und scrolle zu **„WireGuard-Konfiguration“**.
3. Wähle **„Windows“** und einen kostenlosen Server (z. B. Niederlande) und lade die `.conf`-Datei herunter.
4. **Wichtig:** Gib diese `.conf`-Datei niemals weiter – darin steckt dein persönlicher Schlüssel.

### Schritt 4: Profil laden und loslegen

1. Klicke im Programm im Tab **`Dashboard`** auf **`.conf Import`**.
2. Wähle deine heruntergeladene `.conf`-Datei aus.
   * Das Programm prüft die Datei, übernimmt sie sicher verschlüsselt direkt in WireGuard und löscht die temporäre unverschlüsselte Kopie sofort wieder. Deine geheimen Zugangsdaten bleiben dabei komplett unverändert.
3. Klicke oben auf den großen Button **`Alles starten (Power + VPN)`**.
4. Fertig! Oben in der Statuszeile siehst du jetzt eindeutig, welches Profil aktiv ist und ob alles **`ONLINE`** ist.

---

## So benutzt du es (Die wichtigsten Funktionen)

### Die eine klare Status-Zeile ganz oben
Ganz oben im Fenster zeigt dir eine einzige Zeile ohne Rätselraten, was wirklich Sache ist:

`Aktives Best-Profil (in WireGuard gespeichert): <Name> | MTU: <z. B. 1380 B> | DNS: <Event Horizon / System> | Status: <ONLINE / PAUSIERT>`

Direkt darunter steht, wie viele alte oder kaputte Profile bereits aufgeräumt wurden und wie viele Profile du für unterwegs geschützt hast.

### Die wichtigsten Knöpfe oben im Fenster
* **`Alles starten (Power + VPN)`:** Der Hauptknopf. Das Programm macht zuerst eine Sicherheitskopie deiner aktuellen Einstellungen, misst die beste Paketgröße für deine Internetleitung, startet dein VPN, prüft ob wirklich echtes Internet durchkommt und schaltet danach den lokalen DNS-Filter ein.
* **`Safe Rollback`:** Die Rückgängig-Taste. Ein Klick darauf stellt dein Internet, deinen DNS und deine Windows-Einstellungen wieder exakt so her, wie sie vor dem Start waren.
* **`System-Scan`:** Schaut sich deinen PC nur an (ändert nichts) und zeigt dir deine Netzwerkkarte, deine WireGuard-Profile und ob der DNS-Anschluss frei ist.
* **`Anleitung`:** Öffnet die eingebaute Schritt-für-Schritt-Hilfe direkt im Programm.

### Die 4 Reiter (Tabs) im Überblick

1. **`Dashboard` (Deine Steuerzentrale):**
   * **Tunnel-Auswahl:** Hier wählst du dein VPN-Profil aus. Kaputte oder veraltete Dateien werden nach dem Aufräumen ausgeblendet, damit nur echte Profile in der Liste stehen.
   * **`Start` / `Stop` / `Neustart`:** Schaltet dein gewähltes VPN direkt ein, aus oder startet es neu (genau synchron mit der normalen WireGuard-App).
   * **`.conf Import`:** Lädt eine neue VPN-Datei, prüft sie auf Fehler, passt Paketgröße (**MTU** – sozusagen die maximale Kartongröße für deine Datenpakete) und Adress-Einstellungen an und speichert sie direkt verschlüsselt in WireGuard.
   * **`Unterwegs-Profil schützen (Pin)`:** Klicke hier drauf, wenn du ein Profil behalten willst, das du nur unterwegs brauchst (zum Beispiel das VPN zu deiner eigenen FRITZ!Box). Gepinnte Profile werden beim Aufräumen niemals gelöscht.
   * **Häkchen `Alte/fehlerhafte Profile nach Verifikation automatisch sicher löschen`:** Standardmäßig an. Sobald dein neues VPN nachweislich funktioniert, räumt das Programm kaputte Profile, Beispiel-Dateien und alte Sicherungsreste selbstständig auf und überschreibt sie vor dem Löschen. **Sicherheitsschutz:** Wenn du gerade kein Internet hast, löscht das Programm **gar nichts**.
   * **`Jetzt aufräumen (nur bestes Profil behalten)`:** Startet das Aufräumen sofort auf Knopfdruck.

2. **`VPN-Optimizer` (Paketgröße messen):**
   * Misst aus, wie groß Datenpakete auf deiner Leitung sein dürfen, ohne unterwegs zerstückelt zu werden (besonders hilfreich bei Kabel- oder Glasfaser-Anschlüssen). Die gemessene Größe wird direkt auf dein laufendes VPN angewendet, ohne die Verbindung zu trennen.

3. **`Event Horizon DNS` (Lokaler Werbe- & Schnüffel-Blocker):**
   * Läuft zu 100 % auf deinem eigenen PC (Adresse `127.0.0.1`). Er filtert bekannte Werbe- und Schnüffel-Adressen heraus und schickt alle normalen Anfragen verschlüsselt weiter.
   * **Schutz für Spiele (IPv6-Sackgassen-Filter):** Im Internet gibt es ältere Adressen (**IPv4**) und neuere Adressen (**IPv6**) – wie alte vierstellige und neue fünfstellige Postleitzahlen. Manche VPNs unterstützen nur IPv4. Spiele versuchen es oft trotzdem über IPv6 und brechen dann mit „Instabile Verbindung“ ab. Das Programm merkt das automatisch und beantwortet solche IPv6-Anfragen sofort leer, damit deine Spiele direkt und stabil über die funktionierende Verbindung laufen.
   * **Not-Aus-Schalter (Kill-Switch):** Wenn du ihn aktivierst, sperrt er den Datenverkehr nur dann, wenn dein laufendes VPN plötzlich abreißt. Im normalen Heimnetz ohne VPN sperrt er dein Internet nicht aus.

4. **`System & LAN` (Optionale Windows-Schalter):**
   * Hier kannst du freiwillig einstellen, ob Windows Energiespar-Funktionen an der Netzwerkkarte abschalten soll, ob die **Firewall** (die Windows-Sicherheitswand für Netzwerkverbindungen) eine saubere Ausnahme für WireGuard bekommt und ob das Programm automatisch mit Windows starten darf.

---

## Wenn mal was klemmt (Häufige Probleme)

### 1. „Mein FRITZ!Box-VPN zeigt zu Hause `PAUSIERT (HEIMNETZ-SCHUTZ)` an“
Das ist kein Fehler, sondern Absicht. Ein VPN zu deiner eigenen FRITZ!Box funktioniert nur **unterwegs** (z. B. im Hotel-WLAN oder über Handy-Hotspot). Wenn du es zu Hause im eigenen WLAN einschaltest, rufst du dich sozusagen selbst von innen an und sperrst dein Internet aus.
* **Lösung:** Lass das FRITZ!Box-Profil einfach mit **`Unterwegs-Profil schützen (Pin)`** geschützt. Für ein VPN **zu Hause** nutze stattdessen ein externes Profil (wie oben bei Proton VPN Free beschrieben). Wenn du unterwegs bist, startet dein FRITZ!Box-VPN wieder normal.

### 2. „Das VPN startet, wird aber nach ein paar Sekunden sofort wieder gestoppt“
Das Programm hat gemerkt, dass der Tunnel zwar verbunden ist, aber **keine echte Webseite durchkommt** – und hat ihn sofort gestoppt, damit dein normales Internet weiterläuft.
* **Lösung in 10 Sekunden:** Lade bei deinem VPN-Anbieter eine frische `.conf`-Datei herunter (manche kostenlose Server werden nach einer Weile abgeschaltet) und lade sie neu über **`.conf Import`**.

### 3. „Spiele melden trotz VPN ,Instabile Verbindung‘ oder brauchen ewig zum Laden“
Das passiert, wenn ein Spiel vergeblich versucht, über IPv6 (die neuere Adressart) durch ein reines IPv4-VPN zu funken.
* **Lösung in 10 Sekunden:** Schalte im Tab **`Event Horizon DNS`** den DNS-Filter ein (oder nutze **`Alles starten (Power + VPN)`**). Das Programm erkennt das Problem von selbst und schaltet den IPv6-Sackgassen-Filter automatisch ein.

### 4. „Oben steht ,Lesemodus‘ und die Buttons machen nichts“
Ohne Administratorrechte erlaubt Windows dem Programm nicht, VPN-Dienste oder Netzwerkeinstellungen zu ändern.
* **Lösung in 10 Sekunden:** Schließe das Programm, mache einen Rechtsklick auf die `.exe` oder `Start_Direct_Admin.bat` und wähle **„Als Administrator ausführen“**.

### 5. „Event Horizon sagt: Port 53 ist bereits belegt“
Auf deinem PC läuft schon ein anderes Programm, das denselben DNS-Eingang (**Port 53** – sozusagen die Klingelnummer für Internet-Adressabfragen) benutzt, z. B. AdGuard Home, Pi-hole oder ein zweites Fenster dieser App. Der DNS-Filter pausiert dann sicher, damit nichts kaputtgeht.
* **Lösung:** Schließe das andere DNS-Programm und klicke danach wieder auf Start.

### 6. „Mein Internet geht gar nicht mehr und ich will einfach alles zurücksetzen!“
* **In der App:** Klicke oben auf **`Safe Rollback`**.
* **Wenn die App selbst nicht mehr aufgeht (Notfall-Knopf ohne App):**
  1. Drücke auf deiner Tastatur **`Windows-Taste + R`**.
  2. Kopiere genau diese Zeile hinein und drücke **`Enter`**:
     ```text
     %LOCALAPPDATA%\Win11NetMaxAI\snapshots
     ```
  3. Mache einen **Rechtsklick** auf **`EMERGENCY_ROLLBACK.bat`** → **„Als Administrator ausführen“**.
  4. Nach wenigen Sekunden sind DNS, Paketgröße und Firewall wieder genau wie vorher.

---

## Datenschutz & Weiteres

* **Alles bleibt auf deinem PC:** Das Programm schickt keine Daten, keine besuchten Webseiten und keine VPN-Schlüssel an fremde Server.
* **Deine Schlüssel bleiben heil:** Beim Importieren oder Optimieren werden deine geheimen Zugangsdaten (`PrivateKey`, `PublicKey`, `PresharedKey`) niemals neu erzeugt oder verändert. Wenn du Text-Protokolle (Logs) kopierst, schwärzt das Programm Schlüssel und deinen Windows-Benutzernamen automatisch.
* **Alle Daten an einem Ort:** Einstellungen, Sicherungen und Protokolle liegen nur lokal auf deinem PC unter `%LOCALAPPDATA%\Win11NetMaxAI\`.
* **Weitere Infos im Ordner `win11-netmax-ai-edition/`:** [Ausführliches Handbuch (Deutsch)](win11-netmax-ai-edition/docs/MANUAL_DE.md) · [English Manual](win11-netmax-ai-edition/docs/MANUAL_EN.md) · [Änderungsliste (`CHANGELOG.md`)](win11-netmax-ai-edition/CHANGELOG.md) · [Datenschutz (`SECURITY.md`)](win11-netmax-ai-edition/SECURITY.md)

## Lizenz

Quelloffen (**Open Source** – jeder kann den Code einsehen) unter der **MIT-Lizenz** (siehe [`LICENSE`](LICENSE)). Kein offizielles Produkt von Microsoft, WireGuard oder Proton. Nutzung auf eigenen Geräten auf eigene Verantwortung.
