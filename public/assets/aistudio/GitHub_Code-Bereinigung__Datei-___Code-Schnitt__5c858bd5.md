# GitHub-Code auf das Wichtigste reduzieren

„Nur noch das Wichtigste im Repo“ besteht aus **zwei** getrennten Schritten:
1. **Unnötige Dateien & alte Git-Historie entfernen** (Build-Müll, Doppel-Dateien, Prototypen, Logs).
2. **Den verbleibenden Quellcode selbst entschlacken** (toter Code, unbenutzte Module, Placebo-Funktionen).

---

## Schritt 0: Pflicht-Backup (2 Min.)

Bevor du irgendetwas löschst oder die Git-Historie zurücksetzt, kopiere den **kompletten lokalen Projektordner** (außerhalb des Repos) in einen Sicherungsordner, z. B.:

~~~text
C:\Backups\Projektname_2026-12-23
~~~

Ohne Backup gibt es bei einem fehlgeschlagenen Schnitt kein Zurück.

---

## Schritt 1: Im Code ausmisten (AI-Studio-Prompt)

Lade die Dateien **eines** Repos ins AI Studio und füge diesen Prompt ein. So fliegen tote Dateien und aufgeblähte Restmodule raus, ohne dass das Programm kaputtgeht:

~~~text
Bereinige dieses Repository radikal auf das technisch Wesentliche, ohne neue Features hinzuzufügen.

### Regeln
- Keine neuen Funktionen, keine Umstrukturierung um der Optik willen, keine Marketing-Kommentare.
- Entferne nichts, was im aktiven Einstiegspunkt direkt oder indirekt importiert/aufgerufen wird.

### Phase 1: Nur Analyse (noch keinen Code umschreiben)
Liste in einer knappen Tabelle:
1. Einstiegspunkt (z. B. main.py / Program.cs / index.html) und alle aktiv genutzten Dateien.
2. Tote / unbenutzte Dateien (alte Versionen, Backup-Kopien, Test-Skripte, ungenutzte .bat/.ps1/.ts/.html/.css).
3. Tote Funktionen, ungenutzte Imports, doppelter Code und nicht-evidenzbasierte Placebo-Funktionen (z. B. QiML-QUBO, leere Stubs).
4. Sensible oder lokale Laufzeitdateien, die niemals nach GitHub gehören (.conf, .log, .bak, Snapshots, user_config.json, .env, Keys, Pfade mit Benutzernamen).

### Phase 2: Nach meiner Freigabe
- Lösche alle freigegebenen Altlasten.
- Kürze überlange Kommentar-Blöcke auf knappe, sachliche Hinweise zum „Warum“.
- Prüfe danach syntaktisch (z. B. `python -m py_compile` bzw. Build-Check) und nenne mir den exakten minimalen Starttest.
~~~

*(Vor Schritt 2 einmal lokal testen, ob das Programm nach dem Aufräumen noch sauber startet.)*

---

## Schritt 2: Klare Trennlinie – was bleibt, was fliegt raus

### Bleibt im Repo
- Aktive Quellcode-Dateien (z. B. `main.py`, `src/` bzw. `app/`)
- Abhängigkeiten (`requirements.txt` / `pyproject.toml` oder `package.json` / `*.csproj`)
- `README.md`, `LICENSE`, `.gitignore`
- Build-/Installer-Skript (`*.iss`, `*.spec`) **nur**, wenn es wirklich aktiv gebraucht wird (am besten in einem Ordner `packaging/`)

### Fliegt komplett raus
- Build- & Cache-Ordner: `__pycache__/`, `build/`, `dist/`, `bin/`, `obj/`, `node_modules/`, `*.pyc`, `*.exe`
- Alte Stände & Kopien: `*_old.*`, `*_v1.*`, `*_backup.*`, unbenutzte `.bat`/`.ps1`/`.html`/`.css`/`.ts`
- Laufzeit- & Privatdaten: `*.log`, `*.conf`, `*.bak`, `user_config.json`, `netmax_snapshot_*.json`, `EMERGENCY_ROLLBACK.ps1`, `.env`
- KI-Arbeitsmüll: doppelte `README_*.md`, Notizen, Prompt-Sammlungen, Chat-Exports

---

## Schritt 3: Saubere `.gitignore` anlegen

Lege im Hauptordner des Repos eine Datei namens **`.gitignore`** an (mit Punkt am Anfang), damit gelöschter Müll nicht beim nächsten Push wieder reinrutscht:

~~~gitignore
# Python
__pycache__/
*.py[cod]
.venv/
venv/
build/
dist/
*.spec.bak

# .NET / C#
bin/
obj/

# Node / TypeScript
node_modules/

# IDE & OS
.vscode/
.idea/
Thumbs.db
Desktop.ini

# Lokale Daten, Logs & Keys (NIEMALS nach GitHub)
*.log
*.conf
*.bak
*.key
.env
user_config.json
netmax_snapshot_*.json
EMERGENCY_ROLLBACK.ps1
~~~

*(Falls deine `.gitignore` schon existiert: fehlende Zeilen einfach ergänzen.)*

---

## Schritt 4: Auf GitHub hochladen – ohne alte Git-Historie

Einfaches Löschen entfernt Dateien nur aus der **aktuellen Ansicht** – in alten Commits liegen sie weiter (und blähen das Repo auf). Die sauberste Methode behält URL, Namen und Stars deines Repos, setzt die Historie aber auf **einen einzigen sauberen Stand** zurück.

Öffne **PowerShell** direkt im lokalen Repo-Ordner:

~~~powershell
# 1. Aktuellen Branch-Namen prüfen (meist 'main' oder 'master')
git branch -a

# 2. Neuen leeren Branch ohne alte Historie starten
git checkout --orphan clean-main

# 3. Nur den Git-Index leeren (Dateien auf der Festplatte bleiben unberührt!)
#    (Falls eine Meldung 'did not match any files' kommt: ignorieren)
git rm -rf --cached .

# 4. Nur die aktuellen, NICHT ignorierten Dateien vormerken
git add .

# 5. PFLICHT-CHECK: Stehen hier wirklich nur die gewünschten Code-Dateien?
git status

# 6. PFLICHT-CHECK auf versehentlich enthaltene Keys / E-Mail / Windows-Pfade
git grep -inE 'PrivateKey|PresharedKey|@gmx|C:\\Users\\'
~~~

**Stopp-Regel bei Schritt 5 & 6:**
- Taucht bei `git status` eine `.log`, `.conf`, `.exe`, `dist/` oder `node_modules/` auf → erst `.gitignore` ergänzen und ab Punkt 3 wiederholen.
- Findet `git grep` einen echten Key, eine E-Mail oder deinen Windows-Nutzernamen → erst aus der Datei entfernen, dann `git add .` wiederholen. *(Achtung: bereits früher gepushte echte Keys müssen zusätzlich neu erzeugt/rotiert werden.)*

Wenn beides sauber ist:

~~~powershell
# 7. Einzigen sauberen Commit erzeugen
git commit -m "Clean initial state"

# 8. Alten Branch ersetzen (falls dein Branch 'master' heißt, 'main' durch 'master' ersetzen)
git branch -D main
git branch -m main

# 9. Auf GitHub überschreiben
git push -f origin main
~~~

*(Falls GitHub bei `git push -f` blockiert, prüfe unter Repo → `Settings → Branches`, ob eine Branch-Protection-Regel aktiv ist. Alte Zusatz-Branches/Tags ggf. über `git branch -a` und `git tag` prüfen und entfernen.)*

---

## Alternative ohne Terminal (nur für kleine Aufräumaktionen)

Wenn du nur 2–3 Dateien im Browser entfernen willst:
1. Auf GitHub im Repo die überflüssige Datei öffnen.
2. Oben rechts auf **`...`** → **Delete file** → **Commit changes**.

*Grenze:* Alte Commit-Verläufe und ganze Ordner lassen sich so weder schnell noch rückstandslos bereinigen – für das echte Großreinemachen ist Schritt 4 (Terminal) deutlich sauberer.

---

## Kurz-Check nach dem Push
- Repo-Seite auf GitHub mit `F5` neu laden.
- Prüfen: Stimmt die Dateiliste auf der Startseite?
- Prüfen: Passt die **Languages**-Anzeige rechts wieder zum echten Code (z. B. nur Python bei `Win11_NetMax_WireGuard_Pro`)?
- Prüfen: Steht unter **Commits** nur noch `1 commit`?