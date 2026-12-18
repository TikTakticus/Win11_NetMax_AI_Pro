<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (c) 2026 Tiktakticus -->

# Scientific Audit & Local Benchmark Report — Win11 NetMax AI Edition (v2.4.0)

**Version:** `2.4.0` (`event_horizon_dns.py` v2.4.0-ml)  
**Repository:** `https://github.com/Tiktakticus/win11-netmax-ai-edition`  
**Audit-Umgebung:** Python `3.11.2` · `Linux-4.19.0-gvisor-x86_64-with-glibc2.36`  
**Abhängigkeiten des KI-Kerns:** 100 % Python-Standardbibliothek (`math`, `random`, `json`, `threading`, `time`, `collections`) — **kein NumPy, kein PyTorch, keine Cloud-API**.

---

## 1. Mathematische & Algorithmische Spezifikation

### 1.1 10-Dimensionaler Feature-Vektor ($x \in [0, 1]^{10}$)
Jede DNS-Anfrage wird im Hot-Path deterministisch auf 10 normierte lexikalische, strukturelle und zeitliche Merkmale abgebildet (`ML_NUM_FEATURES = 10`):
1. Normierte Shannon-Entropie des Registrable-/Subdomain-Labels
2. Maximale Label-Länge (DNS-Tunneling-Indikator)
3. Ziffernanteil im Hostnamen
4. Vokal-Defizit / Konsonanten-Cluster-Verhältnis (DGA-Indikator)
5. Online gelernter Zeichen-Bigramm-Surprisal (`OnlineBigramLanguageModel`, Laplace-geglättet)
6. Tracker-/Werbe-/Telemetrie-Lexikalik
7. Subdomain-Tiefe & Gesamtlänge
8. Typo-Squatting (Levenshtein-Distanz zu kritischen Zielmarken) & Punycode (`xn--`)
9. Periodisches Beaconing (`BeaconingDetector`)
10. Record-Typ-Risiko (`TXT` / `NULL` / `ANY`) & Anfrage-Burstiness

### 1.2 Selbstlernender Prior-Anchored CSOGD + Quantum-Inspired Random-Fourier-Kernel (QiML)
- **Prior-Anchored Cost-Sensitive Online-SGD (CSOGD):** Logistische Verlustfunktion mit inverser Klassen-Prävalenz-Skalierung (verhindert Class-Imbalance-Kollaps bei stark überwiegendem gutartigem Traffic), EWC-inspirierter Prior-L2-Regularisierung (`l2_prior = 0.06`), monotoner Risiko-Projektion (`w[i] >= 0.35 * prior_w[i]`) und Gewichtsbegrenzung gegen Gradienten-Explosion.
- **Quantum-Inspired Random-Fourier-Kernel-Embedding (`16D`):**
  $$\phi(x) = \sqrt{\frac{2}{D}} \cos(\Omega x + b), \quad D = 16$$
  Approximiert klassisch auf der CPU einen nichtlinearen RBF-Kernel (Rahimi & Recht) und kombiniert das Kernel-Skalarprodukt mit dem Basis-Heuristik- und Linear-Score zu einem kalibrierten Risikowert $s \in [0, 1]$.
- **Direktes Nutzer-Feedback & Numerische Invarianten:** Explizite Aktionen im UI (*„Aus dem Schwarzen Loch retten (Whitelist)“* -> Label `0`, *„Domain dauerhaft blockieren“* -> Label `1`) aktualisieren Online-Gewichte, Welford-Klassenstatistiken, die symmetrische $10 \times 10$-Kovarianzmatrix und das Bigramm-Sprachmodell atomar (`allow_nan=False`, strenge `math.isfinite()`-Prüfung beim Laden) in `%LOCALAPPDATA%\Win11NetMaxAI\event_horizon_ai_model.json`.

### 1.3 Asynchroner Hybrider QUBO-SQA Feature-Selektor (`QuboFeatureOptimizer`)
Läuft strikt **außerhalb des DNS-Hot-Paths** (Hintergrundthread oder manuell per UI-Button):
- **Symmetrische QUBO-Matrix $Q \in \mathbb{R}^{10 \times 10}$** ($Q_{ij} = Q_{ji}$):
  - Diagonale $Q_{ii}$: negativer Fisher-Diskriminanz-Score (belohnt trennscharfe Merkmale).
  - Nebendiagonale $Q_{ij}$ ($i \neq j$): positive Korrelations-Strafe (bestraft redundante Merkmalspaare, gespeist aus der über Neustarts persistierten $10 \times 10$-Kovarianzmatrix).
- **Hybrides Simulated Quantum Annealing (SQA + deterministischer 1-Bit Local-Descent-Polish):** Minimiert $E(z) = z^\top Q z$ über mehrere gekoppelte Trotter-Replikas mit anschließendem deterministischem 1-Bit-Feinabstieg unter Einhaltung der Sicherheitsbedingung $\sum_i z_i \ge 4$ (mindestens 4 aktive Merkmale).

### 1.4 Varianz-Adaptive ADWIN2-Concept-Drift-Erkennung (`AdwinDriftDetector`)
Überwacht gleitende Score-Fenster über die **varianz-sensitive Bernstein-Schranke nach Bifet & Gavaldà (SDM 2007)** mit Bonferroni-korrigiertem $\delta' = \delta / \ln(\max(4, n))$ und $O(n)$-Präfixsummen für $\sum x$ und $\sum x^2$ (inkl. `math.isfinite()`-Eingangsschutz). Bei signifikantem Mittelwertsprung (Concept Drift) wird der Drift-Zähler erhöht und veraltete Kernel-Gewichte werden adaptiv gedämpft.

### 1.5 Sicherheits-, Protokoll- & Ressourcen-Härtung
- **RFC 1035 / 6891 / 7766 gehärteter DNS-Wire-Parser:** Zyklus-Erkennung bei Kompressionszeigern (`visited_offsets`), Ablehnung reservierter Label-Typen (`0x40`/`0x80`), strenge Längen-/Truncation-Prüfung (`<= 253` Bytes), Filterung von Steuerzeichen (`NUL`/`CR`/`LF` gegen Log-Injection), `QR == 0`-Anti-Reflektions-Prüfung sowie vollständige 2-Byte-Längenpräfix-Schleife im TCP-DNS-Handler.
- **Begrenzter DNS-Worker-Pool & Backpressure:** `ThreadPoolExecutor(max_workers=24)` gekoppelt mit `BoundedSemaphore(64)` statt unbegrenzter Thread-Erzeugung pro Paket (schützt gegen Thread-Erschöpfung bei Paketfluten).
- **Anti-Poisoning-Gate:** Unüberwachte Grauzonen-Domains (`0.22 < heuristic_score < 0.85`) werden niemals automatisch ins Modell übernommen.
- **Auto-Block-Circuit-Breaker:** Überschreitet die KI das Limit von `25` neuen KI-Blockaden pro Minute, öffnet der Circuit-Breaker automatisch und schaltet neue KI-Treffer sicher auf `AUDIT` zurück; die deterministische statische Blockliste bleibt dabei vollständig wirksam.
- **Zero-Breakage-Whitelist:** Online-Banking (DACH & international), OCSP/CRL, NTP, Windows Update, Authentifizierungs-Domains und lokale Router (`fritz.box`, `*.local`) sind ab Werk geschützt.

---

## 2. Reale lokale Messergebnisse (ohne Schätzwerte)

Alle nachfolgenden Werte wurden direkt lokal gegen `win11-netmax-ai-edition/win11_suite/event_horizon_dns.py` gemessen:

### 2.1 Testsuite & Selbsttest
| Prüfung | Befehl | Ergebnis |
| :--- | :--- | :--- |
| Bytecode-Kompilierung | `python3 -m py_compile ...` | **OK (0 Fehler)** |
| Integrierter Engine-Selbsttest | `python3 win11_suite/event_horizon_dns.py --selftest` | **OK (Exit 0)** |
| Vollständige Unit- & Regressions-Testsuite | `python3 -W error -m unittest discover -s win11_suite/tests -v` | **64 / 64 Tests OK (2.586 s, 0 Warnings)** |

### 2.2 Cold-Start vs. Online-Lernen (6 explizite Block-/Rescue-Feedback-Paare = 12 Samples)
| Test-Domain | Kategorie | Cold-Start-Score | Post-Training-Score | Bewertung |
| :--- | :--- | ---: | ---: | :--- |
| `x9q4m8k2p7z1w5v3b8n6r4t2.xyz` | High-Entropy DGA | `1.0000` | `0.9300` | Bleibt stabil `>= 0.90` (`KI-BLOCK`) |
| `paypa1.com` | Typo-Squatting | `0.6800` | `0.6700` | Stabil im `AUDIT`-/Strikt-Bereich |
| `telemetry-x9k5-collector.example-ad.org` | Neuer Custom-Tracker | `0.5700` | **`0.7000`** | **+0.1300** durch Block-Feedback gelernt |
| `docs.python.org` | Gutartige Domain | `0.0000` | `0.1600` | Sicher unterhalb aller Block-Schwellen |
| `docs-release-99.mein-projekt.de` | Gerettete Custom-Domain | `0.0000` | `0.1700` | Sicher unterhalb `< 0.50` (kein Fehlalarm) |

### 2.3 Hot-Path-Latenz, QUBO-SQA, ADWIN2, Anti-Poisoning & Circuit-Breaker
| Metrik / Mechanismus | Reale Messung | Zielwert / Anforderung | Status |
| :--- | :--- | :--- | :--- |
| **Hot-Path `evaluate_domain` (500 Anfragen, Ø)** | **`0.2168 ms`** | `< 2.0000 ms` | **Bestanden (>9× Reserve)** |
| **Hot-Path Median (`p50`)** | **`0.1425 ms`** | `< 2.0000 ms` | **Bestanden** |
| **Hot-Path `p95` / `p99`** | **`0.5236 ms` / `0.6361 ms`** | `< 2.0000 ms` | **Bestanden** |
| **QUBO-SQA + 1-Bit Local Descent vs. Exakt ($2^{10}$)** | **`20 / 20` exakte Treffer** (`max_gap = 0.000000`) | Symmetrie `Q = Qᵀ`, `>= 4` Merkmale | **Bestanden** |
| **ADWIN2 Bernstein-Drift-Erkennung** | **`20 / 20`** mittlere Drifts (`0.20 -> 0.55`, Ø `40.5` Schritte), **`0` Fehl-Drifts** auf 6.000 stationären Schritten | Hohe Trennschärfe ohne Fehlalarme | **Bestanden** |
| **Anti-Poisoning-Gate** | Grauzone (`0.55` / `0.68`) abgelehnt (`False`/`False`), `samples` unverändert | Keine unüberwachte Vergiftung | **Bestanden** |
| **Auto-Block-Circuit-Breaker** | Ausgelöst bei Anfrage `#26` (Limit `25/min`) -> KI fällt auf `AUDIT`, Blocklist bleibt `BLOCKED` | Zero-Breakage bei Block-Sturm | **Bestanden** |
| **Runtime-Isolation (`Win11NetMaxAI`)** | Eigener Datenordner, Mutex, Task, Firewall-Regel, Inno-`AppId` | Keine Kollision mit `Win11NetMaxPro` | **Bestanden** |

### 2.4 Wissenschaftliches Tiefen-Audit: Vorher / Nachher (6 behobene Befunde)
Im Rahmen einer automatisierten statischen AST-Prüfung, eines 1.512-Paket-DNS-Fuzzers, numerischer Stresstests und mathematischer Konvergenz-Benchmarks wurden 6 konkrete Schwachstellen identifiziert und mit etablierten wissenschaftlichen Verfahren behoben:

| # | Audit-Methode & Befund | Vorher (gemessen) | Wissenschaftliche Behebung | Nachher (gemessen) |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **ADWIN Drift-Empfindlichkeit** (Hoeffding-Schranke ohne Varianzterm) | `17 / 20` mittlere Drifts (`0.20 -> 0.55`, `std=0.06`) erkannt | **ADWIN2 Bernstein-Schranke** (Bifet & Gavaldà, SDM 2007) mit empirischer Fenstervarianz & Bonferroni-Korrektur | **`20 / 20`** erkannt (`0` Fehl-Drifts in 6.000 stationären Schritten) |
| **2** | **QUBO-SQA Optimalität** vs. exaktes $2^{10}$-Optimum (20 Zufallsinstanzen) | `12 / 20` exakte Treffer (Rundungsartefakte & lokale Minima) | **Hybrides SQA + 1-Bit Local-Descent-Polish** + 6-Nachkommastellen-Präzision + persistierte $10 \times 10$-Kovarianzmatrix | **`20 / 20` exakte Treffer** (`max_energy_gap = 0.000000`) |
| **3** | **Asymmetrischer Class-Imbalance-Kollaps** (200 rein gutartige Feedbacks) | High-Entropy-DGA fiel von `1.0000` auf `0.5000` (unterlief Strikt- & Scientific-Schwelle) | **Prior-Anchored CSOGD** (inverse Klassen-Prävalenz-Skalierung + EWC-Prior-Anker + monotone Risiko-Projektion) | DGA bleibt stabil bei **`0.8400`**, gutartige Domain bei **`0.1100`** (Abstand `0.73`) |
| **4** | **Numerische Stabilität bei korrupter Modell-JSON** (`NaN`/`Inf`, `qubo_mask=[0]*10`, negative Varianzen) | `weights`/`bias` nahmen `inf` an, `qubo_mask` wurde komplett `0`, Vorhersage klebte bei `1.0` | Strenge **`math.isfinite()`-Validierung & Invarianten-Erzwingung** (`sum(qubo_mask) >= 4`, `M2 >= 0`, `allow_nan=False`) | **100 % endliche Vorhersage**, `sum(qubo_mask) >= 4`, sauberer JSON-Re-Save |
| **5** | **RFC 1035 / 7766 DNS-Wire-Fuzzing** (12 adversariale + 1.500 Zufallspakete) | `QR=1`-Antworten, reservierte `0x40`-Labels, NUL/CRLF-Steuerzeichen und Zeiger-Schleifen (`www`+`0xC0 0x0C`) wurden akzeptiert/amplifiziert | Gehärteter Parser mit **`visited_offsets`-Zyklusschutz**, `QR==0`-Prüfung, druckbarer ASCII-Filterung & TCP-Framing-Schleife | **`12 / 12` adversariale Pakete abgewiesen**, **`0` Abstürze** über 1.500 Fuzz-Pakete |
| **6** | **Ressourcen-Begrenzung im DNS-Server** (Last- & Thread-Audit) | Unbegrenzte Thread-Erzeugung pro UDP/TCP-Paket (`threading.Thread(...).start()`) | Begrenzter **`ThreadPoolExecutor(max_workers=24)`** + **`BoundedSemaphore(64)`**-Backpressure + sauberer Shutdown | Konstante Thread-Obergrenze, getestetes Backpressure-Verhalten |

---

## 3. Wissenschaftliche Redlichkeit & Technische Grenzen

1. **Kein Quantencomputer, kein Cloud-KI-Hype:** *Quantum-Inspired Machine Learning (QiML)* bezeichnet hier ausschließlich mathematisch fundierte, klassisch auf der lokalen CPU ausgeführte Verfahren (Random-Fourier-Kernel-Approximation & Path-Integral Simulated Quantum Annealing für kleine 10×10-QUBO-Matrizen).
2. **Schutzebene DNS (`127.0.0.1:53`):** Event Horizon prüft Namensauflösungen über den lokalen Windows-DNS-Resolver. Direkte Verbindungen zu hartkodierten IP-Adressen oder Browser mit eigenem aktivem DNS-over-HTTPS (DoH), die den System-DNS umgehen, können auf DNS-Ebene technisch nicht abgefangen werden.
3. **OS-Einmaligkeit von Port 53:** Obwohl `Win11NetMaxAI` strikt von `Win11NetMaxPro` isoliert ist, kann Windows den UDP/TCP-Port `127.0.0.1:53` systemweit nur an einen Prozess vergeben. Der eingebaute **Port-53-Fail-Safe** schützt vor Abstürzen und DNS-Fehlkonfigurationen (`Pausiert (Port-Konflikt)`).
4. **Datenschutz-Garantie:** Null Telemetrie, Zero-Phone-Home, Zero-MITM (keine Root-Zertifikate). Alle gelernten Parameter bleiben ausschließlich lokal unter `%LOCALAPPDATA%\Win11NetMaxAI\event_horizon_ai_model.json` und sind per 1-Klick-Reset jederzeit rücksetzbar.
