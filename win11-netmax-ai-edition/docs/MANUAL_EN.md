<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (c) 2026 Tiktakticus -->

# User Manual (English) – Win11 NetMax AI Edition // WireGuard & Event Horizon (v2.4.0)

Repository: `https://github.com/Tiktakticus/win11-netmax-ai-edition`  
License: MIT License · Privacy: 100% Local, Zero-Phone-Home, Zero-MITM, 100% Python Stdlib AI

---

## 1. Overview, Architecture & Runtime Isolation (`Win11NetMaxAI`)

**Win11 NetMax AI Edition // WireGuard & Event Horizon (v2.4.0)** is an independent, strictly isolated edition featuring a local self-learning Online-AI engine and CPU-executed Quantum-Inspired Machine Learning (QiML).

### Strict Runtime Isolation vs. Classic Edition
| Component | Win11 NetMax AI Edition (`v2.4.0`) |
|---|---|
| Local Data & Backup Folder | `%LOCALAPPDATA%\Win11NetMaxAI\` |
| AI Model Persistence | `%LOCALAPPDATA%\Win11NetMaxAI\event_horizon_ai_model.json` |
| DNS Crash Backup | `%LOCALAPPDATA%\Win11NetMaxAI\event_horizon_dns_backup.json` |
| Single-Instance Mutex | `Global\Win11NetMaxAiEditionUnifiedMutex` |
| Scheduled Task Name | `Win11_NetMax_AI_Edition_Autostart` |
| Firewall Rule Name | `Win11NetMaxAI_WireGuard_Out_UDP` |
| Executable Names | `Win11_NetMax_AI_Pro.exe` / `Win11_NetMax_AI_v2.4.0_Portable_x64.exe` |

> **OS Port-53 Parallel-Run Note:** Both editions can coexist side by side on the same Windows 11 machine without colliding on configs, tasks, or firewall rules. However, Windows allows only one process to bind `127.0.0.1:53` at a time. If port 53 is already occupied, Event Horizon automatically enters a safe **`Pausiert (Port-Konflikt)`** fail-safe state without crashing.

### Interface Layout (`1240×820`, DPI-safe 100%–150%)
- **Header Bar:** Displays version (`v2.4.0`), Admin/Read-Only mode, primary controls (**Start All**, **Safe Rollback**, **Help**), and live metrics (*MTU · Ping · Handshake*).
- **Left Workspace (4 Scrollable Tabs):**
  1. **Dashboard** – Status indicators, tunnel selector, and Official WireGuard Service Sync.
  2. **VPN-Optimizer** – Binary-search Path MTU Discovery (PMTUD) and WireGuard protocol audit.
  3. **Event Horizon DNS** – Local self-learning AI DNS-Blackhole (`127.0.0.1:53`) with Online-SGD, QiML-QUBO & ADWIN Drift.
  4. **System & LAN** – Windows 11 tuning switches, 30s watchdog, and UAC-free Scheduled Task autostart.
- **Right Live Console:** Color-coded diagnostics log (`INFO`, `OK`, `WARN`, `ERROR`) with anonymized **Copy Log** (`[REDACTED]` for keys and local paths) and on-demand **Telemetry** IP check.

---

## 2. Tab 1: Dashboard & WireGuard Control

- **Official WireGuard Service Sync & Third-Party VPN Isolation:** Detects native `WireGuardTunnel$<Name>` services (including `.conf.dpapi` profiles), adopts active tunnels without disconnecting, and strictly isolates third-party VPN services (e.g., Malwarebytes `mbvpn`).
- **Global Reentrant `OperationLock`:** Prevents race conditions between boot sequence, watchdog, tunnel switching, and rollback.
- **Start All (Power + VPN):** Executes the deterministic 5-stage sequence (Max Power -> Physical NIC -> Firewall -> Gateway Check with ARP/TCP fallback after max 5 ICMP failures -> WireGuard & Live-MTU-Sync).
- **Safe Rollback:** Restores power plan, NIC power-saving properties, TCP autotuning, firewall rule (`Win11NetMaxAI_WireGuard_Out_UDP`), telemetry policy, and Windows DNS settings without touching WireGuard profiles.

---

## 3. Tab 2: Scientific VPN-Optimizer (PMTUD)

1. Select either your active tunnel or any local `.conf` file.
2. Keep **IPv6 Dual-Stack Reserve (80 B)** checked for DSL/dual-stack connections (or uncheck for pure IPv4 60 B overhead).
3. Click **Run Scientific Analysis (PMTUD + Audit)** to measure exact non-fragmenting path MTU (with anti-downward-spiral protection and strict **RFC 8200 `>= 1280 B`** floor), audit Keepalive/DNS/PresharedKey, and preview strictly **`[REDACTED]`** config output.
4. Click **Apply** to create an automatic `.conf.bak` backup and sync the live Wintun interface MTU.

---

## 4. Tab 3: Event Horizon DNS & Self-Learning Online-AI / QiML (v2.4.0)

### Local DNS Stub Resolver (`127.0.0.1:53`, Zero-MITM, Zero-Phone-Home)
- Disabled by default on startup. Clicking **Start Event Horizon (Port 53)** binds the local UDP/TCP stub resolver on `127.0.0.1:53`, saves original adapter DNS servers in `%LOCALAPPDATA%\Win11NetMaxAI\event_horizon_dns_backup.json`, and filters ads, trackers, CNAME cloaking, and DGA malware without installing Root CA certificates.
- **Modes:**
  - *Scientific (Zero-Breakage)*: Blocks blocklist hits, CNAME-cloaked trackers, and high-confidence AI threats (`score >= 0.90`); logs `0.60–0.89` as `AUDIT`.
  - *AI-Strict*: Blocks `score >= 0.60`.
  - *Emergency Kill-Switch*: Routes external domains to `0.0.0.0` while preserving LAN/router addresses (`fritz.box`, `*.local`). Includes a `maintenance_lock` grace period during planned tunnel restarts/rollbacks.
- **Encrypted Upstreams:** Quad9 DoH (`9.9.9.9`), Mullvad DoH, Cloudflare DoH (`1.1.1.1`), or **WireGuard Tunnel-DNS**.

### Self-Learning Online-AI & QiML Engine (100% Python Stdlib, Local CPU Only)
1. **10D Online-SGD:** Evaluates unknown domains in `< 2 ms` on the DNS hot path using 10 lexical/statistical features (Shannon entropy, consonant clusters, digit/hyphen ratios, subdomain depth, TLD risk, bigram surprisal, typo-squatting, etc.) with L2 regularization and weight clamping.
2. **Online Bigram Language Model (`OnlineBigramLanguageModel`):** Learns character transitions locally (Laplace-smoothed) to quantify domain randomness/surprisal.
3. **Quantum-Inspired Random-Fourier-Kernel Embedding (16D):** Nonlinear feature map $\phi(x) = \sqrt{2/D}\cos(\Omega x + b)$ approximating an RBF kernel with zero external ML dependencies.
4. **Asynchronous QUBO-SQA Feature Selector:** Periodically (or on demand via **Optimize QUBO Features Now**) runs Path-Integral Simulated Quantum Annealing off the hot path to select a compact, low-redundancy feature subset (minimum 4 active features).
5. **ADWIN Drift Detection:** Monitors sliding score distributions and adapts learning rates automatically on distribution drift.
6. **Anti-Poisoning Gate & Circuit-Breaker:**
   - **Anti-Poisoning:** Rejects adversarial/burst feedback manipulation and protects critical banking/system domains.
   - **Circuit-Breaker:** Automatically falls back to deterministic rules if error or latency budgets are exceeded.

### Interactive Controls
- **6-Cell KPI Telemetry Strip:** Displays *Swallowed*, *AI & CNAME Hits*, *Avg DNS Latency*, *Est. Savings / Rules*, *Self-Learning AI (Samples / Feedback)*, and *QiML-QUBO / ADWIN Drift*.
- **Offline AI Checker & 1-Click Learning Feedback:** Inspect any domain offline without binding port 53. Whitelisting or blocking a domain immediately updates the local model (`event_horizon_ai_model.json`).
- **Optimize QUBO Features Now / Reset AI Model:** Manually trigger an asynchronous QUBO-SQA pass or cleanly reset all learned weights, bigram counts, QUBO masks, and ADWIN state.

### Technical Boundaries
- Event Horizon operates strictly at the **DNS layer (`127.0.0.1:53`)**. Direct IP connections or browsers using built-in DNS-over-HTTPS (DoH) bypassing the OS resolver are outside DNS-layer visibility.
- **QiML** refers strictly to classical, CPU-executed quantum-inspired kernel and annealing algorithms—no quantum hardware and no cloud telemetry or remote training.

---

## 5. Maintenance, Crash Recovery & Clean Uninstall

- **Automatic Crash Recovery:** If Windows shuts down unexpectedly while Event Horizon is active, launching Win11 NetMax AI Edition automatically restores original DNS servers from `%LOCALAPPDATA%\Win11NetMaxAI\event_horizon_dns_backup.json`.
- **Clean Removal:** Click **Safe Rollback**, disable Autostart if enabled, run the uninstaller (which also checks `%LOCALAPPDATA%\Win11NetMaxAI\event_horizon_dns_backup.json`), and optionally remove `%LOCALAPPDATA%\Win11NetMaxAI\`.
