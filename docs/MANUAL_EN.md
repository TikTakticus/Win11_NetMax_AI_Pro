<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (c) 2026 Tiktakticus -->

# User Manual (English) – Win11 NetMax Pro // WireGuard Unified Edition (v2.2.0)

Repository: `https://github.com/Tiktakticus/<REPO>`  
License: MIT License · Privacy: 100% Local, Zero-Phone-Home, Zero-MITM

---

## 1. Overview & Interface Layout
**Win11 NetMax Pro // WireGuard Unified Edition** uses a DPI-safe (100%–150%) dark-theme split layout (`1240×820`):
- **Header Bar:** Displays version, Admin/Read-Only status, primary controls (**Start All**, **Safe Rollback**, **Help**), and live metrics (*MTU · Ping · Handshake*).
- **Left Workspace (4 Scrollable Tabs):**
  1. **Dashboard** – Status indicators, tunnel selector, and Official WireGuard Service Sync controls.
  2. **VPN-Optimizer** – Binary-search Path MTU Discovery (PMTUD) and WireGuard protocol audit.
  3. **Event Horizon DNS** – 100% local offline AI DNS-Blackhole (`127.0.0.1:53`).
  4. **System & LAN** – Fine-grained Windows 11 tuning switches, 30s watchdog, and UAC-free Scheduled Task autostart.
- **Right Live Console:** Color-coded diagnostics log (`INFO`, `OK`, `WARN`, `ERROR`) with anonymized **Copy Log** (redacts keys and user profile paths) and on-demand **Telemetry** IP check.

---

## 2. Tab 1: Dashboard & WireGuard Control
- **Official WireGuard Service Sync:** Automatically detects native `WireGuardTunnel$<Name>` services (including `.conf.dpapi` profiles), adopts running tunnels without disconnecting, and keeps the official green WireGuard tray icon synchronized.
- **Start All (Power + VPN):** Executes the deterministic 5-stage sequence (Max Power -> Physical NIC -> Firewall -> ICMP Gateway check -> WireGuard & Live-MTU-Sync).
- **Safe Rollback:** Restores power plan, NIC power-saving properties, TCP autotuning, custom firewall rule, telemetry policy, and Windows DNS settings without touching your WireGuard profiles.

---

## 3. Tab 2: Scientific VPN-Optimizer (PMTUD)
1. Select either your active tunnel or any local `.conf` file.
2. Keep **IPv6 Dual-Stack Reserve (80 B)** checked for DSL/FRITZ!Box or dual-stack lines (or uncheck for pure IPv4 60 B overhead).
3. Click **Run Scientific Analysis (PMTUD + Audit)** to measure exact non-fragmenting path MTU, inspect Keepalive/DNS/PresharedKey findings, and preview strictly **`[REDACTED]`** config output.
4. Click **Apply** to automatically create a `.conf.bak` backup and sync the live interface MTU.

---

## 4. Tab 3: Event Horizon AI DNS-Blackhole
- **Local & Zero-MITM:** Disabled by default on startup (Zero-Phone-Home). Clicking **Start Event Horizon (Port 53)** binds a local UDP/TCP stub resolver on `127.0.0.1:53`, persists a crash-safe DNS adapter backup (`%LOCALAPPDATA%\Win11NetMaxPro\event_horizon_dns_backup.json`), and filters trackers/ads/DGA malware without installing any Root CA certificates.
- **Modes:**
  - *Scientific (Zero-Breakage)*: Blocks blocklist hits, CNAME-cloaked trackers, and high-confidence AI threats (`score >= 0.90`); flags `0.60–0.89` as `AUDIT` without breaking sites.
  - *AI-Strict*: Blocks `score >= 0.60`.
  - *Emergency Kill-Switch*: Routes all external domains to `0.0.0.0` while preserving LAN/router addresses (`fritz.box`, `*.local`).
- **Encrypted Upstreams:** Quad9 DoH (`9.9.9.9`), Mullvad DoH, Cloudflare DoH (`1.1.1.1`), or **WireGuard Tunnel-DNS** (zero DNS leaks).
- **Offline AI Checker & 1-Click Rescue:** Inspect any domain offline (Shannon entropy, DGA ratio, typo-squatting, Punycode) and whitelist false positives in one click.

---

## 5. Maintenance, Crash Recovery & Uninstall
- **Automatic Crash Recovery:** If Windows loses power while Event Horizon is active, launching Win11 NetMax Pro automatically restores your backed-up DNS servers from `event_horizon_dns_backup.json`.
- **Clean Removal:** Click **Safe Rollback**, disable Autostart if enabled, run the uninstaller (which also restores any leftover DNS backup automatically), and optionally delete `%LOCALAPPDATA%\Win11NetMaxPro\`.
