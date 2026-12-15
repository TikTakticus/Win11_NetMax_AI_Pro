# Third-Party Notices, Blocklist Credits & Trademark Disclaimers

Dieses Dokument listet sämtliche tatsächlich verwendeten bzw. optional unterstützten Drittanbieter-Komponenten, Build-Werkzeuge, optionalen Blocklisten-Formate sowie Markenhinweise für **Win11 NetMax Pro // WireGuard Unified Edition (v2.2.0)** (`MIT License`, `Copyright (c) 2026 Tiktakticus`, Repository: `https://github.com/Tiktakticus/<REPO>`) auf.

---

## 1. Windows-11-Desktop-Suite (`win11_suite/`)

| Komponente | Zweck | Lizenz |
| :--- | :--- | :--- |
| **Python 3** | Laufzeitumgebung & Standardbibliothek (`tkinter`, `socket`, `ssl`, `subprocess`, `unittest`, `urllib`) | PSF License |
| **CustomTkinter** | Modernes Dark-Theme-GUI-Framework auf Tkinter-Basis | MIT License |
| **psutil** | Lokale Netzwerkadapter-, Prozess- & System-Abfragen | BSD-3-Clause License |
| **Pillow (PIL)** | Erzeugung des System-Tray-Status-Icons & Multi-Size-`.ico`-Generierung | MIT-CMU / HPND License |
| **pystray** | Windows-System-Tray-Integration | LGPL-3.0 License |

## 2. Optionale Build- & Packaging-Werkzeuge (nur bei lokaler Kompilierung)

| Werkzeug | Zweck | Lizenz |
| :--- | :--- | :--- |
| **Nuitka** *(primärer Compiler in `build-exe/`)* | Kompilierung der Standalone-EXE ohne UPX | Apache-2.0 License |
| **PyInstaller** *(Fallback / `1_KLICK_BUILD_EXE.bat`)* | Erstellung der Standalone-EXE (`--noupx`) | GPL-2.0 mit Bootloader-Ausnahme |
| **Inno Setup 6** *(optional)* | Erstellung des Windows-Installers (`Setup_x64.exe`) | Inno Setup License |

## 3. Companion-Web-App (`src/`)

| Paket | Zweck | Lizenz |
| :--- | :--- | :--- |
| **React / React DOM** | UI-Komponenten-Framework | MIT License |
| **Vite / @vitejs/plugin-react** | Build-Tool & Entwicklungsserver | MIT License |
| **Tailwind CSS / @tailwindcss/vite** | Utility-CSS-Styling | MIT License |
| **lucide-react** | Open-Source-Vektor-Icons | ISC License |
| **motion** | UI-Übergänge | MIT License |
| **TypeScript / esbuild / tsx** | Typprüfung & Build-Toolchain | Apache-2.0 / MIT License |

## 4. Event Horizon DNS – Optionale Upstream-Resolver & Lokale Listenformate
- **Verschlüsselte DoH-Upstreams (nur auf explizite Nutzerwahl aktiv):** Quad9 (`9.9.9.9`), Mullvad DNS (`dns.mullvad.net`), Cloudflare (`1.1.1.1`). Es besteht keine geschäftliche Verbindung zu diesen Anbietern.
- **Lokale Hosts-/Domain-Listen:** Benutzer können eigene kompatible Hosts- oder Domain-Listen (z. B. kuratierte Open-Source-Blocklisten wie StevenBlack, OISD oder HaGeZi) offline importieren; es sind keine urheberrechtlich geschützten Fremd-Blocklisten im Repository eingebettet.

---

## 5. Markenhinweise (Trademarks)
- **„WireGuard®“** ist eine eingetragene Marke von Jason A. Donenfeld.
- **„Windows®“**, **„Windows 11®“** und **„Microsoft®“** sind Marken der Microsoft Corporation.
- **„FRITZ!Box®“** ist eine eingetragene Marke der AVM GmbH.
- **Win11 NetMax Pro // WireGuard Unified Edition** ist ein unabhängiges, privates, nicht-kommerzielles Open-Source-Projekt von Tiktakticus ohne geschäftliche Verbindung zu den genannten Markeninhabern. Es werden keine geschützten Dritt-Logos verwendet.
