# Third-Party Notices & Trademark Disclaimers

Dieses Dokument listet die verwendeten bzw. optional unterstützten Drittanbieter-Komponenten sowie Markenhinweise für **Win11 NetMax Pro // WireGuard Unified Edition** (`MIT License`, `Copyright (c) 2026 Tiktakticus`, Repository: `https://github.com/Tiktakticus/<REPO>`) auf.

---

## 1. Windows-11-Desktop-Suite (`win11_suite/`)

| Komponente | Zweck | Lizenz |
| :--- | :--- | :--- |
| **Python 3** | Laufzeitumgebung & Standardbibliothek (`unittest`, `subprocess`, `tkinter`) | PSF License |
| **CustomTkinter** | Modernes Dark-Theme-GUI-Framework auf Tkinter-Basis | MIT License |
| **psutil** | Lokale Netzwerkadapter- & System-Abfragen | BSD-3-Clause License |
| **Pillow (PIL)** | Erzeugung des System-Tray-Status-Icons | MIT-CMU / HPND License |
| **pystray** | Windows-System-Tray-Integration | LGPL-3.0 License |
| **PyInstaller** *(optional, nur Build)* | Erstellung der lokalen Standalone-EXE via `1_KLICK_BUILD_EXE.bat` | GPL-2.0 mit Bootloader-Ausnahme |

---

## 2. Companion-Web-App (`src/`)

| Paket | Zweck | Lizenz |
| :--- | :--- | :--- |
| **React / React DOM** | UI-Komponenten-Framework | MIT License |
| **Vite / @vitejs/plugin-react** | Build-Tool & Entwicklungsserver | MIT License |
| **Tailwind CSS / @tailwindcss/vite** | Utility-CSS-Styling | MIT License |
| **lucide-react** | Open-Source-Vektor-Icons | ISC License |
| **motion** | UI-Übergänge | MIT License |
| **TypeScript / esbuild / tsx** | Typprüfung & Build-Toolchain | Apache-2.0 / MIT License |

> Hinweis: Sämtliche vollständigen Lizenztexte der installierten npm- bzw. Python-Pakete liegen jeweils in den Paket-Metadaten (`node_modules/<paket>/LICENSE` bzw. `.venv_build/Lib/site-packages/*.dist-info/LICENSE`).

---

## 3. Markenhinweise (Trademarks)

- **„WireGuard“** ist eine eingetragene Marke von Jason A. Donenfeld.
- **„Windows“** und **„Windows 11“** sind Marken der Microsoft Corporation.
- **Win11 NetMax Pro // WireGuard Unified Edition** ist ein unabhängiges, privates, nicht-kommerzielles Open-Source-Projekt von Tiktakticus und steht in keiner offiziellen Verbindung zu WireGuard oder Microsoft Corporation.
