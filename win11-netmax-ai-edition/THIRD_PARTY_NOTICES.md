# Third-Party Notices & Trademark Disclaimers

Dieses Dokument listet die verwendeten bzw. optional unterstützten Drittanbieter-Komponenten sowie Markenhinweise für **Win11 NetMax AI Edition // WireGuard & Event Horizon (v2.4.0)** (`MIT License`, `Copyright (c) 2026 Tiktakticus`, Repository: `https://github.com/Tiktakticus/win11-netmax-ai-edition`) auf.

---

## 1. Windows-11-Desktop-Suite (`win11_suite/`)

| Komponente | Zweck | Lizenz |
| :--- | :--- | :--- |
| **Python 3** | Laufzeitumgebung, Standardbibliothek & 100 % Stdlib-KI/QiML-Kern (`math`, `random`, `json`, `threading`, `unittest`, `tkinter`) | PSF License |
| **CustomTkinter** | Modernes Dark-Theme-GUI-Framework auf Tkinter-Basis | MIT License |
| **psutil** | Lokale Netzwerkadapter- & System-Abfragen | BSD-3-Clause License |
| **Pillow (PIL)** | Erzeugung des System-Tray-Status-Icons | MIT-CMU / HPND License |
| **pystray** | Windows-System-Tray-Integration | LGPL-3.0 License |
| **PyInstaller** *(optional, nur Build)* | Erstellung der lokalen Standalone-EXE via `1_KLICK_BUILD_EXE.bat` / `build-exe/BUILD_EXE.bat` | GPL-2.0 mit Bootloader-Ausnahme |
| **Inno Setup 6** *(optional, nur Build)* | Erstellung des Windows-Installers (`Win11_NetMax_AI_v2.4.0_Setup_x64.exe`) | Inno Setup License |

> Hinweis: Der selbstlernende Online-KI- & QiML-Kern (`event_horizon_dns.py`) benötigt **keine** externen ML-Drittpakete. Vollständige Lizenztexte installierter Python-Pakete liegen jeweils in `.venv_build/Lib/site-packages/*.dist-info/LICENSE`.

---

## 2. Markenhinweise (Trademarks)

- **„WireGuard“** ist eine eingetragene Marke von Jason A. Donenfeld.
- **„Windows“** und **„Windows 11“** sind Marken der Microsoft Corporation.
- **Win11 NetMax AI Edition // WireGuard & Event Horizon** ist ein unabhängiges, privates, nicht-kommerzielles Open-Source-Projekt von Tiktakticus und steht in keiner offiziellen Verbindung zu WireGuard oder Microsoft Corporation.
