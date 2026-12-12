// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus

import { Download } from 'lucide-react';
import { SuiteFile, downloadTextFile } from '../data/suiteFiles';

interface BuildGuideViewProps {
  files: SuiteFile[];
  onExportAll: () => void;
}

const BUILD_STEPS = [
  {
    num: '01',
    title: 'Dateien in einem Windows-11-Ordner ablegen',
    detail:
      'Speichere alle Repo-Dateien gemeinsam in einem leeren Ordner, z. B. %USERPROFILE%\\Win11_NetMax_Pro\\. Beim ersten Start erzeugt die App ihre lokale user_config.json automatisch unter %LOCALAPPDATA%\\Win11NetMaxPro\\.',
  },
  {
    num: '02',
    title: '1_KLICK_BUILD_EXE.bat per Doppelklick ausführen',
    detail:
      'Das Build-Skript prüft Python 3.10+, erstellt ein isoliertes lokales .venv_build, installiert ausschließlich die 5 Minimalpakete aus requirements.txt, ermittelt automatisch den CustomTkinter-Asset-Pfad und kompiliert Win11_NetMax_WireGuard_Pro.exe mit --onefile --noconsole --uac-admin.',
  },
  {
    num: '03',
    title: 'Standalone-EXE starten & Tunnel wählen',
    detail:
      'Starte Win11_NetMax_WireGuard_Pro.exe (einmalige UAC-Bestätigung). Wähle im WireGuard-Kontrollzentrum deinen bestehenden Dienst oder importiere deine FRITZ!Box-.conf-Datei direkt per Klick. MTU = 1360 wird automatisch geprüft.',
  },
  {
    num: '04',
    title: 'Vollautomatischen Windows-Start ohne UAC-Popup aktivieren',
    detail:
      'Aktiviere in der App den Schalter „Autostart mit Max Power & WireGuard aktivieren“. Die App registriert sich über die Windows-Aufgabenplanung (AtLogOn, RunLevel Highest, --autostart --minimized) und startet ab dem nächsten Login geräuschlos minimiert im System-Tray.',
  },
];

export function BuildGuideView({ files, onExportAll }: BuildGuideViewProps) {
  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 rounded-xl border border-slate-800 bg-[#111827] p-6 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-100 text-balance">
            1-Klick-Build zur Standalone-EXE (Win11_NetMax_WireGuard_Pro.exe)
          </h1>
          <p className="mt-1.5 max-w-2xl text-sm text-slate-300">
            Alle CustomTkinter-Themes, System-Tray-Module und Administrator-Manifeste werden über
            PyInstaller in eine einzige portierbare Windows-11-EXE gebündelt.
          </p>
        </div>

        <button
          type="button"
          onClick={onExportAll}
          className="inline-flex h-10 items-center gap-2 rounded-lg bg-blue-600 px-4 text-xs font-semibold text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0"
        >
          <Download className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Komplettpaket herunterladen</span>
        </button>
      </div>

      {/* Schritt-für-Schritt Liste */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {BUILD_STEPS.map((step) => (
          <div
            key={step.num}
            className="rounded-xl border border-slate-800 bg-[#111827] p-5"
          >
            <div className="flex items-baseline gap-3">
              <span className="font-mono text-sm font-semibold text-blue-400 tabular-nums">
                {step.num}.
              </span>
              <h2 className="text-sm font-semibold text-slate-100">{step.title}</h2>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-400">{step.detail}</p>
          </div>
        ))}
      </div>

      {/* Einzeln ladbare Dateien + CLI-Parameter Referenz */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <section className="rounded-xl border border-slate-800 bg-[#111827] p-5">
          <h2 className="text-base font-semibold text-slate-100">Einzeldateien exportieren</h2>
          <div className="mt-3 divide-y divide-slate-800">
            {files.map((file) => (
              <div
                key={file.id}
                className="flex items-center justify-between gap-4 py-3 first:pt-0 last:pb-0"
              >
                <div className="min-w-0">
                  <p className="font-mono text-xs font-semibold text-slate-100">
                    {file.filename}
                  </p>
                  <p className="mt-0.5 truncate text-xs text-slate-400">{file.summary}</p>
                </div>
                <button
                  type="button"
                  onClick={() => downloadTextFile(file.filename, file.content)}
                  className="inline-flex h-8 shrink-0 items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700 whitespace-nowrap"
                >
                  <Download className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Laden</span>
                </button>
              </div>
            ))}
          </div>
        </section>

        <section className="rounded-xl border border-slate-800 bg-[#111827] p-5">
          <h2 className="text-base font-semibold text-slate-100">
            Start-Parameter & Aufgabenplanung
          </h2>
          <dl className="mt-3 divide-y divide-slate-800 text-xs">
            <div className="py-2.5 first:pt-0">
              <dt className="font-mono font-semibold text-blue-400">--autostart</dt>
              <dd className="mt-1 text-slate-400">
                Führt beim Start vollautomatisch und ohne Benutzer-Klick die Stufen 1 bis 5 gemäß{' '}
                <code className="font-mono text-slate-200">config.json</code> aus.
              </dd>
            </div>
            <div className="py-2.5">
              <dt className="font-mono font-semibold text-blue-400">--minimized</dt>
              <dd className="mt-1 text-slate-400">
                Startet direkt minimiert ins Windows-System-Tray mit Live-Status-Tooltip; Doppelklick
                öffnet das Dark-Theme-Dashboard.
              </dd>
            </div>
            <div className="py-2.5 last:pb-0">
              <dt className="font-mono font-semibold text-emerald-400">
                Register-ScheduledTask (-RunLevel Highest)
              </dt>
              <dd className="mt-1 text-slate-400">
                Registriert die Aufgabe{' '}
                <code className="font-mono text-slate-200">
                  Win11_NetMax_WireGuard_Pro_Autostart
                </code>{' '}
                für den aktuellen Benutzer beim Trigger <code className="font-mono text-slate-200">AtLogOn</code>{' '}
                mit vollen Administratorrechten ohne UAC-Abfrage.
              </dd>
            </div>
          </dl>
        </section>
      </div>
    </div>
  );
}
