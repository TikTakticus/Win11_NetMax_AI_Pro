// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus

import { BOOT_STAGES, NetMaxConfig } from '../data/suiteFiles';

interface ArchitectureViewProps {
  config: NetMaxConfig;
}

export function ArchitectureView({ config }: ArchitectureViewProps) {
  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-800 bg-[#111827] p-6">
        <h1 className="text-xl font-bold tracking-tight text-slate-100 text-balance">
          Deterministische 5-Stufen-Boot-Sequenz ohne Race-Conditions
        </h1>
        <p className="mt-2 max-w-3xl text-sm leading-relaxed text-slate-300">
          Beim Windows-Login über die Aufgabenplanung (RunLevel Highest, Parameter{' '}
          <code className="font-mono text-slate-100">--autostart --minimized</code>) serialisiert ein
          thread-sicherer Mutex sowie ein Operations-Lock sämtliche Stufen exakt in dieser festen
          Reihenfolge. Kein WireGuard-Dienst startet verfrüht, bevor Stromprofil, physischer LAN-Adapter,
          Firewall-Ausnahme und Standard-Gateway real verifiziert wurden.
        </p>
      </div>

      <div className="divide-y divide-slate-800 overflow-hidden rounded-xl border border-slate-800 bg-[#111827]">
        {BOOT_STAGES.map((stage) => {
          const isEnabled = stage.configKey ? Boolean(config[stage.configKey]) : true;
          return (
            <article key={stage.stage} className="p-6">
              <div className="flex flex-wrap items-baseline justify-between gap-4">
                <h2 className="text-base font-semibold text-slate-100">
                  <span className="mr-2 font-mono text-blue-400 tabular-nums">
                    0{stage.stage}.
                  </span>
                  {stage.title}
                </h2>
                <div className="text-xs text-slate-400">
                  <span>{stage.guard}</span>
                  <span aria-hidden="true" className="mx-2 text-slate-600">·</span>
                  <span
                    className={`font-mono font-semibold ${
                      isEnabled ? 'text-emerald-400' : 'text-amber-400'
                    }`}
                  >
                    {isEnabled ? 'IM AUTOSTART AKTIV' : 'DEAKTIVIERT'}
                  </span>
                </div>
              </div>

              <p className="mt-2.5 max-w-4xl text-sm leading-relaxed text-slate-300">
                {stage.description}
              </p>

              <div className="mt-4 overflow-x-auto rounded-lg border border-slate-800 bg-[#070C16] p-3.5">
                <pre className="font-mono text-xs leading-6 text-slate-300">
                  {stage.commands.join('\n')}
                </pre>
              </div>
            </article>
          );
        })}
      </div>

      <section className="rounded-xl border border-slate-800 bg-[#111827] p-6">
        <h2 className="text-base font-semibold text-slate-100">
          Schutzmechanismen gegen typische Windows-11-Ausfälle
        </h2>
        <div className="mt-4 grid grid-cols-1 gap-6 md:grid-cols-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Sprachunabhängige NIC-Prüfung
            </h3>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
              Statt deutsch- oder englischsprachiger Anzeigenamen werden ausschließlich die
              treiberfesten Registry-Keywords{' '}
              <code className="font-mono text-slate-200">
                *EEE, EEE, GreenEthernet, PowerSavingMode, AdvancedEEE, GigaLite
              </code>{' '}
              ausgewertet. Ein Adapter-Neustart erfolgt ausschließlich dann, wenn mindestens ein
              Wert tatsächlich geändert wurde.
            </p>
          </div>

          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Localhost & Systemintegrität
            </h3>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
              Lokaler Loopback-Verkehr (<code className="font-mono text-slate-200">127.0.0.1</code>{' '}
              / <code className="font-mono text-slate-200">localhost</code> für Ollama und lokale
              Dashboards), Windows Update (<code className="font-mono text-slate-200">wuauserv</code>)
              sowie Microsoft Defender bleiben vollständig unangetastet.
            </p>
          </div>

          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Single-Instance & PowerShell-Sicherheit
            </h3>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
              Ein benannter Windows-Mutex verhindert Doppelstarts beim Login. Alle PowerShell-Aufrufe
              laufen per <code className="font-mono text-slate-200">-EncodedCommand</code> (UTF-16LE
              Base64) mit <code className="font-mono text-slate-200">CREATE_NO_WINDOW</code> — null
              flackernde Konsolenfenster und null Escaping-Fehler.
            </p>
          </div>
        </div>
      </section>
    </div>
  );
}
