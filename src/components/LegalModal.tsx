// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus

import { useEffect } from 'react';
import { ShieldAlert, Scale, Lock, FileText, X } from 'lucide-react';

interface LegalModalProps {
  open: boolean;
  requiresAck: boolean;
  onAcknowledge: () => void;
  onClose: () => void;
}

const LEGAL_SECTIONS = [
  {
    icon: Scale,
    title: '1. Lizenz',
    body: 'MIT © 2026 Tiktakticus (Open Source, ohne Gewährleistung / „AS IS“). Repository: https://github.com/Tiktakticus/<REPO> — Drittanbieter-Lizenzen siehe THIRD_PARTY_NOTICES.md.',
  },
  {
    icon: FileText,
    title: '2. Markenabgrenzung',
    body: '„WireGuard“ ist eine eingetragene Marke von Jason A. Donenfeld. NetMax ist ein unabhängiges Open-Source-Projekt und steht in keiner offiziellen Verbindung zu WireGuard oder Microsoft/Windows.',
  },
  {
    icon: ShieldAlert,
    title: '3. Admin- & Systemeingriff-Warnung',
    body: 'Änderungen an lokalen Netzwerk-, Adapter- und WireGuard-Konfigurationen (teilweise mit Windows-Administratorrechten / UAC) erfolgen auf eigene Gefahr. Vor Änderungen wird eine Sicherung bestehender .conf-Dateien und Netzwerkeinstellungen empfohlen.',
  },
  {
    icon: Lock,
    title: '4. Einsatzbereich & Datenschutz',
    body: 'Ausschließlich für eigene oder ausdrücklich autorisierte Systeme und Netzwerke. Rein lokale Verarbeitung, keine Telemetrie, kein Versand von Schlüsseln oder IPs an Dritte; Logs werden bereinigt (sanitize_log_text).',
  },
];

export function LegalModal({
  open,
  requiresAck,
  onAcknowledge,
  onClose,
}: LegalModalProps) {
  useEffect(() => {
    if (!open || requiresAck) return;
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, [open, requiresAck, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="legal-modal-title"
    >
      <div className="w-full max-w-2xl overflow-hidden rounded-xl border border-slate-700/80 bg-[#111827] shadow-2xl">
        <div className="flex items-start justify-between gap-4 border-b border-slate-800 px-6 py-4">
          <div>
            <p className="font-mono text-xs uppercase tracking-wider text-blue-400">
              Rechtliche Hinweise & Lizenz
            </p>
            <h2
              id="legal-modal-title"
              className="mt-1 text-lg font-bold tracking-tight text-slate-100"
            >
              Win11 NetMax Pro // WireGuard Unified Edition
            </h2>
          </div>
          {!requiresAck && (
            <button
              type="button"
              onClick={onClose}
              aria-label="Rechtsdialog schließen"
              className="rounded-lg p-1.5 text-slate-400 transition hover:bg-slate-800 hover:text-slate-100"
            >
              <X className="h-5 w-5" />
            </button>
          )}
        </div>

        <div className="max-h-[70vh] space-y-3 overflow-y-auto px-6 py-5">
          {LEGAL_SECTIONS.map(({ icon: Icon, title, body }) => (
            <div
              key={title}
              className="rounded-lg border border-slate-800 bg-[#182235] p-4"
            >
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                <Icon className="h-4 w-4 shrink-0 text-blue-400" />
                <span>{title}</span>
              </div>
              <p className="mt-1.5 text-xs leading-relaxed text-slate-300">
                {body}
              </p>
            </div>
          ))}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-800 bg-[#0D1424] px-6 py-4">
          <span className="font-mono text-[11px] text-slate-400">
            MIT © 2026 Tiktakticus · Kein offizielles WireGuard®-Produkt
          </span>
          {requiresAck ? (
            <button
              type="button"
              onClick={onAcknowledge}
              className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white transition hover:bg-blue-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-400"
            >
              Hinweise verstanden & fortfahren
            </button>
          ) : (
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg bg-slate-800 px-4 py-2 text-xs font-semibold text-slate-100 transition hover:bg-slate-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-400"
            >
              Schließen
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
