// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus

import { useMemo, useState } from 'react';
import { Check, Copy, Download, Search } from 'lucide-react';
import { SUITE_APP_VERSION, SuiteFile, downloadTextFile } from '../data/suiteFiles';

interface SourceCodeViewProps {
  files: SuiteFile[];
  selectedFileId: SuiteFile['id'];
  onSelectFile: (id: SuiteFile['id']) => void;
  onExportAll: () => void;
}

export function SourceCodeView({
  files,
  selectedFileId,
  onSelectFile,
  onExportAll,
}: SourceCodeViewProps) {
  const [searchTerm, setSearchTerm] = useState('');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const activeFile = files.find((f) => f.id === selectedFileId) ?? files[0];

  const lines = useMemo(() => activeFile.content.split('\n'), [activeFile.content]);

  const matchingLineIndices = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    if (!q) return null;
    const set = new Set<number>();
    lines.forEach((line, idx) => {
      if (line.toLowerCase().includes(q)) {
        set.add(idx);
      }
    });
    return set;
  }, [lines, searchTerm]);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(activeFile.content);
      setCopiedId(activeFile.id);
      setTimeout(() => setCopiedId(null), 1800);
    } catch {
      // Clipboard blocked
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col gap-4 rounded-xl border border-slate-800 bg-[#111827] p-5 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <h1 className="text-xl font-bold tracking-tight text-slate-100">
            Produktionsreife Quelldateien
          </h1>
          <p className="mt-1 text-xs text-slate-400">
            Live aus win11_suite/ geladen (v{SUITE_APP_VERSION})
            <span aria-hidden="true" className="mx-2 text-slate-600">·</span>
            Vollständig, fehlerbehandelt und direkt lauffähig auf Windows 11
          </p>
        </div>

        <button
          type="button"
          onClick={onExportAll}
          className="inline-flex h-10 items-center gap-2 rounded-lg bg-blue-600 px-4 text-xs font-semibold text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0"
        >
          <Download className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Alle {files.length} Dateien herunterladen</span>
        </button>
      </div>

      {/* Datei-Auswahlleiste (interaktive Segmented Tabs) */}
      <div className="rounded-xl border border-slate-800 bg-[#111827]">
        <div className="flex flex-col gap-3 border-b border-slate-800 p-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-wrap items-center gap-1.5 rounded-lg bg-[#0B111E] p-1">
            {files.map((file) => {
              const isSelected = file.id === activeFile.id;
              return (
                <button
                  key={file.id}
                  type="button"
                  onClick={() => {
                    onSelectFile(file.id);
                    setSearchTerm('');
                  }}
                  className={`rounded-md px-3 py-1.5 font-mono text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                    isSelected
                      ? 'bg-blue-600 text-white'
                      : 'text-slate-400 hover:text-slate-100'
                  }`}
                >
                  {file.filename}
                </button>
              );
            })}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search
                className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500"
                aria-hidden="true"
              />
              <input
                type="text"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Im Code suchen..."
                aria-label="Im Quellcode suchen"
                className="h-9 w-52 rounded-lg border border-slate-700 bg-[#0B111E] pl-8 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
              />
            </div>

            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700 whitespace-nowrap"
            >
              {copiedId === activeFile.id ? (
                <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
              ) : (
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              <span>{copiedId === activeFile.id ? 'Kopiert' : 'Kopieren'}</span>
            </button>

            <button
              type="button"
              onClick={() => downloadTextFile(activeFile.filename, activeFile.content)}
              className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700 whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Datei speichern</span>
            </button>
          </div>
        </div>

        {/* Metadaten-Zeile ohne Pill-Boxen */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-[#0F1729] px-5 py-2.5 text-xs text-slate-400">
          <span>{activeFile.summary}</span>
          <span className="font-mono tabular-nums text-slate-300">
            {lines.length} Zeilen
            <span aria-hidden="true" className="mx-2 text-slate-600">·</span>
            {(new Blob([activeFile.content]).size / 1024).toFixed(1)} KB
            {matchingLineIndices && (
              <>
                <span aria-hidden="true" className="mx-2 text-slate-600">·</span>
                <span className="text-blue-400">{matchingLineIndices.size} Treffer</span>
              </>
            )}
          </span>
        </div>

        {/* Code-Container */}
        <div className="max-h-[680px] overflow-auto bg-[#070C16] p-4 font-mono text-xs leading-6">
          <table className="w-full border-collapse">
            <tbody>
              {lines.map((line, idx) => {
                const isMatch = matchingLineIndices?.has(idx) ?? false;
                if (matchingLineIndices && !isMatch) {
                  return null;
                }
                return (
                  <tr
                    key={idx}
                    className={isMatch ? 'bg-blue-950/60' : 'hover:bg-slate-900/60'}
                  >
                    <td className="w-12 select-none pr-4 text-right text-slate-600 tabular-nums align-top">
                      {idx + 1}
                    </td>
                    <td className="whitespace-pre text-slate-200">{line || ' '}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {matchingLineIndices && matchingLineIndices.size === 0 && (
            <p className="py-8 text-center text-sm text-slate-400">
              Keine Treffer für „{searchTerm}“ in {activeFile.filename}.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
