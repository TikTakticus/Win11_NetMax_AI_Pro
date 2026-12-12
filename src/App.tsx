// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus

import { useMemo, useState } from 'react';
import { TopBar, ActiveTab } from './components/TopBar';
import { DashboardView } from './components/DashboardView';
import { ArchitectureView } from './components/ArchitectureView';
import { SourceCodeView } from './components/SourceCodeView';
import { BuildGuideView } from './components/BuildGuideView';
import { LegalModal } from './components/LegalModal';
import {
  INITIAL_CONFIG,
  NetMaxConfig,
  SuiteFile,
  buildSuiteFiles,
  downloadTextFile,
} from './data/suiteFiles';

const STORAGE_KEY = 'win11_netmax_pro_config_v2';
const LEGAL_ACK_KEY = 'win11_netmax_pro_legal_ack_v1';

function loadSavedConfig(): NetMaxConfig {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return INITIAL_CONFIG;
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object') {
      return { ...INITIAL_CONFIG, ...parsed };
    }
  } catch {
    // Ignore storage errors
  }
  return INITIAL_CONFIG;
}

function hasAcknowledgedLegal(): boolean {
  try {
    return localStorage.getItem(LEGAL_ACK_KEY) === 'accepted';
  } catch {
    return false;
  }
}

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('dashboard');
  const [selectedFileId, setSelectedFileId] = useState<SuiteFile['id']>('app');
  const [config, setConfig] = useState<NetMaxConfig>(() => loadSavedConfig());
  const [autostartEnabled, setAutostartEnabled] = useState<boolean>(true);
  const [exportNotice, setExportNotice] = useState<string | null>(null);
  const [legalAcked, setLegalAcked] = useState<boolean>(() => hasAcknowledgedLegal());
  const [legalModalOpen, setLegalModalOpen] = useState<boolean>(() => !hasAcknowledgedLegal());

  const files = useMemo(() => buildSuiteFiles(config), [config]);

  const handleAcknowledgeLegal = () => {
    try {
      localStorage.setItem(LEGAL_ACK_KEY, 'accepted');
    } catch {
      // Ignore storage errors
    }
    setLegalAcked(true);
    setLegalModalOpen(false);
  };

  const handleUpdateConfig = (patch: Partial<NetMaxConfig>) => {
    setConfig((prev) => {
      const next = { ...prev, ...patch };
      try {
        localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
      } catch {
        // Ignore storage quota errors
      }
      return next;
    });
  };

  const handleExportAll = () => {
    files.forEach((file, index) => {
      setTimeout(() => {
        downloadTextFile(file.filename, file.content);
      }, index * 180);
    });
    setExportNotice(
      'Download gestartet: Alle Suite-Dateien inkl. Skripte, Lizenz- und Sicherheitsdokumentation.'
    );
    setTimeout(() => setExportNotice(null), 4500);
  };

  const handleOpenSourceTab = (fileId: SuiteFile['id']) => {
    setSelectedFileId(fileId);
    setActiveTab('source');
  };

  return (
    <div className="flex min-h-screen flex-col bg-[#0B111E] text-[#E5EDF7]">
      <TopBar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        onExportAll={handleExportAll}
      />

      {exportNotice && (
        <div
          role="status"
          className="border-b border-emerald-800/70 bg-emerald-950/60 px-6 py-2.5 text-center text-xs font-medium text-emerald-200"
        >
          {exportNotice}
        </div>
      )}

      <main className="mx-auto w-full max-w-[1360px] flex-1 px-6 py-6">
        {activeTab === 'dashboard' && (
          <DashboardView
            config={config}
            onUpdateConfig={handleUpdateConfig}
            autostartEnabled={autostartEnabled}
            onToggleAutostart={setAutostartEnabled}
            onOpenSourceTab={handleOpenSourceTab}
          />
        )}

        {activeTab === 'architecture' && <ArchitectureView config={config} />}

        {activeTab === 'source' && (
          <SourceCodeView
            files={files}
            selectedFileId={selectedFileId}
            onSelectFile={setSelectedFileId}
            onExportAll={handleExportAll}
          />
        )}

        {activeTab === 'build' && (
          <BuildGuideView files={files} onExportAll={handleExportAll} />
        )}
      </main>

      <footer className="border-t border-slate-800/90 bg-[#090E1A]">
        <div className="mx-auto flex max-w-[1360px] flex-wrap items-center justify-between gap-3 px-6 py-3.5 text-xs text-slate-400">
          <span>
            MIT © 2026 Tiktakticus · Kein offizielles WireGuard®-Produkt · Nutzung auf eigene Gefahr
          </span>
          <button
            type="button"
            onClick={() => setLegalModalOpen(true)}
            className="font-semibold text-blue-400 transition hover:text-blue-300 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-500"
          >
            Rechtliches / Lizenz
          </button>
        </div>
      </footer>

      <LegalModal
        open={legalModalOpen}
        requiresAck={!legalAcked}
        onAcknowledge={handleAcknowledgeLegal}
        onClose={() => setLegalModalOpen(false)}
      />
    </div>
  );
}
