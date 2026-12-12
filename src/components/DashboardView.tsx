// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus

import React, { useRef, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  Play,
  RefreshCw,
  RotateCcw,
  Square,
  Trash2,
  Upload,
} from 'lucide-react';
import {
  NetMaxConfig,
  SUITE_APP_VERSION,
  SuiteFile,
  downloadTextFile,
} from '../data/suiteFiles';

export interface TunnelProfile {
  name: string;
  serviceStatus: 'Running' | 'Stopped';
  startMode: 'Manual' | 'Automatic';
  mtu: number | null;
  dns: string;
  endpoint: string;
  rawConf?: string;
}

interface DashboardViewProps {
  config: NetMaxConfig;
  onUpdateConfig: (patch: Partial<NetMaxConfig>) => void;
  autostartEnabled: boolean;
  onToggleAutostart: (next: boolean) => void;
  onOpenSourceTab: (fileId: SuiteFile['id']) => void;
}

type LampState = 'OK' | 'WARN' | 'ERR';

interface LogEntry {
  id: number;
  time: string;
  level: 'INFO' | 'OK' | 'WARN' | 'ERROR';
  message: string;
}

function nowTime(): string {
  const d = new Date();
  return d.toTimeString().slice(0, 8);
}

function parseWireGuardConf(raw: string): {
  mtu: number | null;
  dns: string;
  endpoint: string;
} {
  let mtu: number | null = null;
  let dns = '';
  let endpoint = '';
  for (const rawLine of raw.split(/\r?\n/)) {
    const clean = rawLine.split('#')[0].trim();
    if (!clean || !clean.includes('=')) continue;
    const idx = clean.indexOf('=');
    const key = clean.slice(0, idx).trim().toLowerCase();
    const val = clean.slice(idx + 1).trim();
    if (key === 'mtu') {
      const parsed = parseInt(val, 10);
      if (!Number.isNaN(parsed)) mtu = parsed;
    } else if (key === 'dns') {
      dns = val;
    } else if (key === 'endpoint') {
      endpoint = val;
    }
  }
  return { mtu, dns, endpoint };
}

function applyMtu1360ToConf(raw: string): string {
  const lines = raw.split(/\r?\n/);
  const out: string[] = [];
  let inInterface = false;
  let mtuHandled = false;

  for (const line of lines) {
    const stripped = line.trim();
    if (stripped.startsWith('[') && stripped.endsWith(']')) {
      if (inInterface && !mtuHandled) {
        out.push('MTU = 1360');
        mtuHandled = true;
      }
      inInterface = stripped.toLowerCase() === '[interface]';
      out.push(line);
      continue;
    }
    if (inInterface && /^\s*mtu\s*=/i.test(line)) {
      out.push('MTU = 1360');
      mtuHandled = true;
    } else {
      out.push(line);
    }
  }
  if (inInterface && !mtuHandled) {
    out.push('MTU = 1360');
  }
  return out.join('\n') + '\n';
}

function StatusLabel({ state }: { state: LampState }) {
  if (state === 'OK') {
    return <span className="font-mono text-xs font-semibold text-emerald-400">AKTIV</span>;
  }
  if (state === 'ERR') {
    return <span className="font-mono text-xs font-semibold text-red-400">FEHLER</span>;
  }
  return <span className="font-mono text-xs font-semibold text-amber-400">BEREIT</span>;
}

function ToggleRow({
  id,
  label,
  detail,
  checked,
  onChange,
  accentGreen = false,
}: {
  id: string;
  label: string;
  detail: string;
  checked: boolean;
  onChange: (next: boolean) => void;
  accentGreen?: boolean;
}) {
  return (
    <div className="flex items-start justify-between gap-4 py-3 first:pt-0 last:pb-0">
      <label htmlFor={id} className="cursor-pointer select-none">
        <span className="block text-sm font-medium text-slate-100">{label}</span>
        <span className="mt-0.5 block text-xs text-slate-400">{detail}</span>
      </label>
      <button
        id={id}
        type="button"
        role="switch"
        aria-checked={checked}
        onClick={() => onChange(!checked)}
        className={`relative mt-0.5 inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-400 ${
          checked
            ? accentGreen
              ? 'bg-emerald-600'
              : 'bg-blue-600'
            : 'bg-slate-700'
        }`}
      >
        <span
          className={`inline-block h-4 w-4 rounded-full bg-white transition-transform duration-150 ${
            checked ? 'translate-x-6' : 'translate-x-1'
          }`}
        />
      </button>
    </div>
  );
}

export function DashboardView({
  config,
  onUpdateConfig,
  autostartEnabled,
  onToggleAutostart,
  onOpenSourceTab,
}: DashboardViewProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const logCounter = useRef(5);

  const [tunnels, setTunnels] = useState<TunnelProfile[]>([
    {
      name: 'home_vpn_example',
      serviceStatus: 'Running',
      startMode: 'Manual',
      mtu: 1360,
      dns: '1.1.1.1',
      endpoint: 'vpn.example.com:51820',
    },
    {
      name: 'office_wg0_example',
      serviceStatus: 'Stopped',
      startMode: 'Manual',
      mtu: 1420,
      dns: '9.9.9.9',
      endpoint: 'office-vpn.example.com:51820',
    },
  ]);

  const [powerLamp, setPowerLamp] = useState<LampState>('OK');
  const [powerText, setPowerText] = useState('Ultimative Leistung');
  const [nicLamp, setNicLamp] = useState<LampState>('OK');
  const [nicText, setNicText] = useState('Ethernet (2.5 Gbps)');
  const [nicSpeed, setNicSpeed] = useState('2.5 Gbps');
  const [gatewayIp] = useState('192.0.2.1');
  const [wgLamp, setWgLamp] = useState<LampState>('OK');
  const [wgText, setWgText] = useState('Verbunden (home_vpn_example · 14 ms)');
  const [externalIp, setExternalIp] = useState('198.51.100.42');
  const [pingMs, setPingMs] = useState<number | null>(14);
  const [handshakeAge, setHandshakeAge] = useState('vor 18s');
  const [isRunningSequence, setIsRunningSequence] = useState(false);
  const [copiedLog, setCopiedLog] = useState(false);

  const [logs, setLogs] = useState<LogEntry[]>([
    {
      id: 1,
      time: nowTime(),
      level: 'INFO',
      message: `WIN11 NETMAX PRO // WIREGUARD UNIFIED EDITION v${SUITE_APP_VERSION} initialisiert (Interaktive Vorschau · MIT © 2026 Tiktakticus).`,
    },
    {
      id: 2,
      time: nowTime(),
      level: 'OK',
      message: 'Erststart-Scan (rein lesend): Physischer LAN-Adapter erkannt @ 2.5 Gbps · Doku-Gateway 192.0.2.1.',
    },
    {
      id: 3,
      time: nowTime(),
      level: 'OK',
      message: 'WireGuard-Firewall-Regel aktiv (UDP Outbound) · Localhost 127.0.0.1 unberührt.',
    },
    {
      id: 4,
      time: nowTime(),
      level: 'OK',
      message: 'Tunnel home_vpn_example verifiziert: MTU = 1360 · Starttyp Manual · Ping 1.1.1.1 = 14 ms.',
    },
  ]);

  const appendLog = (level: LogEntry['level'], message: string) => {
    logCounter.current += 1;
    const entry: LogEntry = {
      id: logCounter.current,
      time: nowTime(),
      level,
      message,
    };
    setLogs((prev) => [...prev.slice(-120), entry]);
  };

  const activeTunnel =
    tunnels.find((t) => t.name === config.selected_tunnel) ?? tunnels[0];

  const handleRunMasterSequence = async () => {
    if (isRunningSequence) return;
    setIsRunningSequence(true);

    const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
    appendLog('INFO', '=== STARTE DETERMINISTISCHE 5-STUFEN-SEQUENZ (MAX POWER + VPN) ===');

    await wait(240);
    if (config.power_ultimate) {
      setPowerLamp('OK');
      setPowerText('Ultimative Leistung');
      appendLog(
        'OK',
        'Stufe 1: Energieplan Ultimative Leistung (e9a42b02-d5df-448d-aa00-03f14749eb61) aktiv; USB-Suspend & PCIe-ASPM = 0.'
      );
    } else {
      setPowerLamp('WARN');
      setPowerText('Ausbalanciert (übersprungen)');
      appendLog('INFO', 'Stufe 1 übersprungen (Schalter Ultimative Leistung deaktiviert).');
    }

    await wait(280);
    if (config.nic_power_saving_off) {
      setNicLamp('OK');
      setNicText('Ethernet (2.5 Gbps)');
      setNicSpeed('2.5 Gbps');
      appendLog(
        'OK',
        'Stufe 2: Registry-Keywords (*EEE, EEE, GreenEthernet, PowerSavingMode, AdvancedEEE, GigaLite) geprüft — alle Werte bereits 0, kein unnötiger Adapter-Reset.'
      );
    } else {
      appendLog('INFO', 'Stufe 2: NIC-Stromsparmodi-Optimierung übersprungen.');
    }
    if (config.rss_tcp_tuning) {
      appendLog('OK', 'Stufe 2: Receive-Side Scaling (RSS) aktiv · netsh TCP-Autotuning = normal.');
    }
    if (config.telemetry_reduction) {
      appendLog('OK', 'Stufe 2: Schonende Telemetrie-Reduktion (AllowTelemetry=1, DiagTrack=Manual; Windows Update & Defender aktiv).');
    }

    await wait(260);
    if (config.firewall_wg_protection) {
      appendLog(
        'OK',
        'Stufe 3: Firewall-Allow-Regel Win11NetMaxPro_WireGuard_Out_UDP (wireguard.exe UDP Out) aktiv · Loopback 127.0.0.1 unberührt.'
      );
    } else {
      appendLog('INFO', 'Stufe 3 übersprungen (WireGuard-Firewall-Schutz deaktiviert).');
    }

    await wait(300);
    appendLog('OK', `Stufe 4: ICMP-Gateway-Stabilitätstest erfolgreich — ${gatewayIp} antwortet (TTL=64, 1 ms).`);

    await wait(320);
    if (activeTunnel) {
      const nextMtu = config.mtu_optimize_1360 ? 1360 : activeTunnel.mtu;
      setTunnels((prev) =>
        prev.map((t) =>
          t.name === activeTunnel.name
            ? {
                ...t,
                serviceStatus: 'Running',
                startMode: 'Manual',
                mtu: nextMtu,
                rawConf:
                  t.rawConf && config.mtu_optimize_1360
                    ? applyMtu1360ToConf(t.rawConf)
                    : t.rawConf,
              }
            : t
        )
      );
      const nextPing = 12 + Math.floor(Math.random() * 6);
      setPingMs(nextPing);
      setHandshakeAge('vor 2s');
      setWgLamp('OK');
      setWgText(`Verbunden (${activeTunnel.name} · ${nextPing} ms)`);
      setExternalIp('198.51.100.42');
      appendLog(
        'OK',
        `Stufe 5: Dienst WireGuardTunnel$${activeTunnel.name} auf Manual gesichert, neu gestartet und verifiziert (MTU=${nextMtu ?? 'Auto'}, Ping ${config.ping_target} = ${nextPing} ms).`
      );
    }

    appendLog('OK', '5-Stufen-Sequenz ohne Race-Conditions abgeschlossen.');
    setIsRunningSequence(false);
  };

  const handleSafeRollback = () => {
    setPowerLamp('WARN');
    setPowerText('Ausbalanciert (Standard)');
    setNicLamp('WARN');
    setNicText('Ethernet (Standard-EEE)');
    setWgLamp('WARN');
    setWgText(activeTunnel ? `Bereit (${activeTunnel.name})` : 'Bereit');
    appendLog(
      'WARN',
      'Safe Rollback ausgeführt: Energieplan Ausbalanciert, USB-Suspend & PCIe-ASPM Standard, NIC-EEE Standard, Custom-Firewall-Regel entfernt. WireGuard-Profile unberührt.'
    );
  };

  const handleTunnelAction = (action: 'start' | 'stop' | 'restart') => {
    if (!activeTunnel) return;
    if (action === 'stop') {
      setTunnels((prev) =>
        prev.map((t) =>
          t.name === activeTunnel.name ? { ...t, serviceStatus: 'Stopped' } : t
        )
      );
      setWgLamp('WARN');
      setWgText(`Gestoppt (${activeTunnel.name})`);
      setPingMs(null);
      setHandshakeAge('—');
      appendLog('INFO', `WireGuard-Tunnel '${activeTunnel.name}' sauber gestoppt.`);
      return;
    }

    const latency = 12 + Math.floor(Math.random() * 7);
    setTunnels((prev) =>
      prev.map((t) =>
        t.name === activeTunnel.name
          ? { ...t, serviceStatus: 'Running', startMode: 'Manual' }
          : t
      )
    );
    setWgLamp('OK');
    setWgText(`Verbunden (${activeTunnel.name} · ${latency} ms)`);
    setPingMs(latency);
    setHandshakeAge('vor 1s');
    appendLog(
      'OK',
      `Gateway ${gatewayIp} bestätigt -> WireGuardTunnel$${activeTunnel.name} ${
        action === 'restart' ? 'neu gestartet' : 'gestartet'
      } (Ping ${config.ping_target} = ${latency} ms).`
    );
  };

  const handleOptimizeMtuNow = () => {
    if (!activeTunnel) return;
    const updatedRaw = activeTunnel.rawConf
      ? applyMtu1360ToConf(activeTunnel.rawConf)
      : undefined;
    setTunnels((prev) =>
      prev.map((t) =>
        t.name === activeTunnel.name
          ? { ...t, mtu: 1360, rawConf: updatedRaw }
          : t
      )
    );
    appendLog(
      'OK',
      `[${activeTunnel.name}] MTU = 1360 (FRITZ!Box / DSL fragmentierungsfrei) gesetzt.`
    );
    if (updatedRaw) {
      downloadTextFile(`${activeTunnel.name}_mtu1360.conf`, updatedRaw);
      appendLog(
        'INFO',
        `Optimierte Datei ${activeTunnel.name}_mtu1360.conf lokal heruntergeladen.`
      );
    }
  };

  const handleImportConfFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const raw = await file.text();
    const parsed = parseWireGuardConf(raw);
    const cleanName = file.name.replace(/\.conf$/i, '').replace(/[^A-Za-z0-9_-]/g, '_') || 'imported_wg';
    const nextRaw = config.mtu_optimize_1360 ? applyMtu1360ToConf(raw) : raw;
    const finalMtu = config.mtu_optimize_1360 ? 1360 : parsed.mtu;

    const newProfile: TunnelProfile = {
      name: cleanName,
      serviceStatus: 'Stopped',
      startMode: 'Manual',
      mtu: finalMtu,
      dns: parsed.dns || 'Auto',
      endpoint: parsed.endpoint || '—',
      rawConf: nextRaw,
    };

    setTunnels((prev) => {
      const filtered = prev.filter((p) => p.name !== cleanName);
      return [newProfile, ...filtered];
    });
    onUpdateConfig({ selected_tunnel: cleanName });
    appendLog(
      'OK',
      `Lokales .conf-Profil '${cleanName}' geprüft (Original MTU: ${
        parsed.mtu ?? 'Standard'
      } -> Aktiv: ${finalMtu ?? 'Standard'}, DNS: ${parsed.dns || 'Auto'}). Keine Daten verlassen den Browser.`
    );
    e.target.value = '';
  };

  const handleCopyLog = async () => {
    const content = logs.map((l) => `[${l.time}] [${l.level}] ${l.message}`).join('\n');
    try {
      await navigator.clipboard.writeText(content);
      setCopiedLog(true);
      setTimeout(() => setCopiedLog(false), 1800);
    } catch {
      // Fallback ignored
    }
  };

  return (
    <div className="space-y-5">
      {/* BEREICH 1: MASTER-STATUS-HEADER */}
      <section className="rounded-xl border border-slate-800 bg-[#111827] p-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <h1 className="text-xl font-bold tracking-tight text-slate-100 text-balance">
              Win11 NetMax Pro — WireGuard Unified Edition
            </h1>
            <p className="mt-1 text-xs text-slate-400">
              Standalone Windows 11 Suite
              <span aria-hidden="true" className="mx-2 text-slate-600">·</span>
              5-Stufen-Boot-Orchestrator ohne Race-Conditions
              <span aria-hidden="true" className="mx-2 text-slate-600">·</span>
              Persistente config.json
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={handleRunMasterSequence}
              disabled={isRunningSequence}
              className="inline-flex h-10 items-center gap-2 rounded-lg bg-blue-600 px-4 text-xs font-semibold text-white transition-colors duration-150 hover:bg-blue-500 disabled:opacity-60 whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-400"
            >
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              <span>
                {isRunningSequence
                  ? 'Sequenz läuft (Stufen 1–5)...'
                  : 'Alles jetzt starten (Max Power + VPN)'}
              </span>
            </button>

            <button
              type="button"
              onClick={handleSafeRollback}
              className="inline-flex h-10 items-center gap-2 rounded-lg border border-slate-700 bg-slate-800/80 px-4 text-xs font-semibold text-slate-200 transition-colors duration-150 hover:border-red-500/60 hover:bg-red-950/60 hover:text-red-200 whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-red-400"
            >
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Safe Rollback / Standard wiederherstellen</span>
            </button>
          </div>
        </div>

        {/* 4 Ampelstatus-Felder mit Hairline-Trennern */}
        <div className="mt-5 grid grid-cols-1 gap-px overflow-hidden rounded-lg border border-slate-800 bg-slate-800 sm:grid-cols-2 lg:grid-cols-4">
          <div className="bg-[#0F1729] px-4 py-3.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-400">Max Power</span>
              <StatusLabel state={powerLamp} />
            </div>
            <p className="mt-1.5 truncate text-sm font-semibold text-slate-100">
              {powerText}
            </p>
          </div>

          <div className="bg-[#0F1729] px-4 py-3.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-400">Netzwerk-Adapter</span>
              <StatusLabel state={nicLamp} />
            </div>
            <p className="mt-1.5 truncate text-sm font-semibold text-slate-100">
              {nicText}
            </p>
          </div>

          <div className="bg-[#0F1729] px-4 py-3.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-400">WireGuard Tunnel</span>
              <StatusLabel state={wgLamp} />
            </div>
            <p className="mt-1.5 truncate font-mono text-sm font-semibold text-slate-100 tabular-nums">
              {wgText}
            </p>
          </div>

          <div className="bg-[#0F1729] px-4 py-3.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-400">Autostart-Task</span>
              <StatusLabel state={autostartEnabled ? 'OK' : 'WARN'} />
            </div>
            <p className="mt-1.5 truncate text-sm font-semibold text-slate-100">
              {autostartEnabled ? 'Aufgabenplanung (ohne UAC)' : 'Manuell (nicht geplant)'}
            </p>
          </div>
        </div>
      </section>

      {/* MITTLERE ZEILE: BEREICH 2 (WIREGUARD) + BEREICH 3 (MAX-POWER & SCHALTER) */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2 items-stretch">
        {/* BEREICH 2: WIREGUARD-KONTROLLZENTRUM */}
        <section className="flex flex-col justify-between rounded-xl border border-slate-800 bg-[#111827] p-5">
          <div>
            <div className="flex items-center justify-between gap-4">
              <h2 className="text-base font-semibold text-slate-100">
                WireGuard-Kontrollzentrum
              </h2>
              <span className="text-xs text-slate-400">FRITZ!Box & DSL optimiert</span>
            </div>

            {/* Tunnel-Auswahl & Aktionen */}
            <div className="mt-4 flex flex-wrap items-center gap-2.5">
              <label htmlFor="tunnel-select" className="sr-only">
                Aktiven WireGuard-Tunnel wählen
              </label>
              <select
                id="tunnel-select"
                value={activeTunnel?.name ?? ''}
                onChange={(e) => {
                  onUpdateConfig({ selected_tunnel: e.target.value });
                  appendLog('INFO', `Aktiver WireGuard-Tunnel gewählt: ${e.target.value}`);
                }}
                className="h-10 min-w-[200px] flex-1 rounded-lg border border-slate-700 bg-[#0F1729] px-3 text-sm font-medium text-slate-100 focus:border-blue-500 focus:outline-none"
              >
                {tunnels.map((t) => (
                  <option key={t.name} value={t.name}>
                    {t.name} ({t.serviceStatus === 'Running' ? 'Aktiv' : 'Gestoppt'})
                  </option>
                ))}
              </select>

              <input
                ref={fileInputRef}
                type="file"
                accept=".conf"
                onChange={handleImportConfFile}
                className="hidden"
              />
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="inline-flex h-10 items-center gap-2 rounded-lg border border-slate-700 bg-slate-800 px-3.5 text-xs font-semibold text-slate-200 transition-colors hover:bg-slate-700 whitespace-nowrap shrink-0"
              >
                <Upload className="h-3.5 w-3.5" aria-hidden="true" />
                <span>.conf prüfen / importieren</span>
              </button>
            </div>

            <div className="mt-3 grid grid-cols-3 gap-2.5">
              <button
                type="button"
                onClick={() => handleTunnelAction('start')}
                className="inline-flex h-10 items-center justify-center gap-1.5 rounded-lg bg-emerald-600 px-3 text-xs font-semibold text-white transition-colors hover:bg-emerald-500 whitespace-nowrap"
              >
                <Play className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Start</span>
              </button>
              <button
                type="button"
                onClick={() => handleTunnelAction('stop')}
                className="inline-flex h-10 items-center justify-center gap-1.5 rounded-lg bg-red-600/90 px-3 text-xs font-semibold text-white transition-colors hover:bg-red-500 whitespace-nowrap"
              >
                <Square className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Stop</span>
              </button>
              <button
                type="button"
                onClick={() => handleTunnelAction('restart')}
                className="inline-flex h-10 items-center justify-center gap-1.5 rounded-lg bg-blue-600 px-3 text-xs font-semibold text-white transition-colors hover:bg-blue-500 whitespace-nowrap"
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Neustart</span>
              </button>
            </div>

            {/* Strukturiertes Status-Raster */}
            <dl className="mt-4 divide-y divide-slate-800 rounded-lg border border-slate-800 bg-[#0F1729] px-4">
              <div className="flex items-center justify-between py-2.5 text-xs">
                <dt className="text-slate-400">Live-Ping ({config.ping_target})</dt>
                <dd className="font-mono font-semibold tabular-nums text-emerald-400">
                  {pingMs !== null ? `${pingMs} ms · Reply OK` : 'Kein aktiver Tunnel'}
                </dd>
              </div>
              <div className="flex items-center justify-between py-2.5 text-xs">
                <dt className="text-slate-400">MTU-Status (1360-Check)</dt>
                <dd
                  className={`font-mono font-semibold tabular-nums ${
                    activeTunnel?.mtu === 1360 ? 'text-emerald-400' : 'text-amber-400'
                  }`}
                >
                  {activeTunnel?.mtu === 1360
                    ? '1360 · FRITZ!Box optimal'
                    : `${activeTunnel?.mtu ?? 'Standard'} · Empfohlen: 1360`}
                </dd>
              </div>
              <div className="flex items-center justify-between py-2.5 text-xs">
                <dt className="text-slate-400">Dienst-Starttyp / DNS</dt>
                <dd className="font-mono font-medium text-slate-200">
                  {activeTunnel?.startMode ?? 'Manual'} · {activeTunnel?.dns || 'Auto'}
                </dd>
              </div>
              <div className="flex items-center justify-between py-2.5 text-xs">
                <dt className="text-slate-400">Endpoint / Handshake</dt>
                <dd className="truncate pl-4 font-mono font-medium text-slate-200 tabular-nums">
                  {activeTunnel?.endpoint || '—'} · {handshakeAge}
                </dd>
              </div>
            </dl>
          </div>

          <div className="mt-4 divide-y divide-slate-800 border-t border-slate-800 pt-3">
            <ToggleRow
              id="toggle-watchdog"
              label="Auto-Reconnect Watchdog (alle 30 Sekunden)"
              detail="Prüft Dienststatus und ICMP-Ping; startet Tunnel bei Abbruch mit Cooldown-Schutz neu."
              checked={config.watchdog_enabled}
              accentGreen
              onChange={(next) => {
                onUpdateConfig({ watchdog_enabled: next });
                appendLog(
                  'INFO',
                  `WireGuard Watchdog ${next ? 'aktiviert (30s Intervall)' : 'deaktiviert'}.`
                );
              }}
            />
            <div className="flex items-center justify-between gap-4 pt-3">
              <ToggleRow
                id="toggle-mtu"
                label="MTU = 1360 beim Start automatisch prüfen"
                detail="Vermeidet Paketfragmentierung an DSL-/FRITZ!Box-Anschlüssen (legt .bak-Backup an)."
                checked={config.mtu_optimize_1360}
                onChange={(next) => onUpdateConfig({ mtu_optimize_1360: next })}
              />
              <button
                type="button"
                onClick={handleOptimizeMtuNow}
                className="shrink-0 rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-semibold text-slate-200 transition-colors hover:bg-slate-700 whitespace-nowrap"
              >
                MTU 1360 setzen
              </button>
            </div>
          </div>
        </section>

        {/* BEREICH 3: MAX-POWER- & NETZWERK-SCHALTER */}
        <section className="flex flex-col justify-between rounded-xl border border-slate-800 bg-[#111827] p-5">
          <div>
            <div className="flex items-center justify-between gap-4">
              <h2 className="text-base font-semibold text-slate-100">
                Max-Power-, Netzwerk- & Autostart-Schalter
              </h2>
              <button
                type="button"
                onClick={() => onOpenSourceTab('config')}
                className="text-xs font-medium text-blue-400 transition-colors hover:text-blue-300 whitespace-nowrap"
              >
                config.json ansehen
              </button>
            </div>

            <div className="mt-3 divide-y divide-slate-800">
              <ToggleRow
                id="toggle-power"
                label="Stufe 1: Ultimative Leistung + USB & PCIe Max Power"
                detail="Aktiviert e9a42b02-d5df-448d-aa00-03f14749eb61 (Fallback Höchstleistung), USB-Suspend & PCIe-ASPM aus."
                checked={config.power_ultimate}
                onChange={(next) => {
                  onUpdateConfig({ power_ultimate: next, usb_pcie_max_power: next });
                }}
              />
              <ToggleRow
                id="toggle-nic"
                label="Stufe 2: NIC-Energiesparmodi aus (sprachunabhängig)"
                detail="Prüft *EEE, EEE, GreenEthernet, PowerSavingMode, AdvancedEEE, GigaLite — Reset nur bei echter Änderung."
                checked={config.nic_power_saving_off}
                onChange={(next) => onUpdateConfig({ nic_power_saving_off: next })}
              />
              <ToggleRow
                id="toggle-rss"
                label="Stufe 2: Receive-Side Scaling (RSS) & TCP-Autotuning normal"
                detail="Hält Windows-Standard-Netzwerkfunktionen stabil ohne destruktive Netsh-Deaktivierungen."
                checked={config.rss_tcp_tuning}
                onChange={(next) => onUpdateConfig({ rss_tcp_tuning: next })}
              />
              <ToggleRow
                id="toggle-fw"
                label="Stufe 3: WireGuard-Firewall-Allow & Localhost-Schutz"
                detail="Erlaubt wireguard.exe (UDP Out) und lässt 127.0.0.1 / Ollama / lokale Web-Dashboards unangetastet."
                checked={config.firewall_wg_protection}
                onChange={(next) => onUpdateConfig({ firewall_wg_protection: next })}
              />
              <ToggleRow
                id="toggle-tel"
                label="Schonende Telemetrie-Reduktion"
                detail="Setzt AllowTelemetry=1 und DiagTrack auf Manual — Windows Update und Defender bleiben vollständig aktiv."
                checked={config.telemetry_reduction}
                onChange={(next) => onUpdateConfig({ telemetry_reduction: next })}
              />
            </div>
          </div>

          <div className="mt-4 rounded-lg border border-slate-800 bg-[#0F1729] p-4">
            <ToggleRow
              id="toggle-autostart"
              label="Autostart mit Max Power & WireGuard aktivieren"
              detail="Windows-Aufgabenplanung (AtLogOn · RunLevel Highest · --autostart --minimized) ohne UAC-Popup."
              checked={autostartEnabled}
              accentGreen
              onChange={(next) => {
                onToggleAutostart(next);
                appendLog(
                  next ? 'OK' : 'INFO',
                  next
                    ? "Aufgabenplanung 'Win11_NetMax_WireGuard_Pro_Autostart' mit RunLevel Highest (--autostart --minimized) aktiviert."
                    : "Autostart-Aufgabe 'Win11_NetMax_WireGuard_Pro_Autostart' entfernt."
                );
              }}
            />
          </div>
        </section>
      </div>

      {/* BEREICH 4: LIVE-TELEMETRIE & ECHTZEIT-LOG */}
      <section className="rounded-xl border border-slate-800 bg-[#111827] p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Live-Telemetrie & Echtzeit-Log
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Protokoll-Datei: netmax_wg.log
              <span aria-hidden="true" className="mx-2 text-slate-600">·</span>
              Thread-sichere Ausgabe aller 5 Stufen
            </p>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() =>
                downloadTextFile('config.json', JSON.stringify(config, null, 2) + '\n')
              }
              className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700 whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              <span>config.json laden</span>
            </button>
            <button
              type="button"
              onClick={handleCopyLog}
              className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-700 whitespace-nowrap"
            >
              {copiedLog ? (
                <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
              ) : (
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              <span>{copiedLog ? 'Kopiert' : 'Log kopieren'}</span>
            </button>
            <button
              type="button"
              onClick={() => setLogs([])}
              className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 text-xs font-medium text-slate-300 transition-colors hover:bg-slate-700 whitespace-nowrap"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Leeren</span>
            </button>
          </div>
        </div>

        {/* 4 kompakte Telemetrie-Werte */}
        <div className="mt-4 grid grid-cols-1 gap-px overflow-hidden rounded-lg border border-slate-800 bg-slate-800 sm:grid-cols-2 lg:grid-cols-4">
          <div className="bg-[#0F1729] px-4 py-3">
            <span className="block text-xs text-slate-400">Aktiver Energieplan</span>
            <span className="mt-1 block truncate font-mono text-xs font-semibold text-slate-100">
              {powerText}
            </span>
          </div>
          <div className="bg-[#0F1729] px-4 py-3">
            <span className="block text-xs text-slate-400">NIC Link-Speed / Gateway</span>
            <span className="mt-1 block truncate font-mono text-xs font-semibold text-slate-100 tabular-nums">
              {nicSpeed} · GW {gatewayIp}
            </span>
          </div>
          <div className="bg-[#0F1729] px-4 py-3">
            <span className="block text-xs text-slate-400">Externe IP / Tunnel-Status</span>
            <span className="mt-1 block truncate font-mono text-xs font-semibold text-slate-100 tabular-nums">
              {externalIp} · {wgLamp}
            </span>
          </div>
          <div className="bg-[#0F1729] px-4 py-3">
            <span className="block text-xs text-slate-400">Latenz / Letzter Handshake</span>
            <span className="mt-1 block truncate font-mono text-xs font-semibold text-slate-100 tabular-nums">
              {pingMs !== null ? `${pingMs} ms` : '—'} · {handshakeAge}
            </span>
          </div>
        </div>

        {/* Monospace Log-Ansicht */}
        <div className="mt-4 h-56 overflow-y-auto rounded-lg border border-slate-800 bg-[#070C16] p-4 font-mono text-xs leading-relaxed">
          {logs.length === 0 ? (
            <p className="text-slate-500">
              Protokollansicht geleert. Starte eine Aktion im Dashboard, um neue Einträge zu erzeugen.
            </p>
          ) : (
            logs.map((entry) => {
              const lvlClass =
                entry.level === 'OK'
                  ? 'text-emerald-400'
                  : entry.level === 'WARN'
                  ? 'text-amber-400'
                  : entry.level === 'ERROR'
                  ? 'text-red-400'
                  : 'text-sky-400';
              return (
                <div key={entry.id} className="flex gap-2 py-0.5">
                  <span className="shrink-0 text-slate-500 tabular-nums">[{entry.time}]</span>
                  <span className={`w-12 shrink-0 font-semibold ${lvlClass}`}>
                    [{entry.level}]
                  </span>
                  <span className="text-slate-200 break-words">{entry.message}</span>
                </div>
              );
            })
          )}
        </div>
      </section>
    </div>
  );
}
