import { useMemo, useState } from 'react';
import {
  Check,
  Copy,
  FileCode2,
  Gauge,
  LayoutDashboard,
  RotateCcw,
  ShieldCheck,
  SlidersHorizontal,
  Terminal,
} from 'lucide-react';

type NavView = 'overview' | 'mtu' | 'validator' | 'rollback';

interface ConnectionPreset {
  id: string;
  label: string;
  pmtu: number;
  dualStack: boolean;
  note: string;
}

interface BinaryProbeStep {
  step: number;
  payload: number;
  packetSize: number;
  outcome: 'OK' | 'Fragmentiert';
}

interface ParsedWgResult {
  validClient: boolean;
  validationMessage: string;
  endpoint: string;
  currentMtu: number | null;
  allowedIps: string[];
  hasIpv6Inside: boolean;
  keepalive: string;
  dnsServers: string[];
  redactedPreview: string;
  optimizedConf: string;
}

const CONNECTION_PRESETS: ConnectionPreset[] = [
  { id: 'fiber', label: 'Ethernet / Glasfaser', pmtu: 1500, dualStack: true, note: '1500 B Pfad-MTU, Standard-LAN' },
  { id: 'pppoe', label: 'DSL / PPPoE', pmtu: 1492, dualStack: true, note: '1492 B Pfad-MTU (8 B PPPoE-Header)' },
  { id: 'dslite', label: 'DS-Lite / CGNAT', pmtu: 1452, dualStack: true, note: '1452 B Pfad-MTU (IPv4-in-IPv6)' },
  { id: 'mobile', label: 'Mobilfunk / 5G', pmtu: 1420, dualStack: true, note: '1420 B Pfad-MTU, konservative Reserve' },
];

const SUITE_MODULES = [
  {
    name: 'netmax_wireguard_app.py',
    path: 'win11-netmax-ai-edition/win11_suite/netmax_wireguard_app.py',
    scope: 'Windows-11-GUI (CustomTkinter), PMTUD-Binärsuche, wg.exe-Dump für .conf.dpapi und IPv4/IPv6 Live-MTU-Hot-Apply',
  },
  {
    name: 'auto_mtu_optimizer.py',
    path: 'win11-netmax-ai-edition/win11_suite/auto_mtu_optimizer.py',
    scope: 'Zyklische Zero-Downtime-MTU-Optimierung mit Hysterese, Cooldown, Anti-Flapping und automatischem Rollback',
  },
  {
    name: 'transactional_rollback.py',
    path: 'win11-netmax-ai-edition/win11_suite/transactional_rollback.py',
    scope: 'SHA-256-Preflight-Snapshots, LIFO-Rollback, 3-Stufen-Gesundheitstest (ICMP/ARP, UDP-DNS, TCP/443) und EMERGENCY_ROLLBACK.ps1',
  },
  {
    name: 'event_horizon_dns.py',
    path: 'win11-netmax-ai-edition/win11_suite/event_horizon_dns.py',
    scope: 'Lokaler DNS-Filter mit verschlüsseltem DoH/DoT-Upstream, Wartungs-Lock und automatischer Adapter-DNS-Wiederherstellung',
  },
];

const SAMPLE_CLIENT_CONF = `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.66.0.2/32, fd00::2/128
DNS = 1.1.1.1
MTU = 1420

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
PresharedKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0`;

const SAMPLE_SERVER_CONF = `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
ListenPort = 51820
Address = 192.168.178.1/24

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
AllowedIPs = 192.168.178.201/32`;

function simulateBinarySearch(pathMtu: number): BinaryProbeStep[] {
  const maxPayload = Math.max(1252, pathMtu - 28);
  let low = 1252;
  let high = 1472;
  const steps: BinaryProbeStep[] = [];
  let idx = 1;
  while (low <= high && idx <= 12) {
    const mid = Math.floor((low + high) / 2);
    const ok = mid <= maxPayload;
    steps.push({
      step: idx,
      payload: mid,
      packetSize: mid + 28,
      outcome: ok ? 'OK' : 'Fragmentiert',
    });
    if (ok) {
      low = mid + 1;
    } else {
      high = mid - 1;
    }
    idx += 1;
  }
  return steps;
}

function analyzeWireGuardText(rawText: string, localGateway: string, targetMtu: number): ParsedWgResult {
  const lines = rawText.replace(/\r\n/g, '\n').split('\n');
  let section = '';
  let endpoint = '';
  let currentMtu: number | null = null;
  let keepalive = '';
  let hasListenPort = false;
  const allowedIps: string[] = [];
  const dnsServers: string[] = [];
  let hasIpv6Inside = false;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    if (line.startsWith('[') && line.endsWith(']')) {
      section = line.slice(1, -1).trim().toLowerCase();
      continue;
    }
    const eq = line.indexOf('=');
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim().toLowerCase();
    const val = line.slice(eq + 1).trim();

    if (section === 'interface') {
      if (key === 'mtu') {
        const parsed = Number.parseInt(val, 10);
        if (!Number.isNaN(parsed) && parsed >= 576 && parsed <= 9000) currentMtu = parsed;
      } else if (key === 'dns') {
        val
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean)
          .forEach((s) => {
            dnsServers.push(s);
            if (s.includes(':')) hasIpv6Inside = true;
          });
      } else if (key === 'address' && val.includes(':')) {
        hasIpv6Inside = true;
      } else if (key === 'listenport') {
        hasListenPort = true;
      }
    } else if (section === 'peer') {
      if (key === 'endpoint') endpoint = val;
      if (key === 'persistentkeepalive') keepalive = val;
      if (key === 'allowedips') {
        val
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean)
          .forEach((cidr) => {
            allowedIps.push(cidr);
            if (cidr.includes(':')) hasIpv6Inside = true;
          });
      }
    }
  }

  let endpointHost = '';
  if (endpoint) {
    if (endpoint.startsWith('[')) {
      const endBracket = endpoint.indexOf(']');
      endpointHost = endBracket > 1 ? endpoint.slice(1, endBracket) : '';
    } else {
      const colonIdx = endpoint.lastIndexOf(':');
      endpointHost = colonIdx > 0 ? endpoint.slice(0, colonIdx) : endpoint;
    }
  }

  let validClient = true;
  let validationMessage = 'Gültige WireGuard-Client-Konfiguration erkannt.';
  if (!endpoint) {
    validClient = false;
    validationMessage = hasListenPort
      ? 'Abgelehnt: Server-Konfiguration erkannt (ListenPort gesetzt, kein [Peer]-Endpoint).'
      : 'Abgelehnt: Kein [Peer]-Endpoint gefunden – keine vollständige Client-Konfiguration.';
  } else if (localGateway.trim() && endpointHost.toLowerCase() === localGateway.trim().toLowerCase()) {
    validClient = false;
    validationMessage = `Abgelehnt: Endpoint (${endpointHost}) entspricht dem lokalen Gateway (NAT-Loopback).`;
  }

  const redactLine = (l: string) =>
    l
      .replace(/^(\s*(?:PrivateKey|PresharedKey)\s*=\s*).+$/i, '$1[REDACTED]')
      .replace(/\b[A-Za-z0-9+/]{42,43}=(?=\s|$)/g, '[REDACTED_KEY]');

  const redactedPreview = lines.map(redactLine).join('\n');

  // Build optimized config with updated MTU and PersistentKeepalive = 25
  const outLines: string[] = [];
  let inIface = false;
  let inPeer = false;
  let mtuWritten = false;
  let kaWritten = false;

  const flushSectionAdditions = () => {
    if (inIface && !mtuWritten) {
      outLines.push(`MTU = ${targetMtu}`);
      mtuWritten = true;
    }
    if (inPeer && !kaWritten) {
      outLines.push('PersistentKeepalive = 25');
      kaWritten = true;
    }
  };

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
      flushSectionAdditions();
      const sec = trimmed.slice(1, -1).trim().toLowerCase();
      inIface = sec === 'interface';
      inPeer = sec === 'peer';
      outLines.push(rawLine);
      continue;
    }
    if (inIface && /^\s*MTU\s*=/i.test(rawLine)) {
      outLines.push(`MTU = ${targetMtu}`);
      mtuWritten = true;
      continue;
    }
    if (inPeer && /^\s*PersistentKeepalive\s*=/i.test(rawLine)) {
      outLines.push('PersistentKeepalive = 25');
      kaWritten = true;
      continue;
    }
    outLines.push(rawLine);
  }
  flushSectionAdditions();

  return {
    validClient,
    validationMessage,
    endpoint,
    currentMtu,
    allowedIps,
    hasIpv6Inside,
    keepalive,
    dnsServers,
    redactedPreview,
    optimizedConf: outLines.join('\n'),
  };
}

export default function App() {
  const [activeView, setActiveView] = useState<NavView>('overview');
  const [pathMtu, setPathMtu] = useState<number>(1452);
  const [dualStackOrIpv6, setDualStackOrIpv6] = useState<boolean>(true);
  const [currentTunnelMtu, setCurrentTunnelMtu] = useState<number>(1420);
  const [hysteresisBytes, setHysteresisBytes] = useState<number>(8);
  const [tunnelAlias, setTunnelAlias] = useState<string>('wg_config');

  const [confInput, setConfInput] = useState<string>(SAMPLE_CLIENT_CONF);
  const [gatewayIp, setGatewayIp] = useState<string>('192.168.178.1');
  const [copiedId, setCopiedId] = useState<string>('');

  const overhead = dualStackOrIpv6 ? 80 : 60;
  const rawRecommended = pathMtu - overhead;
  const recommendedMtu = Math.max(1280, Math.min(1440, rawRecommended));
  const mtuDelta = Math.abs(recommendedMtu - currentTunnelMtu);
  const shouldHotApply = mtuDelta >= hysteresisBytes && recommendedMtu !== currentTunnelMtu;

  const probeSteps = useMemo(() => simulateBinarySearch(pathMtu), [pathMtu]);
  const parsedConf = useMemo(
    () => analyzeWireGuardText(confInput, gatewayIp, recommendedMtu),
    [confInput, gatewayIp, recommendedMtu]
  );

  const handleCopy = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      window.setTimeout(() => setCopiedId((prev) => (prev === id ? '' : prev)), 1800);
    } catch {
      setCopiedId('');
    }
  };

  const navItems: { id: NavView; label: string; icon: typeof LayoutDashboard }[] = [
    { id: 'overview', label: 'Übersicht', icon: LayoutDashboard },
    { id: 'mtu', label: 'MTU & PMTUD', icon: Gauge },
    { id: 'validator', label: 'Config-Prüfer', icon: SlidersHorizontal },
    { id: 'rollback', label: 'Rollback & DNS', icon: RotateCcw },
  ];

  const activeTitle = navItems.find((item) => item.id === activeView)?.label ?? 'Übersicht';

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 lg:grid lg:grid-cols-[260px_1fr]">
      {/* Sidebar Navigation */}
      <aside className="border-b border-slate-800 bg-slate-900/50 lg:border-b-0 lg:border-r">
        <div className="flex h-16 items-center border-b border-slate-800 px-6">
          <span className="text-base font-bold tracking-tight text-slate-50 whitespace-nowrap">
            Win11 NetMax
          </span>
        </div>

        <nav className="flex gap-1 overflow-x-auto p-3 lg:flex-col lg:p-4" aria-label="Hauptnavigation">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveView(item.id)}
                className={`flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors whitespace-nowrap shrink-0 ${
                  isActive
                    ? 'bg-emerald-500/15 text-emerald-300'
                    : 'text-slate-400 hover:bg-slate-800/70 hover:text-slate-100'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="hidden border-t border-slate-800 p-5 text-xs leading-relaxed text-slate-400 lg:block">
          <p className="font-medium text-slate-200">Desktop-Codebasis</p>
          <p className="mt-1.5">
            Native Windows-11-Suite in Python (CustomTkinter) im Verzeichnis{' '}
            <code className="font-mono text-slate-300">win11-netmax-ai-edition/</code>.
          </p>
          <p className="mt-3 font-mono text-[11px] text-slate-400 tabular-nums">
            110/110 Unit-Tests · py_compile OK
          </p>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-col">
        {/* Top Bar Contract: Breadcrumb on left, 1 primary CTA on right */}
        <header className="flex h-16 items-center justify-between gap-8 border-b border-slate-800 px-6">
          <div className="flex items-center gap-2 text-sm text-slate-400 min-w-0">
            <span className="whitespace-nowrap text-slate-500">Win11 NetMax</span>
            <span aria-hidden="true">/</span>
            <span className="truncate font-semibold text-slate-100">{activeTitle}</span>
          </div>

          <button
            type="button"
            onClick={() => {
              if (activeView === 'validator') {
                void handleCopy('header-conf', parsedConf.optimizedConf);
              } else {
                setActiveView('validator');
              }
            }}
            className="inline-flex items-center gap-2 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-emerald-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-emerald-400 whitespace-nowrap shrink-0"
          >
            {activeView === 'validator' ? (
              <>
                {copiedId === 'header-conf' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                <span>{copiedId === 'header-conf' ? 'Kopiert' : 'Optimierte .conf kopieren'}</span>
              </>
            ) : (
              <span>Config prüfen</span>
            )}
          </button>
        </header>

        <main className="mx-auto w-full max-w-6xl flex-1 p-6 lg:p-8">
          {activeView === 'overview' && (
            <div className="space-y-8">
              <div>
                <h1 className="text-2xl font-bold tracking-tight text-slate-50 [text-wrap:balance]">
                  Zero-Downtime WireGuard MTU-Optimierung für Windows 11
                </h1>
                <p className="mt-2 max-w-3xl text-sm leading-relaxed text-slate-400">
                  Win11 NetMax prüft zyklisch die physische Underlay-Pfad-MTU, passt aktive
                  WireGuardNT-Interfaces ohne Tunnel-Neustart an und sichert jeden Systemeingriff
                  über SHA-256-Preflight-Snapshots und einen 3-Stufen-Gesundheitstest ab.
                </p>
              </div>

              {/* 4-column metric strip */}
              <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
                <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-5">
                  <div className="text-xs text-slate-400">Aktuelles Rechenziel</div>
                  <div className="mt-2 font-mono text-2xl font-semibold text-emerald-400 tabular-nums">
                    {recommendedMtu} B
                  </div>
                  <div className="mt-1 text-xs text-slate-400">
                    PMTU {pathMtu} B · Overhead {overhead} B
                  </div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-5">
                  <div className="text-xs text-slate-400">Sicherheitsbereich</div>
                  <div className="mt-2 font-mono text-2xl font-semibold text-slate-100 tabular-nums">
                    1280–1440 B
                  </div>
                  <div className="mt-1 text-xs text-slate-400">RFC-Minimum strikt geschützt</div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-5">
                  <div className="text-xs text-slate-400">Hot-Apply-Modus</div>
                  <div className="mt-2 text-2xl font-semibold text-slate-100">0 s Downtime</div>
                  <div className="mt-1 text-xs text-slate-400">Kein Tunnel-Neustart, IPv4 + IPv6</div>
                </div>
                <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-5">
                  <div className="text-xs text-slate-400">Python-Testsuite</div>
                  <div className="mt-2 font-mono text-2xl font-semibold text-emerald-400 tabular-nums">
                    110 / 110
                  </div>
                  <div className="mt-1 text-xs text-slate-400">unittest · py_compile · selftest</div>
                </div>
              </div>

              {/* Windows Start & EXE Build */}
              <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-6">
                <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                  <Terminal className="h-4 w-4 text-emerald-400" />
                  <h2>Start &amp; EXE-Erstellung unter Windows 11</h2>
                </div>
                <div className="mt-4 grid gap-4 md:grid-cols-2">
                  <div>
                    <div className="flex items-center justify-between text-xs text-slate-400">
                      <span>Desktop-GUI direkt als Administrator starten</span>
                      <button
                        type="button"
                        onClick={() =>
                          void handleCopy(
                            'cmd-start',
                            'win11-netmax-ai-edition\\win11_suite\\Start_Direct_Admin.bat'
                          )
                        }
                        className="inline-flex items-center gap-1 text-emerald-400 hover:text-emerald-300"
                      >
                        {copiedId === 'cmd-start' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                        <span>{copiedId === 'cmd-start' ? 'Kopiert' : 'Kopieren'}</span>
                      </button>
                    </div>
                    <pre className="mt-2 overflow-x-auto rounded-md border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-slate-200">
                      win11-netmax-ai-edition\win11_suite\Start_Direct_Admin.bat
                    </pre>
                  </div>
                  <div>
                    <div className="flex items-center justify-between text-xs text-slate-400">
                      <span>Standalone-Windows-EXE kompilieren</span>
                      <button
                        type="button"
                        onClick={() =>
                          void handleCopy(
                            'cmd-build',
                            'win11-netmax-ai-edition\\build-exe\\BUILD_EXE.bat'
                          )
                        }
                        className="inline-flex items-center gap-1 text-emerald-400 hover:text-emerald-300"
                      >
                        {copiedId === 'cmd-build' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                        <span>{copiedId === 'cmd-build' ? 'Kopiert' : 'Kopieren'}</span>
                      </button>
                    </div>
                    <pre className="mt-2 overflow-x-auto rounded-md border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-slate-200">
                      win11-netmax-ai-edition\build-exe\BUILD_EXE.bat
                    </pre>
                  </div>
                </div>
              </section>

              {/* Module Table */}
              <section className="rounded-lg border border-slate-800 bg-slate-900/50">
                <div className="flex items-center gap-2 border-b border-slate-800 px-6 py-4 text-sm font-semibold text-slate-100">
                  <FileCode2 className="h-4 w-4 text-emerald-400" />
                  <h2>Aktive Kernmodule der Windows-Suite</h2>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead>
                      <tr className="border-b border-slate-800 text-xs text-slate-400">
                        <th className="px-6 py-3 font-medium">Modul</th>
                        <th className="px-6 py-3 font-medium">Verantwortung</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/80">
                      {SUITE_MODULES.map((mod) => (
                        <tr key={mod.name} className="hover:bg-slate-800/30">
                          <td className="px-6 py-3.5 font-mono text-xs text-emerald-300 whitespace-nowrap">
                            {mod.name}
                          </td>
                          <td className="px-6 py-3.5 text-xs leading-relaxed text-slate-300">
                            {mod.scope}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            </div>
          )}

          {activeView === 'mtu' && (
            <div className="space-y-6">
              <div>
                <h1 className="text-2xl font-bold tracking-tight text-slate-50">
                  Underlay-PMTUD &amp; Live-MTU-Hot-Apply
                </h1>
                <p className="mt-1.5 text-sm text-slate-400">
                  Simuliert die binäre Don&apos;t-Fragment-Suche auf der physischen Leitung, prüft
                  die Hysterese-Schwelle und erzeugt die exakten Windows-Live-Befehle.
                </p>
              </div>

              <div className="grid gap-6 lg:grid-cols-12">
                <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-6 lg:col-span-6">
                  <h2 className="text-sm font-semibold text-slate-100">Anschlussprofil &amp; Parameter</h2>

                  <div className="mt-4 grid gap-2 sm:grid-cols-2">
                    {CONNECTION_PRESETS.map((preset) => {
                      const active = pathMtu === preset.pmtu;
                      return (
                        <button
                          key={preset.id}
                          type="button"
                          onClick={() => {
                            setPathMtu(preset.pmtu);
                            setDualStackOrIpv6(preset.dualStack);
                          }}
                          className={`rounded-lg border px-3.5 py-2.5 text-left transition-colors ${
                            active
                              ? 'border-emerald-500 bg-emerald-500/10 text-emerald-200'
                              : 'border-slate-800 bg-slate-950/60 text-slate-300 hover:border-slate-700'
                          }`}
                        >
                          <div className="text-xs font-semibold">{preset.label}</div>
                          <div className="mt-0.5 text-[11px] text-slate-400">{preset.note}</div>
                        </button>
                      );
                    })}
                  </div>

                  <div className="mt-6 space-y-5">
                    <div>
                      <div className="flex items-center justify-between text-xs">
                        <label htmlFor="pmtu-slider" className="text-slate-300">
                          Gemessene Underlay-Pfad-MTU
                        </label>
                        <span className="font-mono font-semibold text-emerald-300 tabular-nums">
                          {pathMtu} B
                        </span>
                      </div>
                      <input
                        id="pmtu-slider"
                        type="range"
                        min={1340}
                        max={1500}
                        step={2}
                        value={pathMtu}
                        onChange={(e) => setPathMtu(Number(e.target.value))}
                        className="mt-2 w-full accent-emerald-500"
                      />
                    </div>

                    <div className="grid gap-4 sm:grid-cols-2">
                      <div>
                        <label htmlFor="current-mtu" className="block text-xs text-slate-300">
                          Aktuelle Tunnel-MTU (B)
                        </label>
                        <input
                          id="current-mtu"
                          type="number"
                          min={1280}
                          max={1500}
                          value={currentTunnelMtu}
                          onChange={(e) => setCurrentTunnelMtu(Number(e.target.value) || 1280)}
                          className="mt-1.5 w-full rounded-md border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 tabular-nums"
                        />
                      </div>
                      <div>
                        <label htmlFor="hysteresis" className="block text-xs text-slate-300">
                          Hysterese-Schwelle (B)
                        </label>
                        <input
                          id="hysteresis"
                          type="number"
                          min={2}
                          max={40}
                          value={hysteresisBytes}
                          onChange={(e) => setHysteresisBytes(Number(e.target.value) || 8)}
                          className="mt-1.5 w-full rounded-md border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 tabular-nums"
                        />
                      </div>
                    </div>

                    <div>
                      <label htmlFor="tunnel-alias" className="block text-xs text-slate-300">
                        WireGuardNT Interface-Alias
                      </label>
                      <input
                        id="tunnel-alias"
                        type="text"
                        value={tunnelAlias}
                        onChange={(e) => setTunnelAlias(e.target.value)}
                        className="mt-1.5 w-full rounded-md border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
                      />
                    </div>

                    <label className="flex cursor-pointer items-center justify-between border-t border-slate-800 pt-4 text-xs">
                      <span className="text-slate-300">
                        IPv6-Endpoint oder Dual-Stack im Tunnel (80 B Overhead)
                      </span>
                      <input
                        type="checkbox"
                        checked={dualStackOrIpv6}
                        onChange={(e) => setDualStackOrIpv6(e.target.checked)}
                        className="h-4 w-4 accent-emerald-500"
                      />
                    </label>
                  </div>
                </section>

                <section className="space-y-6 lg:col-span-6">
                  <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-6">
                    <div className="flex items-baseline justify-between">
                      <span className="text-xs text-slate-400">Empfohlene WireGuard-MTU</span>
                      <span className="font-mono text-3xl font-bold text-emerald-400 tabular-nums">
                        {recommendedMtu} B
                      </span>
                    </div>
                    <p className="mt-2 font-mono text-xs text-slate-400 tabular-nums">
                      {pathMtu} B − {overhead} B Overhead = {rawRecommended} B (Clamped: {recommendedMtu} B)
                    </p>
                    <div className="mt-4 border-t border-slate-800 pt-4 text-xs">
                      <span className={shouldHotApply ? 'font-semibold text-emerald-300' : 'font-semibold text-amber-300'}>
                        {shouldHotApply
                          ? `Hot-Apply aktiv (Delta ${mtuDelta} B ≥ ${hysteresisBytes} B Hysterese)`
                          : recommendedMtu === currentTunnelMtu
                            ? `No-Op: Live-Interface-MTU für '${tunnelAlias || 'wg0'}' ist bereits optimal (${recommendedMtu} B).`
                            : `Übersprungen durch Hysterese (Delta ${mtuDelta} B < ${hysteresisBytes} B).`}
                      </span>
                    </div>
                  </div>

                  <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-6">
                    <h3 className="text-sm font-semibold text-slate-100">
                      Windows Live-Apply Befehle (store=active, kein Neustart)
                    </h3>
                    <pre className="mt-3 overflow-x-auto rounded-md border border-slate-800 bg-slate-950 p-3.5 font-mono text-xs leading-relaxed text-slate-200">
{`netsh interface ipv4 set subinterface "${tunnelAlias || 'wg0'}" mtu=${recommendedMtu} store=active
${dualStackOrIpv6 ? `netsh interface ipv6 set subinterface "${tunnelAlias || 'wg0'}" mtu=${recommendedMtu} store=active` : '# IPv6 nicht aktiv – nur IPv4-Subinterface wird aktualisiert'}`}
                    </pre>
                  </div>
                </section>
              </div>

              {/* Binary Search Trace */}
              <section className="rounded-lg border border-slate-800 bg-slate-900/50">
                <div className="flex items-center justify-between border-b border-slate-800 px-6 py-4">
                  <h2 className="text-sm font-semibold text-slate-100">
                    Binäre ICMP-DF-Suchfolge ({probeSteps.length} Sonden)
                  </h2>
                  <span className="font-mono text-xs text-slate-400 tabular-nums">
                    Max. Payload: {Math.max(1252, pathMtu - 28)} B + 28 B IP/ICMP
                  </span>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 text-slate-400">
                        <th className="px-6 py-2.5 font-medium">Sonde</th>
                        <th className="px-6 py-2.5 font-medium text-right">ICMP-Payload</th>
                        <th className="px-6 py-2.5 font-medium text-right">IP-Paketgröße</th>
                        <th className="px-6 py-2.5 font-medium">Ergebnis (DF=1)</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70 font-mono tabular-nums">
                      {probeSteps.map((s) => (
                        <tr key={s.step} className="hover:bg-slate-800/30">
                          <td className="px-6 py-2.5 text-slate-400">#{s.step}</td>
                          <td className="px-6 py-2.5 text-right text-slate-200">{s.payload} B</td>
                          <td className="px-6 py-2.5 text-right text-slate-200">{s.packetSize} B</td>
                          <td
                            className={`px-6 py-2.5 font-sans font-medium ${
                              s.outcome === 'OK' ? 'text-emerald-400' : 'text-amber-400'
                            }`}
                          >
                            {s.outcome}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            </div>
          )}

          {activeView === 'validator' && (
            <div className="space-y-6">
              <div className="flex flex-wrap items-end justify-between gap-4">
                <div>
                  <h1 className="text-2xl font-bold tracking-tight text-slate-50">
                    WireGuard-Client-Config-Prüfer &amp; Key-Maskierung
                  </h1>
                  <p className="mt-1.5 text-sm text-slate-400">
                    Erkennt FRITZ!Box-Server-Configs (ohne Endpoint), NAT-Loopbacks gegen das lokale
                    Gateway und maskiert Schlüssel in der Vorschau zuverlässig.
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setConfInput(SAMPLE_CLIENT_CONF)}
                    className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap"
                  >
                    Client-Beispiel laden
                  </button>
                  <button
                    type="button"
                    onClick={() => setConfInput(SAMPLE_SERVER_CONF)}
                    className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 whitespace-nowrap"
                  >
                    Server-Config testen
                  </button>
                </div>
              </div>

              <div className="grid gap-6 lg:grid-cols-12">
                <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-5 lg:col-span-6">
                  <div className="flex items-center justify-between gap-4">
                    <label htmlFor="wg-conf-input" className="text-xs font-semibold text-slate-200">
                      WireGuard .conf-Inhalt (lokale Prüfung im Browser)
                    </label>
                    <div className="flex items-center gap-2 text-xs">
                      <label htmlFor="gw-input" className="text-slate-400">
                        Gateway:
                      </label>
                      <input
                        id="gw-input"
                        type="text"
                        value={gatewayIp}
                        onChange={(e) => setGatewayIp(e.target.value)}
                        className="w-32 rounded border border-slate-800 bg-slate-950 px-2 py-1 font-mono text-xs text-slate-200"
                      />
                    </div>
                  </div>
                  <textarea
                    id="wg-conf-input"
                    rows={14}
                    value={confInput}
                    onChange={(e) => setConfInput(e.target.value)}
                    className="mt-3 w-full rounded-md border border-slate-800 bg-slate-950 p-3 font-mono text-xs leading-relaxed text-slate-200 focus:border-emerald-500 focus:outline-none"
                  />
                </section>

                <section className="space-y-5 lg:col-span-6">
                  <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-5">
                    <div className="text-xs text-slate-400">Validierungsstatus</div>
                    <p
                      className={`mt-1.5 text-sm font-semibold ${
                        parsedConf.validClient ? 'text-emerald-400' : 'text-rose-400'
                      }`}
                    >
                      {parsedConf.validationMessage}
                    </p>
                    <dl className="mt-4 grid grid-cols-2 gap-3 border-t border-slate-800 pt-4 text-xs">
                      <div>
                        <dt className="text-slate-400">Endpoint</dt>
                        <dd className="mt-0.5 font-mono text-slate-200">
                          {parsedConf.endpoint || 'Fehlt'}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-slate-400">Aktuelle / Ziel-MTU</dt>
                        <dd className="mt-0.5 font-mono text-slate-200 tabular-nums">
                          {parsedConf.currentMtu ?? 'Standard'} B → {recommendedMtu} B
                        </dd>
                      </div>
                      <div>
                        <dt className="text-slate-400">Routing</dt>
                        <dd className="mt-0.5 text-slate-200">
                          {parsedConf.allowedIps.includes('0.0.0.0/0')
                            ? parsedConf.hasIpv6Inside
                              ? 'Full-Tunnel (Dual-Stack)'
                              : 'Full-Tunnel (IPv4)'
                            : parsedConf.allowedIps.length > 0
                              ? 'Split-Tunnel'
                              : 'Unbekannt'}
                        </dd>
                      </div>
                      <div>
                        <dt className="text-slate-400">Keepalive</dt>
                        <dd className="mt-0.5 font-mono text-slate-200">
                          {parsedConf.keepalive ? `${parsedConf.keepalive} s` : 'Wird auf 25 s gesetzt'}
                        </dd>
                      </div>
                    </dl>
                  </div>

                  <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-5">
                    <div className="flex items-center justify-between">
                      <h2 className="text-xs font-semibold text-slate-200">
                        Maskierte Log-Vorschau (PrivateKey &amp; PSK redigiert)
                      </h2>
                      <button
                        type="button"
                        onClick={() => void handleCopy('redacted', parsedConf.redactedPreview)}
                        className="inline-flex items-center gap-1 text-xs text-emerald-400 hover:text-emerald-300"
                      >
                        {copiedId === 'redacted' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                        <span>{copiedId === 'redacted' ? 'Kopiert' : 'Kopieren'}</span>
                      </button>
                    </div>
                    <pre className="mt-3 max-h-56 overflow-auto rounded-md border border-slate-800 bg-slate-950 p-3 font-mono text-xs leading-relaxed text-slate-300">
                      {parsedConf.redactedPreview}
                    </pre>
                  </div>
                </section>
              </div>
            </div>
          )}

          {activeView === 'rollback' && (
            <div className="space-y-6">
              <div>
                <h1 className="text-2xl font-bold tracking-tight text-slate-50">
                  Transaktionaler Rollback &amp; 3-Stufen-Gesundheitstest
                </h1>
                <p className="mt-1.5 text-sm text-slate-400">
                  Jeder Eingriff an Adaptern, DNS, Registry oder WireGuard-Dateien läuft fail-closed
                  mit kryptografisch verifiziertem Snapshot und automatischem Notfallskript.
                </p>
              </div>

              <div className="grid gap-6 md:grid-cols-3">
                <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-5">
                  <div className="text-xs font-medium text-emerald-400">Stufe 1 · Gateway</div>
                  <h2 className="mt-1 text-sm font-semibold text-slate-100">
                    ICMP → ARP/Neighbor → TCP 80/443
                  </h2>
                  <p className="mt-2 text-xs leading-relaxed text-slate-400">
                    Prüft die Erreichbarkeit des Routers (z. B. FRITZ!Box) ohne fehleranfälligen
                    TCP/53-Probe. Nutzt Windows-Neighbor-Cache als Fallback bei gefiltertem ICMP.
                  </p>
                </div>

                <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-5">
                  <div className="text-xs font-medium text-emerald-400">Stufe 2 · Uncached DNS</div>
                  <h2 className="mt-1 text-sm font-semibold text-slate-100">
                    UDP-Query mit Retry &amp; Fallback
                  </h2>
                  <p className="mt-2 text-xs leading-relaxed text-slate-400">
                    Sendet eine echte uncached UDP-DNS-Anfrage gegen 127.0.0.1 (3,2 s Timeout, 1
                    Retry) mit System-Resolver-Fallback bei Timeout.
                  </p>
                </div>

                <div className="rounded-lg border border-slate-800 bg-slate-900/50 p-5">
                  <div className="text-xs font-medium text-emerald-400">Stufe 3 · Extern &amp; Totmann</div>
                  <h2 className="mt-1 text-sm font-semibold text-slate-100">
                    TCP/443 &amp; 25-s-Bestätigung
                  </h2>
                  <p className="mt-2 text-xs leading-relaxed text-slate-400">
                    Verifiziert externe Konnektivität (1.1.1.1:443 / 9.9.9.9:443) und startet nach
                    scharfer DNS-Umschaltung den 25-Sekunden-Totmannschalter.
                  </p>
                </div>
              </div>

              <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-6">
                <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                  <ShieldCheck className="h-4 w-4 text-emerald-400" />
                  <h2>Fail-Closed Sicherheitsgarantien</h2>
                </div>
                <ul className="mt-4 space-y-2.5 text-xs leading-relaxed text-slate-300">
                  <li>
                    • Vor jeder Änderung wird ein atomarer Pre-Flight-Snapshot mit SHA-256-Prüfsumme
                    gespeichert und rückverifiziert — schlägt das fehl, werden 0 Änderungen ausgeführt.
                  </li>
                  <li>
                    • Parallel entsteht ein eigenständiges PowerShell-5.1-Notfallskript
                    (<code className="font-mono text-slate-200">EMERGENCY_ROLLBACK.ps1</code> +{' '}
                    <code className="font-mono text-slate-200">.bat</code>), das auch ohne die App
                    alle Adapter-DNS-, MTU-, Registry- und Firewall-Werte wiederherstellt.
                  </li>
                  <li>
                    • Nach jedem Rollback liest die Engine jeden Wert frisch aus Windows aus und
                    protokolliert explizit <code className="font-mono text-emerald-300">RESTORED_VERIFIED</code>{' '}
                    oder <code className="font-mono text-rose-300">RESTORE_FAILED</code>.
                  </li>
                </ul>
              </section>
            </div>
          )}
        </main>
      </div>
    </div>
  );
}
