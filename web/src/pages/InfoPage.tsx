import { useEffect, useMemo, useState } from 'react';
import type { ReactNode } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowCircleDown,
  ArrowCircleUp,
  ArrowCounterClockwise,
  ArrowRight,
  ArrowsClockwise,
  ArrowSquareOut,
  Broadcast,
  CaretDown,
  CaretUp,
  Check,
  CircleNotch,
  Clock,
  CloudArrowDown,
  Cpu,
  Database,
  DownloadSimple,
  Globe,
  HardDrive,
  HardDrives,
  Memory,
  Network,
  Package,
  Pulse,
  Power,
  ShieldCheck,
  Trophy,
  UploadSimple,
  Users,
  WarningCircle,
  WifiHigh,
} from '../components/icons';
import type { Icon } from '../components/icons';
import type { ComponentType } from 'react';
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { api, ApiError, localizedErrorMessage } from '../lib/api';
import { copyToClipboard } from '../lib/clipboard';
import type { StepUpCreds } from '../lib/api';
import { StepUpModal } from '../components/StepUpModal';
import { useI18n } from '../i18n/I18nContext';
import { useTheme } from '../theme/ThemeContext';
import { cn, formatBytes } from '../lib/utils';
import type { Admin, NodeServer, PanelUpdateStatus, ReleaseEntry, TelemetryWindow, TunnelItem } from '../types';
import { Badge, Button, Input, Modal } from '../components/ui/Primitives';
import { useConfirm } from '../components/ui/ConfirmModal';
import { FileDropButton } from '../components/ui/FileDropButton';
import { Tooltip as UiTooltip } from '../components/ui/Tooltip';
import { Select } from '../components/ui/Select';
import { CloneIcon, ConfigCodeIcon, MetricsChartIcon, SwapLayersIcon } from '../components/icons';

type Tone = 'ok' | 'warn' | 'bad' | 'muted';
type MetricKey = 'network' | 'sockets' | 'online' | 'resources';
type SeriesKey = 'rxKB' | 'txKB' | 'tcp' | 'udp' | 'online' | 'cpu' | 'ram' | 'swap' | 'disk';

interface ChartPoint {
  ts: number;
  rxKB: number;
  txKB: number;
  tcp: number;
  udp: number;
  online: number;
  cpu: number;
  ram: number;
  swap: number;
  disk: number;
}

interface SeriesDef {
  key: SeriesKey;
  name: string;
  color: string;
  dashed?: boolean;
  opacity?: number;
}

const WINDOW_DURATION_MS: Record<TelemetryWindow, number> = {
  '2m': 2 * 60 * 1000,
  '10m': 10 * 60 * 1000,
  '30m': 30 * 60 * 1000,
  '1h': 60 * 60 * 1000,
  '24h': 24 * 60 * 60 * 1000,
};

function formatLocalTime(iso: string): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) {
    return iso.slice(11, 19);
  }
  return d.toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

function formatAxisTime(tsMs: number, windowRange: TelemetryWindow): string {
  const d = new Date(tsMs);
  if (Number.isNaN(d.getTime())) return '';
  if (windowRange === '2m' || windowRange === '10m') {
    return d.toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    });
  }
  return d.toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
}

function formatTooltipTime(tsMs: number): string {
  const d = new Date(tsMs);
  if (Number.isNaN(d.getTime())) return '';
  return d.toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

function clampNumber(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  return Math.min(max, Math.max(min, value));
}

function formatBytesPair(used: number, total: number): string {
  const u = formatBytes(used);
  const t = formatBytes(total);
  const uParts = u.split(' ');
  const tParts = t.split(' ');
  if (uParts.length === 2 && tParts.length === 2 && uParts[1] === tParts[1]) {
    return `${uParts[0]} / ${tParts[0]} ${tParts[1]}`;
  }
  return `${u} / ${t}`;
}

function computeNiceScale(maxVal: number, integerOnly: boolean): { domain: [number, number]; ticks: number[] } {
  if (!Number.isFinite(maxVal) || maxVal <= 0) {
    return { domain: [0, 4], ticks: [0, 1, 2, 3, 4] };
  }
  const targetTop = Math.max(maxVal * 1.18, integerOnly ? 1 : 0.4);
  const roughStep = targetTop / 4;
  const exp = Math.floor(Math.log10(roughStep));
  const pow10 = Math.pow(10, exp);
  const frac = roughStep / pow10;
  let niceFrac = 10;
  if (frac <= 1) niceFrac = 1;
  else if (frac <= 2) niceFrac = 2;
  else if (frac <= 2.5) niceFrac = integerOnly && pow10 < 10 ? 5 : 2.5;
  else if (frac <= 5) niceFrac = 5;

  let step = niceFrac * pow10;
  if (integerOnly) {
    step = Math.max(1, Math.ceil(step));
  }
  let top = Math.ceil(targetTop / step) * step;
  if (top < maxVal * 1.15) {
    top += step;
  }
  top = Number(top.toFixed(2));
  const count = Math.max(1, Math.round(top / step));
  const ticks: number[] = [];
  for (let i = 0; i <= count; i++) {
    ticks.push(Number((i * step).toFixed(2)));
  }
  return { domain: [0, top], ticks };
}

function formatUptime(sec?: number): string {
  if (!sec || sec <= 0) return '-';
  const days = Math.floor(sec / 86400);
  const hours = Math.floor((sec % 86400) / 3600);
  const mins = Math.floor((sec % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h ${mins}m`;
  if (hours > 0) return `${hours}h ${mins}m`;
  return `${Math.max(1, mins)}m`;
}

function clampPct(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.min(100, Math.max(0, Math.round(value)));
}

function loadTone(pct: number): string {
  if (pct >= 90) return 'rgb(var(--status-bad))';
  if (pct >= 75) return 'rgb(var(--status-warn))';
  return 'rgb(var(--accent))';
}

function Tile({ icon: IconCmp, tone = 'accent' }: { icon: Icon; tone?: 'accent' | 'ok' | 'warn' }) {
  const toneCls =
    tone === 'ok'
      ? 'bg-ok/15 text-ok'
      : tone === 'warn'
        ? 'bg-warn/15 text-warn'
        : 'bg-accent/15 text-accent';
  return (
    <span className={cn('flex h-9 w-9 shrink-0 items-center justify-center rounded-[11px]', toneCls)}>
      <IconCmp size={19} />
    </span>
  );
}

function Led({ tone, pulse = false }: { tone: Tone; pulse?: boolean }) {
  const map = { ok: 'bg-ok', warn: 'bg-warn', bad: 'bg-bad', muted: 'bg-inkMuted' };
  return (
    <span className="relative inline-flex h-2 w-2 shrink-0">
      {pulse && <span className={cn('absolute inline-flex h-full w-full animate-ping rounded-full opacity-60', map[tone])} />}
      <span className={cn('relative inline-flex h-2 w-2 rounded-full', map[tone])} />
    </span>
  );
}

function Ring({
  label,
  value,
  icon: IconCmp,
  sub,
  subLine2,
  muted,
}: {
  label: string;
  value: number;
  icon: Icon | ComponentType<{ size?: number; className?: string }>;
  sub: string;
  subLine2?: string;
  muted?: boolean;
}) {
  const pct = clampPct(value);
  const size = 80;
  const stroke = 7;
  const r = (size - stroke) / 2;
  const c = 2 * Math.PI * r;
  const tooltipText = subLine2 ? `${sub} · ${subLine2}` : sub;
  return (
    <div className="flex min-w-0 flex-col items-center gap-1.5">
      <div className="relative" style={{ width: size, height: size }}>
        <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="-rotate-90">
          <circle cx={size / 2} cy={size / 2} r={r} fill="none" strokeWidth={stroke} style={{ stroke: 'rgb(var(--divider))' }} />
          <circle
            cx={size / 2}
            cy={size / 2}
            r={r}
            fill="none"
            strokeWidth={stroke}
            strokeLinecap="round"
            strokeDasharray={c}
            strokeDashoffset={muted ? c : c - (c * pct) / 100}
            style={{ stroke: loadTone(pct), transition: 'stroke-dashoffset 700ms cubic-bezier(0.22, 1, 0.36, 1), stroke 300ms' }}
          />
        </svg>
        <div dir="ltr" className="absolute inset-0 flex flex-col items-center justify-center">
          <span className={cn('text-[19px] font-bold leading-none tabular-nums', muted ? 'text-inkMuted' : 'text-ink')}>
            {muted ? '—' : pct}
            {!muted && <span className="text-[10px] font-semibold text-inkMuted">%</span>}
          </span>
        </div>
      </div>
      <div className="flex max-w-full flex-col items-center gap-0.5 text-center">
        <span className="inline-flex items-center gap-1 text-xs font-semibold text-ink">
          <IconCmp size={13} className="shrink-0 text-inkMuted" />
          {label}
        </span>
        <UiTooltip content={tooltipText}>
          <div dir="ltr" className="flex flex-col items-center font-mono text-[10px] leading-[1.35] text-inkMuted">
            <span className="whitespace-nowrap">{sub}</span>
            {subLine2 && <span className="whitespace-nowrap text-[9.5px] opacity-85">{subLine2}</span>}
          </div>
        </UiTooltip>
      </div>
    </div>
  );
}

function SharpBar({ label, value }: { label: string; value: number }) {
  const pct = clampPct(value);
  return (
    <div className="min-w-0">
      <div className="mb-1 flex items-center justify-between text-[10px] font-semibold uppercase tracking-wide text-inkMuted">
        <span>{label}</span>
        <span dir="ltr" className="font-mono tabular-nums text-ink">
          {pct}%
        </span>
      </div>
      <div className="h-[3px] w-full bg-divider">
        <div className="h-full transition-all duration-500" style={{ width: `${pct}%`, background: loadTone(pct) }} />
      </div>
    </div>
  );
}

function StripCell({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <div className={cn('flex items-center gap-1.5 whitespace-nowrap border-s border-hairline px-3 py-2 first:border-s-0', className)}>
      {children}
    </div>
  );
}

function StatusCell({ label, value, tone }: { label: string; value: string; tone: Tone }) {
  return (
    <div className="flex min-w-0 items-center gap-1.5 border-s border-hairline px-2.5 py-1.5 text-[11px] first:border-s-0">
      <Led tone={tone} />
      <span className="text-inkMuted">{label}</span>
      <span dir="ltr" className="font-mono font-semibold tabular-nums text-ink">
        {value}
      </span>
    </div>
  );
}

function SectionHead({ title, badge, tone }: { title: string; badge: string; tone: 'emerald' | 'amber' }) {
  return (
    <div className="flex items-center justify-between gap-2">
      <h2 className="text-sm font-semibold text-ink">{title}</h2>
      <Badge tone={tone}>{badge}</Badge>
    </div>
  );
}

export function InfoPage({ currentAdmin }: { currentAdmin?: Admin }) {
  const { t } = useI18n();
  const { theme } = useTheme();
  const queryClient = useQueryClient();
  const confirm = useConfirm();
  const isSuper = !currentAdmin || currentAdmin.role === 'super_admin';
  const [expandedNode, setExpandedNode] = useState<number | null>(null);
  const [metric, setMetric] = useState<MetricKey>('network');
  const [windowRange, setWindowRange] = useState<TelemetryWindow>('10m');
  const [hiddenSeries, setHiddenSeries] = useState<Record<string, boolean>>({});

  const [configModalOpen, setConfigModalOpen] = useState(false);
  const [configNodeId, setConfigNodeId] = useState<string>('');
  const [configCopied, setConfigCopied] = useState(false);
  const [metricsModalOpen, setMetricsModalOpen] = useState(false);
  const [metricsNodeId, setMetricsNodeId] = useState<string>('');

  const [opsFeedback, setOpsFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const [backupBusy, setBackupBusy] = useState(false);
  const [stepUpAction, setStepUpAction] = useState<((creds: StepUpCreds) => void) | null>(null);
  const requestStepUp = (action: (creds: StepUpCreds) => void) => setStepUpAction(() => action);
  const [restoreOpen, setRestoreOpen] = useState(false);
  const [restoreFile, setRestoreFile] = useState<File | null>(null);
  const [restorePassphrase, setRestorePassphrase] = useState('');
  const [restartConfirmOpen, setRestartConfirmOpen] = useState(false);
  const [restartingPanel, setRestartingPanel] = useState(false);

  const [panelVersionModalOpen, setPanelVersionModalOpen] = useState(false);
  const [xrayVersionModalOpen, setXrayVersionModalOpen] = useState(false);
  const [selectedPanelRelease, setSelectedPanelRelease] = useState<ReleaseEntry | null>(null);
  const [selectedXrayRelease, setSelectedXrayRelease] = useState<ReleaseEntry | null>(null);
  const [xrayTargetNodeId, setXrayTargetNodeId] = useState<string>('all');
  const [versionApplying, setVersionApplying] = useState(false);
  const [panelUpdateStatus, setPanelUpdateStatus] = useState<PanelUpdateStatus | null>(null);
  const [panelUpdateError, setPanelUpdateError] = useState<{ text: string; remediation: string; rolledBack: boolean } | null>(null);
  const [remediationCopied, setRemediationCopied] = useState(false);

  const infoQuery = useQuery({
    queryKey: ['dashboard-info', windowRange],
    queryFn: () => api.dashboardInfo(windowRange),
    refetchInterval: 10000,
  });

  const activeConfigNodeId = Number(configNodeId) || 0;
  const xrayConfigQuery = useQuery({
    queryKey: ['node-xray-config', activeConfigNodeId],
    queryFn: () => api.getNodeXrayConfig(activeConfigNodeId),
    enabled: configModalOpen && activeConfigNodeId > 0,
    staleTime: 10_000,
  });

  const activeMetricsNodeId = Number(metricsNodeId) || 0;
  const xrayMetricsQuery = useQuery({
    queryKey: ['node-xray-metrics', activeMetricsNodeId],
    queryFn: () => api.getNodeXrayMetrics(activeMetricsNodeId),
    enabled: metricsModalOpen && activeMetricsNodeId > 0,
    refetchInterval: metricsModalOpen ? 5000 : false,
  });

  const releasesQuery = useQuery({
    queryKey: ['system-releases'],
    queryFn: () => api.getSystemReleases(false),
    enabled: isSuper && (panelVersionModalOpen || xrayVersionModalOpen),
    staleTime: 60_000,
  });

  useEffect(() => {
    if (!restartingPanel) return;
    let active = true;
    const poll = async () => {
      await new Promise((r) => setTimeout(r, 1800));
      for (let i = 0; i < 40 && active; i++) {
        try {
          const ok = await api.healthCheck();
          if (ok && active) {
            window.location.reload();
            return;
          }
        } catch {
        }
        await new Promise((r) => setTimeout(r, 1200));
      }
      if (active) {
        setRestartingPanel(false);
      }
    };
    poll();
    return () => {
      active = false;
    };
  }, [restartingPanel]);

  const handleQuickBackup = async (creds: StepUpCreds) => {
    setOpsFeedback(null);
    setBackupBusy(true);
    try {
      const { blob, filename } = await api.downloadBackupBlob(creds);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setOpsFeedback({
        type: 'err',
        text: localizedErrorMessage(err, t.operationFailed),
      });
    } finally {
      setBackupBusy(false);
    }
  };

  const handleConfirmQuickRestore = async (creds: StepUpCreds) => {
    if (!restoreFile) return;
    setOpsFeedback(null);
    setBackupBusy(true);
    try {
      await api.restoreBackupFile(restoreFile, restorePassphrase.trim() || undefined, creds);
      setRestoreOpen(false);
      setRestoreFile(null);
      setRestorePassphrase('');
      queryClient.invalidateQueries();
      setOpsFeedback({ type: 'ok', text: t.settings.restoreSuccess });
    } catch (err) {
      setOpsFeedback({
        type: 'err',
        text: localizedErrorMessage(err, t.operationFailed),
      });
    } finally {
      setBackupBusy(false);
    }
  };

  const handleConfirmRestartPanel = async () => {
    setRestartConfirmOpen(false);
    setOpsFeedback(null);
    try {
      await api.restartPanel();
      setRestartingPanel(true);
    } catch (err) {
      setOpsFeedback({
        type: 'err',
        text: localizedErrorMessage(err, t.operationFailed),
      });
    }
  };

  const handleApplyPanelVersion = async () => {
    if (!selectedPanelRelease || versionApplying) return;
    const targetTag = selectedPanelRelease.tag_name;
    setVersionApplying(true);
    setOpsFeedback(null);
    setPanelUpdateError(null);
    setRemediationCopied(false);
    const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
    try {
      const started = await api.changePanelVersion(targetTag);
      setPanelUpdateStatus(started);
      const deadline = Date.now() + 15 * 60 * 1000;
      let restartingSince = 0;
      while (Date.now() < deadline) {
        await sleep(1500);
        let status: PanelUpdateStatus | null = null;
        try {
          status = await api.getPanelUpdateStatus();
          setPanelUpdateStatus(status);
        } catch {
          if (!restartingSince) restartingSince = Date.now();
        }
        if (status && (status.state === 'failed' || status.state === 'rolled_back')) {
          setPanelUpdateError({
            text: status.error || status.message || t.operationFailed,
            remediation: status.remediation || status.preflight?.remediation || '',
            rolledBack: status.state === 'rolled_back',
          });
          return;
        }
        if (status && status.state === 'succeeded') {
          setOpsFeedback({ type: 'ok', text: t.info.updateStageSucceeded.replace('{tag}', targetTag) });
          setPanelVersionModalOpen(false);
          setSelectedPanelRelease(null);
          window.location.reload();
          return;
        }
        if ((status && status.state === 'restarting') || restartingSince) {
          if (!restartingSince) restartingSince = Date.now();
          try {
            const liveVersion = await api.getPanelVersion();
            if (liveVersion === targetTag) {
              setOpsFeedback({ type: 'ok', text: t.info.updateStageSucceeded.replace('{tag}', targetTag) });
              setPanelVersionModalOpen(false);
              setSelectedPanelRelease(null);
              window.location.reload();
              return;
            }
            if (status && status.state === 'restarting' && Date.now() - restartingSince > 180_000) {
              const finalStatus = await api.getPanelUpdateStatus().catch(() => null);
              if (finalStatus && (finalStatus.state === 'failed' || finalStatus.state === 'rolled_back')) {
                setPanelUpdateStatus(finalStatus);
                setPanelUpdateError({
                  text: finalStatus.error || finalStatus.message || t.operationFailed,
                  remediation: finalStatus.remediation || '',
                  rolledBack: finalStatus.state === 'rolled_back',
                });
              } else {
                setPanelUpdateError({
                  text: t.info.updateTimeout.replace('{tag}', targetTag),
                  remediation: finalStatus?.remediation || status.remediation || '',
                  rolledBack: false,
                });
              }
              return;
            }
          } catch {
            if (Date.now() - restartingSince > 180_000) {
              setPanelUpdateError({
                text: t.info.updateTimeout.replace('{tag}', targetTag),
                remediation: status?.remediation || '',
                rolledBack: false,
              });
              return;
            }
          }
        }
      }
      setPanelUpdateError({
        text: t.info.updateTimeout.replace('{tag}', targetTag),
        remediation: panelUpdateStatus?.remediation || '',
        rolledBack: false,
      });
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        setPanelUpdateError({ text: t.info.updateStillRunning, remediation: '', rolledBack: false });
      } else {
        setPanelUpdateError({
          text: localizedErrorMessage(err, t.operationFailed),
          remediation: err instanceof ApiError ? err.remediation : '',
          rolledBack: false,
        });
      }
    } finally {
      setVersionApplying(false);
    }
  };

  const handleApplyXrayVersion = async () => {
    if (!selectedXrayRelease) return;
    setVersionApplying(true);
    setOpsFeedback(null);
    try {
      if (xrayTargetNodeId === 'all') {
        const res = await api.setAllNodesXrayVersion(selectedXrayRelease.tag_name);
        setOpsFeedback({
          type: 'ok',
          text: t.info.xrayDispatchedAll
            .replace('{tag}', selectedXrayRelease.tag_name)
            .replace('{count}', String(res.triggered.length)),
        });
      } else {
        await api.setNodeXrayVersion(Number(xrayTargetNodeId), selectedXrayRelease.tag_name);
        setOpsFeedback({
          type: 'ok',
          text: t.info.xrayDispatchedNode.replace('{tag}', selectedXrayRelease.tag_name),
        });
      }
      setXrayVersionModalOpen(false);
      setSelectedXrayRelease(null);
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
    } catch (err) {
      setOpsFeedback({
        type: 'err',
        text: localizedErrorMessage(err, t.operationFailed),
      });
    } finally {
      setVersionApplying(false);
    }
  };

  const updateNodeMutation = useMutation({
    mutationFn: (id: number) => api.updateNode(id, true),
    onSuccess: () => {
      setOpsFeedback({ type: 'ok', text: t.nodes.updateDispatched });
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
    },
    onError: (err) =>
      setOpsFeedback({
        type: 'err',
        text: localizedErrorMessage(err, t.operationFailed),
      }),
  });

  const restartEngineMutation = useMutation({
    mutationFn: ({ id, engine = 'all' }: { id: number; engine?: string }) => api.restartNodeEngine(id, engine),
    onSuccess: () => {
      setOpsFeedback({ type: 'ok', text: t.info.engineRestartSent });
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
    },
    onError: (err) =>
      setOpsFeedback({
        type: 'err',
        text: localizedErrorMessage(err, t.operationFailed),
      }),
  });

  const data = infoQuery.data;
  const masterVersion = data?.master_version ?? 'v0.8.0';
  const dbEngine = (data?.db_engine || 'sqlite').toLowerCase();
  const dbEngineLabel = dbEngine === 'postgres' || dbEngine === 'postgresql' ? 'PostgreSQL' : 'SQLite';
  const liveXrayVersion = data?.xray_version || '';
  const responseWindowMatches = !data?.window || data.window === windowRange;
  const chartTimeline = useMemo(() => {
    const windowMs = WINDOW_DURATION_MS[windowRange];
    const anchorNow = infoQuery.dataUpdatedAt > 0 ? infoQuery.dataUpdatedAt : Date.now();
    const emptyDomain: [number, number] = [anchorNow - windowMs, anchorNow];
    const makeTicks = (start: number, end: number): number[] => {
      const span = end - start;
      return [0, 0.25, 0.5, 0.75, 1].map((f) => Math.round(start + span * f));
    };
    if (!responseWindowMatches) {
      return {
        points: [] as ChartPoint[],
        domain: emptyDomain,
        ticks: makeTicks(emptyDomain[0], emptyDomain[1]),
      };
    }
    const source = (data?.live_metrics && data.live_metrics.length > 0 ? data.live_metrics : data?.traffic_timeline) ?? [];
    const parsed: ChartPoint[] = [];
    for (const pt of source) {
      const ts = Date.parse(pt.timestamp);
      if (!Number.isFinite(ts)) continue;
      parsed.push({
        ts,
        rxKB: Number(Math.max(0, pt.rx_bytes / 1024).toFixed(1)),
        txKB: Number(Math.max(0, pt.tx_bytes / 1024).toFixed(1)),
        tcp: Math.max(0, pt.tcp_connections ?? 0),
        udp: Math.max(0, pt.udp_connections ?? 0),
        online: Math.max(0, pt.online_clients ?? 0),
        cpu: Number(clampNumber(pt.cpu_usage ?? 0, 0, 100).toFixed(1)),
        ram: Number(clampNumber(pt.ram_usage ?? 0, 0, 100).toFixed(1)),
        swap: Number(clampNumber(pt.swap_usage ?? 0, 0, 100).toFixed(1)),
        disk: Number(clampNumber(pt.disk_usage ?? 0, 0, 100).toFixed(1)),
      });
    }
    parsed.sort((a, b) => a.ts - b.ts);
    const latestTs = parsed.length > 0 ? parsed[parsed.length - 1].ts : anchorNow;
    let domainEnd = Math.max(anchorNow, latestTs);
    let domainStart = domainEnd - windowMs;
    let points = parsed.filter((p) => p.ts >= domainStart && p.ts <= domainEnd);
    if (parsed.length > 0 && points.length === 0) {
      domainEnd = latestTs;
      domainStart = domainEnd - windowMs;
      points = parsed.filter((p) => p.ts >= domainStart && p.ts <= domainEnd);
    }
    return {
      points,
      domain: [domainStart, domainEnd] as [number, number],
      ticks: makeTicks(domainStart, domainEnd),
    };
  }, [data?.live_metrics, data?.traffic_timeline, responseWindowMatches, windowRange, infoQuery.dataUpdatedAt]);
  const chartData = chartTimeline.points;
  const lastPoint = chartData.length > 0 ? chartData[chartData.length - 1] : null;

  const allNodes = data?.nodes ?? [];
  const vpnNodes = useMemo(() => allNodes.filter((n) => n.node_role !== 'mixel'), [allNodes]);
  const mixelNodes = useMemo(() => allNodes.filter((n) => n.node_role === 'mixel'), [allNodes]);
  const tunnels = data?.tunnels ?? [];
  const nodePanels = data?.node_panels ?? [];
  const topClients = data?.top_clients ?? [];

  useEffect(() => {
    if (vpnNodes.length === 0) return;
    const defaultId = String((vpnNodes.find((n) => n.status === 'online') ?? vpnNodes[0]).id);
    if (!configNodeId || !vpnNodes.some((n) => String(n.id) === configNodeId)) {
      setConfigNodeId(defaultId);
    }
    if (!metricsNodeId || !vpnNodes.some((n) => String(n.id) === metricsNodeId)) {
      setMetricsNodeId(defaultId);
    }
  }, [vpnNodes, configNodeId, metricsNodeId]);

  const avgRttForMixel = (nodeId: number): number | null => {
    const owned = tunnels.filter((tun) => tun.iran_node_id === nodeId && tun.enabled && tun.latency_ms > 0);
    if (owned.length === 0) return null;
    const sum = owned.reduce((acc, item) => acc + item.latency_ms, 0);
    return sum / owned.length;
  };

  const isDark = theme === 'dark';
  const axisColor = 'rgb(var(--text-muted))';
  const gridColor = isDark ? 'rgba(130,160,255,0.12)' : 'rgba(60,70,100,0.14)';

  const onlineNodes = allNodes.filter((n) => n.status === 'online');
  const onlineNodesCount = onlineNodes.length;
  const avgOf = (pick: (n: NodeServer) => number) =>
    onlineNodes.length === 0 ? 0 : onlineNodes.reduce((acc, n) => acc + (pick(n) || 0), 0) / onlineNodes.length;
  const ringSub = `${t.info.avgNodesPrefix} ${onlineNodes.length} ${onlineNodes.length === 1 ? t.info.nodeUnit : t.info.nodesUnit}`;

  const totalCpuCores = onlineNodes.reduce((acc, n) => acc + (n.cpu_cores || n.engine_status?.cpu_cores || 0), 0);
  const totalCpuThreads = onlineNodes.reduce((acc, n) => acc + (n.cpu_threads || n.engine_status?.cpu_threads || 0), 0);
  const ghzNodes = onlineNodes.filter((n) => (n.cpu_ghz || n.engine_status?.cpu_ghz || 0) > 0);
  const avgCpuGhz =
    ghzNodes.length > 0
      ? ghzNodes.reduce((acc, n) => acc + (n.cpu_ghz || n.engine_status?.cpu_ghz || 0), 0) / ghzNodes.length
      : 0;
  const cpuSub =
    totalCpuCores > 0 || totalCpuThreads > 0
      ? `${totalCpuCores || totalCpuThreads}C/${totalCpuThreads || totalCpuCores}T${avgCpuGhz > 0 ? ` · ${avgCpuGhz.toFixed(2)} GHz` : ''}`
      : ringSub;

  const totalRamUsed = onlineNodes.reduce((acc, n) => acc + (n.ram_used_bytes || n.engine_status?.ram_used_bytes || 0), 0);
  const totalRamBytes = onlineNodes.reduce((acc, n) => acc + (n.ram_total_bytes || n.engine_status?.ram_total_bytes || 0), 0);
  const ramSub = totalRamBytes > 0 ? formatBytesPair(totalRamUsed, totalRamBytes) : ringSub;

  const totalSwapUsed = onlineNodes.reduce((acc, n) => acc + (n.swap_used_bytes || n.engine_status?.swap_used_bytes || 0), 0);
  const totalSwapBytes = onlineNodes.reduce((acc, n) => acc + (n.swap_total_bytes || n.engine_status?.swap_total_bytes || 0), 0);
  const swapPct =
    totalSwapBytes > 0
      ? (totalSwapUsed / totalSwapBytes) * 100
      : avgOf((n) => n.swap_percent || n.engine_status?.swap_percent || 0);
  const swapSub = totalSwapBytes > 0 ? formatBytesPair(totalSwapUsed, totalSwapBytes) : t.info.swapOff;

  const totalDiskUsed = onlineNodes.reduce((acc, n) => acc + (n.disk_used_bytes || n.engine_status?.disk_used_bytes || 0), 0);
  const totalDiskBytes = onlineNodes.reduce((acc, n) => acc + (n.disk_total_bytes || n.engine_status?.disk_total_bytes || 0), 0);
  const totalDiskFree = onlineNodes.reduce((acc, n) => acc + (n.disk_free_bytes || n.engine_status?.disk_free_bytes || 0), 0);
  const diskSub = totalDiskBytes > 0 ? formatBytesPair(totalDiskUsed, totalDiskBytes) : ringSub;
  const diskSubLine2 = totalDiskBytes > 0 ? `${formatBytes(totalDiskFree)} ${t.info.freeLabel}` : undefined;

  const maxOsUptimeSec = onlineNodes.reduce(
    (max, n) => Math.max(max, n.os_uptime_sec || n.engine_status?.os_uptime_sec || n.engine_status?.uptime_sec || 0),
    0,
  );
  const maxXrayUptimeSec = onlineNodes.reduce(
    (max, n) => Math.max(max, n.xray_uptime_sec || n.engine_status?.xray_uptime_sec || 0),
    0,
  );

  const kpis: { label: string; value: string; icon: Icon; tone: 'accent' | 'ok' | 'warn'; live?: boolean }[] = [
    { label: t.info.totalUsers, value: String(data?.total_users ?? 0), icon: Users, tone: 'accent' },
    {
      label: t.info.onlineNow,
      value: String(data?.online_users ?? 0),
      icon: WifiHigh,
      tone: 'ok',
      live: (data?.online_users ?? 0) > 0,
    },
    {
      label: t.info.activeNodes,
      value: `${onlineNodesCount}/${allNodes.length}`,
      icon: HardDrives,
      tone: allNodes.length > 0 && onlineNodesCount < allNodes.length ? 'warn' : 'accent',
    },
    { label: t.info.totalTraffic, value: formatBytes(data?.total_traffic_bytes ?? 0), icon: Pulse, tone: 'accent' },
  ];

  const metricTabs: { key: MetricKey; label: string; value: string; sub: string; icon: Icon }[] = [
    {
      key: 'network',
      label: t.info.tabNetworkThroughput,
      value: lastPoint ? `${formatBytes(lastPoint.rxKB * 1024)}/s` : '-',
      sub: lastPoint ? `↑ ${formatBytes(lastPoint.txKB * 1024)}/s` : 'RX / TX',
      icon: Broadcast,
    },
    {
      key: 'sockets',
      label: t.info.tabActiveSockets,
      value: String((data?.tcp_connections ?? 0) + (data?.udp_connections ?? 0)),
      sub: `TCP ${data?.tcp_connections ?? 0} · UDP ${data?.udp_connections ?? 0}`,
      icon: Network,
    },
    {
      key: 'online',
      label: t.info.onlineUsers,
      value: String(data?.online_users ?? 0),
      sub: t.info.rightNow,
      icon: Users,
    },
    {
      key: 'resources',
      label: t.info.tabResourceLoad,
      value: `${clampPct(avgOf((n) => n.cpu_usage))}%`,
      sub: `RAM ${clampPct(avgOf((n) => n.ram_usage))}% · DISK ${clampPct(avgOf((n) => n.disk_usage))}%`,
      icon: Cpu,
    },
  ];

  const series: SeriesDef[] = useMemo(() => {
    if (metric === 'network') {
      return [
        { key: 'rxKB', name: `${t.info.rxRate} (KB/s)`, color: 'var(--accent-primary)' },
        { key: 'txKB', name: `${t.info.txRate} (KB/s)`, color: '#10B981' },
      ];
    }
    if (metric === 'sockets') {
      return [
        { key: 'tcp', name: 'TCP', color: 'var(--accent-primary)' },
        { key: 'udp', name: 'UDP', color: '#10B981' },
      ];
    }
    if (metric === 'resources') {
      const items: SeriesDef[] = [
        { key: 'cpu', name: `${t.info.cpu} (%)`, color: 'var(--accent-primary)' },
        { key: 'ram', name: `${t.info.ram} (%)`, color: '#10B981' },
      ];
      if (totalSwapBytes > 0) {
        items.push({ key: 'swap', name: `${t.info.swap} (%)`, color: '#F59E0B' });
      }
      items.push({ key: 'disk', name: `${t.info.disk} (%)`, color: '#8B5CF6', dashed: true, opacity: 0.78 });
      return items;
    }
    return [{ key: 'online', name: t.info.onlineUsers, color: 'var(--accent-primary)' }];
  }, [metric, totalSwapBytes, t.info.rxRate, t.info.txRate, t.info.cpu, t.info.ram, t.info.swap, t.info.disk, t.info.onlineUsers]);

  const visibleSeries = useMemo(
    () => series.filter((s) => !hiddenSeries[s.key]),
    [series, hiddenSeries],
  );
  const primarySeriesKey = visibleSeries[0]?.key ?? null;

  const yAxisConfig = useMemo(() => {
    if (metric === 'resources') {
      return {
        domain: [0, 100] as [number, number],
        ticks: [0, 25, 50, 75, 100],
        tickFormatter: (v: number) => `${v}%`,
      };
    }
    let maxVal = 0;
    for (const pt of chartData) {
      for (const s of visibleSeries) {
        const val = pt[s.key];
        if (val > maxVal) maxVal = val;
      }
    }
    const scale = computeNiceScale(maxVal, metric !== 'network');
    return {
      domain: scale.domain,
      ticks: scale.ticks,
      tickFormatter: (v: number) => String(v),
    };
  }, [metric, chartData, visibleSeries]);

  const toggleSeries = (key: SeriesKey) => {
    setHiddenSeries((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const windowOptions: { value: TelemetryWindow; label: string }[] = [
    { value: '2m', label: t.info.window2m },
    { value: '10m', label: t.info.window10m },
    { value: '30m', label: t.info.window30m },
    { value: '1h', label: t.info.window1h },
    { value: '24h', label: t.info.window24h },
  ];

  const tunnelsUp = tunnels.filter((x) => x.status === 'up').length;

  const renderServerBlade = (node: NodeServer, isMixel: boolean) => {
    const expanded = expandedNode === node.id;
    const eng = node.engine_status;
    const combinedErrors = [...(node.error_logs ?? [])];
    if (eng?.xray_error && !combinedErrors.some((e) => e.includes(eng.xray_error!))) {
      combinedErrors.unshift(`xray: ${eng.xray_error}`);
    }
    if (eng?.wg_error && !combinedErrors.some((e) => e.includes(eng.wg_error!))) {
      combinedErrors.unshift(`wireguard: ${eng.wg_error}`);
    }
    const avgRtt = isMixel ? avgRttForMixel(node.id) : null;
    const isOutdated = Boolean(
      masterVersion &&
        !masterVersion.includes('-dev') &&
        node.agent_version &&
        node.agent_version !== masterVersion,
    );
    const upStatus = node.update_status || '';
    const isUpdating = upStatus === 'downloading' || upStatus === 'verifying' || upStatus === 'restarting';
    const online = node.status === 'online';

    return (
      <div key={node.id} className="mg-glass p-4">
        <div className="flex flex-wrap items-start justify-between gap-x-3 gap-y-2">
          <div className="flex min-w-0 items-center gap-3">
            <Tile icon={isMixel ? Network : HardDrives} tone={isMixel ? 'warn' : 'ok'} />
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="truncate text-sm font-semibold text-ink">{node.name}</span>
                <Led tone={online ? 'ok' : 'bad'} pulse={online} />
                <span className="text-[11px] text-inkMuted">{online ? t.online : t.offline}</span>
                {upStatus === 'downloading' && <Badge tone="amber">{t.info.updateDownloading}</Badge>}
                {upStatus === 'verifying' && <Badge tone="amber">{t.info.updateVerifying}</Badge>}
                {upStatus === 'restarting' && <Badge tone="emerald">{t.info.updateRestarting}</Badge>}
                {upStatus === 'failed' && <Badge tone="rose">{t.info.updateFailed}</Badge>}
                {!isUpdating && isOutdated && (
                  <Badge tone="amber">
                    {t.info.updateAvailable}: {node.agent_version} → {masterVersion}
                  </Badge>
                )}
              </div>
              <div dir="ltr" className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-[11px] text-inkMuted">
                <span>{node.host}</span>
                {node.agent_version && <span>· {node.agent_version}</span>}
                {eng?.uptime_sec ? (
                  <span className="inline-flex items-center gap-1 text-inkSecondary">
                    <Clock size={11} /> {formatUptime(eng.uptime_sec)}
                  </span>
                ) : null}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1">
            {isSuper && online && (
              <>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={restartEngineMutation.isPending}
                  onClick={() => restartEngineMutation.mutate({ id: node.id, engine: 'all' })}
                >
                  <ArrowsClockwise size={13} />
                  {isMixel ? t.info.restartTunnels : t.info.restartEngine}
                </Button>
                {isMixel && (
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={restartEngineMutation.isPending}
                    onClick={async () => {
                      if (await confirm(t.info.restartAgentConfirm)) {
                        restartEngineMutation.mutate({ id: node.id, engine: 'agent' });
                      }
                    }}
                  >
                    <Power size={13} />
                    {t.info.restartAgent}
                  </Button>
                )}
                <Button
                  size="sm"
                  variant={isOutdated || isUpdating ? 'primary' : 'secondary'}
                  disabled={updateNodeMutation.isPending || isUpdating}
                  onClick={() => updateNodeMutation.mutate(node.id)}
                >
                  {isUpdating ? (
                    <CircleNotch size={13} className="animate-spin" />
                  ) : (
                    <CloudArrowDown size={13} />
                  )}
                  {isOutdated ? t.info.updateNow : t.update}
                </Button>
              </>
            )}
            <Button size="sm" variant="ghost" onClick={() => setExpandedNode(expanded ? null : node.id)}>
              <WarningCircle
                size={13}

                className={combinedErrors.length > 0 ? 'text-warn' : undefined}
              />
              {t.info.errorLogs} ({combinedErrors.length})
              {expanded ? <CaretUp size={11} /> : <CaretDown size={11} />}
            </Button>
          </div>
        </div>

        <div className="mg-sharp mt-3 flex flex-wrap items-stretch">
          {!isMixel ? (
            <>
              <StatusCell
                label={`${t.info.xrayEngine}:`}
                value={eng?.xray_running ? t.info.running : eng?.xray_error ? t.info.stopped : t.info.idle}
                tone={eng?.xray_running ? 'ok' : eng?.xray_error ? 'bad' : 'muted'}
              />
              <StatusCell
                label={`${t.info.wgEngine}:`}
                value={eng?.wg_running ? `${t.active} (${eng.wg_peers ?? 0})` : eng?.wg_error ? t.info.stopped : t.info.idle}
                tone={eng?.wg_running ? 'ok' : eng?.wg_error ? 'bad' : 'muted'}
              />
              <StatusCell label={`${t.info.activeInbounds}:`} value={String(eng?.active_inbounds ?? 0)} tone="muted" />
              <StatusCell label={`${t.info.onlineUsers}:`} value={String(node.active_clients)} tone={node.active_clients > 0 ? 'ok' : 'muted'} />
            </>
          ) : (
            <>
              <StatusCell label={`${t.info.activeTunnels}:`} value={String(node.active_tunnels)} tone={node.active_tunnels > 0 ? 'ok' : 'muted'} />
              <StatusCell
                label={`${t.info.avgRtt}:`}
                value={avgRtt !== null ? `${avgRtt.toFixed(1)} ms` : '-'}
                tone={avgRtt !== null ? (avgRtt < 150 ? 'ok' : 'warn') : 'muted'}
              />
              <div dir="ltr" className="flex items-center gap-2 border-s border-hairline px-2.5 py-1.5 font-mono text-[11px] tabular-nums">
                <span className="text-ok">↓ {formatBytes(node.net_rx_rate)}/s</span>
                <span className="text-inkSecondary">↑ {formatBytes(node.net_tx_rate)}/s</span>
              </div>
            </>
          )}
          {!isMixel && (
            <div dir="ltr" className="ms-auto flex items-center gap-2 border-s border-hairline px-2.5 py-1.5 font-mono text-[11px] tabular-nums">
              <span className="text-ok">↓ {formatBytes(node.net_rx_rate)}/s</span>
              <span className="text-inkSecondary">↑ {formatBytes(node.net_tx_rate)}/s</span>
            </div>
          )}
        </div>

        <div className={cn('mt-3 grid gap-4', (node.swap_total_bytes ?? 0) > 0 ? 'grid-cols-2 sm:grid-cols-4' : 'grid-cols-3')}>
          <SharpBar label={t.info.cpu} value={node.cpu_usage} />
          <SharpBar label={t.info.ram} value={node.ram_usage} />
          {(node.swap_total_bytes ?? 0) > 0 && (
            <SharpBar label={t.info.swap} value={node.swap_percent ?? 0} />
          )}
          <SharpBar label={t.info.disk} value={node.disk_usage} />
        </div>

        {expanded && (
          <div dir="ltr" className="mg-sharp mt-3 max-h-36 overflow-y-auto p-2.5 font-mono text-[11px] text-inkSecondary">
            {combinedErrors.length === 0 ? (
              <div className="text-inkMuted">{t.info.noErrors}</div>
            ) : (
              combinedErrors.map((line, i) => (
                <div key={i} className="break-all border-b border-hairline py-1 last:border-0">
                  {line}
                </div>
              ))
            )}
          </div>
        )}
      </div>
    );
  };

  const stripActionCls = 'mg-sharp inline-flex items-center gap-1.5 px-2.5 py-1.5 text-[11px] font-semibold text-inkSecondary transition-colors hover:text-ink disabled:opacity-50';
  const stripLinkCls = 'ms-1 text-[11px] font-semibold text-accent transition-opacity hover:opacity-75';

  return (
    <div className="space-y-4">
      <div className="mg-sharp flex flex-wrap items-stretch justify-between gap-y-2">
        <div className="flex flex-wrap items-stretch text-xs">
          <StripCell>
            <Package size={14} className="text-inkMuted" />
            <span className="text-inkMuted">{t.info.panelLabel}</span>
            <span dir="ltr" className="font-mono font-semibold tabular-nums text-ink">
              {masterVersion}
            </span>
            {isSuper && (
              <button
                type="button"
                className={stripLinkCls}
                onClick={() => {
                  setSelectedPanelRelease(null);
                  setPanelVersionModalOpen(true);
                }}
              >
                {t.update}
              </button>
            )}
          </StripCell>
          <StripCell>
            <ShieldCheck size={14} className="text-inkMuted" />
            <span className="text-inkMuted">Xray</span>
            <span dir="ltr" className="font-mono font-semibold tabular-nums text-ink">
              {liveXrayVersion || '-'}
            </span>
            {isSuper && (
              <button
                type="button"
                className={stripLinkCls}
                onClick={() => {
                  setSelectedXrayRelease(null);
                  setXrayTargetNodeId('all');
                  setXrayVersionModalOpen(true);
                }}
              >
                {t.info.switchVersion}
              </button>
            )}
          </StripCell>
          <StripCell>
            <Database size={14} className="text-inkMuted" />
            <span className="text-inkMuted">{t.info.dbLabel}</span>
            <span dir="ltr" className="font-mono font-semibold text-ink">
              {dbEngineLabel}
            </span>
          </StripCell>
          <StripCell>
            <Clock size={14} className="text-ok" />
            <span className="text-inkMuted">{t.info.panelUptime}</span>
            <span dir="ltr" className="font-mono font-semibold tabular-nums text-ok">
              {formatUptime(data?.panel_uptime_sec)}
            </span>
          </StripCell>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 px-2">
          {vpnNodes.length > 0 && (
            <>
              <button
                type="button"
                className={stripActionCls}
                onClick={() => {
                  setConfigCopied(false);
                  setConfigModalOpen(true);
                }}
              >
                <ConfigCodeIcon size={14} />
                {t.info.configBtn}
              </button>
              <button
                type="button"
                className={stripActionCls}
                onClick={() => setMetricsModalOpen(true)}
              >
                <MetricsChartIcon size={14} />
                {t.info.xrayMetricsBtn}
              </button>
            </>
          )}
          <button type="button" className={stripActionCls} onClick={() => infoQuery.refetch()} disabled={infoQuery.isFetching}>
            <ArrowsClockwise size={13} className={infoQuery.isFetching ? 'animate-spin' : undefined} />
            {t.refresh}
          </button>
          {isSuper && (
            <>
              <button type="button" className={stripActionCls} disabled={backupBusy} onClick={() => requestStepUp((creds) => void handleQuickBackup(creds))}>
                <DownloadSimple size={13} />
                {t.info.quickBackup}
              </button>
              <FileDropButton
                accept=".mgbak,application/octet-stream"
                label={t.info.quickRestore}
                disabled={backupBusy}
                buttonVariant="ghost"
                size="sm"
                icon={<UploadSimple size={13} />}
                onFileSelect={(f) => {
                  if (f) {
                    setRestoreFile(f);
                    setRestoreOpen(true);
                  }
                }}
              />
              <button
                type="button"
                className={cn(stripActionCls, 'text-bad hover:text-bad')}
                disabled={restartingPanel}
                onClick={() => setRestartConfirmOpen(true)}
              >
                <Power size={13} />
                {t.info.restartPanel}
              </button>
            </>
          )}
        </div>
      </div>

      {restartingPanel && (
        <div className="mg-sharp flex items-center gap-3 px-4 py-3 text-xs text-warn">
          <CircleNotch size={16} className="shrink-0 animate-spin" />
          <div>
            <div className="font-semibold">{t.info.restartingPanelTitle}</div>
            <div className="mt-0.5 opacity-90">{t.info.restartingPanelDesc}</div>
          </div>
        </div>
      )}

      {opsFeedback && (
        <div className={cn('mg-sharp px-3.5 py-2 text-xs', opsFeedback.type === 'ok' ? 'text-ok' : 'text-bad')}>{opsFeedback.text}</div>
      )}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className="mg-glass flex min-w-0 flex-col rounded-[22px] p-5 xl:col-span-5">
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 sm:gap-2">
            <Ring label={t.info.cpu} value={avgOf((n) => n.cpu_usage)} icon={Cpu} sub={cpuSub} />
            <Ring label={t.info.ram} value={avgOf((n) => n.ram_usage)} icon={Memory} sub={ramSub} />
            <Ring label={t.info.swap} value={swapPct} icon={SwapLayersIcon} sub={swapSub} muted={totalSwapBytes === 0 && swapPct === 0} />
            <Ring label={t.info.disk} value={avgOf((n) => n.disk_usage)} icon={HardDrive} sub={diskSub} subLine2={diskSubLine2} />
          </div>
          <div className="mt-5 grid flex-1 grid-cols-2 border-t border-hairline">
            {kpis.map((kpi, idx) => (
              <div
                key={kpi.label}
                className={cn(
                  'flex min-w-0 items-center gap-3 px-1 py-4',
                  idx % 2 === 1 && 'border-s border-hairline ps-4',
                  idx >= 2 && 'border-t border-hairline',
                )}
              >
                <Tile icon={kpi.icon} tone={kpi.tone} />
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5 text-[11px] font-medium text-inkMuted">
                    {kpi.live !== undefined && <Led tone={kpi.live ? 'ok' : 'muted'} pulse={kpi.live} />}
                    <span className="truncate">{kpi.label}</span>
                  </div>
                  <div dir="ltr" className="truncate text-start font-mono text-[24px] font-semibold leading-tight tabular-nums text-ink">
                    {kpi.value}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="mg-glass flex min-w-0 flex-col rounded-[22px] p-5 xl:col-span-7">
          <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-4">
            {metricTabs.map((tab) => {
              const active = metric === tab.key;
              const TabIcon = tab.icon;
              return (
                <button
                  key={tab.key}
                  type="button"
                  onClick={() => setMetric(tab.key)}
                  className={cn(
                    'mg-sharp flex min-w-0 flex-col items-start gap-0.5 px-3 py-2 text-start transition-colors',
                    active ? 'border-accent text-ink' : 'text-inkMuted hover:text-ink',
                  )}
                  style={active ? { borderColor: 'rgb(var(--accent))', boxShadow: 'inset 0 -2px 0 rgb(var(--accent))' } : undefined}
                >
                  <span className="flex items-center gap-1.5 text-[11px] font-semibold">
                    <TabIcon size={13} className={active ? 'text-accent' : undefined} />
                    <span className="truncate">{tab.label}</span>
                  </span>
                  <span dir="ltr" className="font-mono text-[18px] font-semibold leading-tight tabular-nums text-ink">
                    {tab.value}
                  </span>
                  <span dir="ltr" className="max-w-full truncate font-mono text-[10px] tabular-nums text-inkMuted">
                    {tab.sub}
                  </span>
                </button>
              );
            })}
          </div>

          <div className="mg-sharp mt-3 flex-1 p-3">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-[11px] text-inkMuted">
              <div className="flex flex-wrap items-center gap-2">
                {series.map((s) => {
                  const isHidden = Boolean(hiddenSeries[s.key]);
                  return (
                    <button
                      key={s.key}
                      type="button"
                      aria-pressed={!isHidden}
                      onClick={() => toggleSeries(s.key)}
                      className={cn(
                        'inline-flex cursor-pointer items-center gap-1.5 rounded px-1.5 py-0.5 transition-opacity hover:bg-subtle hover:text-ink',
                        isHidden && 'line-through opacity-40',
                      )}
                    >
                      {s.dashed ? (
                        <span
                          className="w-3.5 border-t-2 border-dashed"
                          style={{ borderColor: s.color, opacity: s.opacity ?? 1 }}
                        />
                      ) : (
                        <span className="h-[3px] w-3.5 rounded-full" style={{ background: s.color }} />
                      )}
                      <span>{s.name}</span>
                    </button>
                  );
                })}
              </div>
              <div className="w-28 shrink-0">
                <Select
                  value={windowRange}
                  onChange={(v) => setWindowRange(v as TelemetryWindow)}
                  options={windowOptions}
                />
              </div>
            </div>
            <div dir="ltr" className="h-64 w-full xl:h-72">
              {chartData.length > 0 ? (
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart
                    key={`${metric}-${windowRange}`}
                    data={chartData}
                    margin={{ top: 12, right: 12, bottom: 8, left: 4 }}
                  >
                    <defs>
                      {series.map((s) => (
                        <linearGradient key={s.key} id={`grad-${s.key}`} x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor={s.color} stopOpacity={0.14} />
                          <stop offset="95%" stopColor={s.color} stopOpacity={0} />
                        </linearGradient>
                      ))}
                    </defs>
                    <CartesianGrid vertical={false} strokeDasharray="1 4" stroke={gridColor} />
                    <XAxis
                      dataKey="ts"
                      type="number"
                      scale="time"
                      domain={chartTimeline.domain}
                      ticks={chartTimeline.ticks}
                      tickFormatter={(val: number) => formatAxisTime(val, windowRange)}
                      padding={{ left: 6, right: 6 }}
                      stroke={axisColor}
                      tickLine={false}
                      axisLine={false}
                      fontSize={10}
                      minTickGap={24}
                    />
                    <YAxis
                      domain={yAxisConfig.domain}
                      ticks={yAxisConfig.ticks}
                      tickFormatter={yAxisConfig.tickFormatter}
                      padding={{ top: 8, bottom: 8 }}
                      stroke={axisColor}
                      tickLine={false}
                      axisLine={false}
                      fontSize={10}
                      width={metric === 'resources' ? 42 : 40}
                      allowDecimals={metric === 'network'}
                    />
                    <Tooltip
                      allowEscapeViewBox={{ x: false, y: false }}
                      wrapperStyle={{ zIndex: 20, pointerEvents: 'none' }}
                      labelFormatter={(val) => formatTooltipTime(Number(val))}
                      formatter={(val, name) => {
                        const num = typeof val === 'number' ? val : Number(val);
                        if (!Number.isFinite(num)) return [String(val ?? ''), String(name ?? '')];
                        if (metric === 'resources') return [`${num}%`, String(name ?? '')];
                        if (metric === 'network') return [`${num} KB/s`, String(name ?? '')];
                        return [String(Math.round(num)), String(name ?? '')];
                      }}
                      contentStyle={{
                        backgroundColor: 'rgb(var(--bg-panel))',
                        border: '1px solid var(--border-sharp)',
                        color: 'rgb(var(--text-primary))',
                        borderRadius: '3px',
                        fontSize: '12px',
                      }}
                    />
                    {visibleSeries.map((s) => {
                      const isPrimary = s.key === primarySeriesKey;
                      return (
                        <Area
                          key={s.key}
                          type="linear"
                          dataKey={s.key}
                          name={s.name}
                          stroke={s.color}
                          strokeWidth={1.75}
                          strokeDasharray={s.dashed ? '4 3' : undefined}
                          strokeOpacity={s.opacity ?? 1}
                          fill={isPrimary ? `url(#grad-${s.key})` : 'none'}
                          fillOpacity={isPrimary ? 1 : 0}
                          dot={false}
                          activeDot={{ r: 3.5, strokeWidth: 1.5 }}
                          isAnimationActive={false}
                        />
                      );
                    })}
                  </AreaChart>
                </ResponsiveContainer>
              ) : (
                <div className="flex h-full items-center justify-center text-xs text-inkMuted">{t.noData}</div>
              )}
            </div>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className="min-w-0 space-y-5 xl:col-span-7">
          <div className="space-y-3">
            <SectionHead
              title={t.info.vpnNodesGroup}
              tone="emerald"
              badge={`${vpnNodes.filter((n) => n.status === 'online').length}/${vpnNodes.length} ${t.online}`}
            />
            {vpnNodes.length === 0 ? (
              <div className="mg-glass p-6 text-center text-xs text-inkMuted">{t.info.noNodes}</div>
            ) : (
              vpnNodes.map((node) => renderServerBlade(node, false))
            )}
          </div>

          {mixelNodes.length > 0 && (
            <div className="space-y-3">
              <SectionHead
                title={t.info.iranRelaysGroup}
                tone="amber"
                badge={`${mixelNodes.filter((n) => n.status === 'online').length}/${mixelNodes.length} ${t.online}`}
              />
              {mixelNodes.map((node) => renderServerBlade(node, true))}
            </div>
          )}
        </div>

        <div className="min-w-0 space-y-4 xl:col-span-5">
          <div className="mg-glass p-5">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <h2 className="flex items-center gap-2 text-sm font-semibold text-ink">
                <Network size={17} className="text-accent" />
                {t.info.tunnelsHealthTitle}
              </h2>
              <span dir="ltr" className="font-mono text-[11px] tabular-nums text-inkMuted">
                {tunnelsUp}/{tunnels.length} {t.info.statusUp}
              </span>
            </div>
            {tunnels.length === 0 ? (
              <div className="py-6 text-center text-xs text-inkMuted">{t.noData}</div>
            ) : (
              <div className="divide-y divide-hairline">
                {tunnels.map((tun: TunnelItem) => {
                  const tone: Tone =
                    tun.status === 'up' ? 'ok' : tun.status === 'degraded' ? 'warn' : tun.status === 'down' ? 'bad' : 'muted';
                  const label =
                    tun.status === 'up'
                      ? t.info.statusUp
                      : tun.status === 'degraded'
                        ? t.info.statusDegraded
                        : tun.status === 'down'
                          ? t.info.statusDown
                          : t.info.statusPending;
                  return (
                    <div key={tun.id} dir="ltr" className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2.5 font-mono text-[11px]">
                      <Led tone={tone} pulse={tone === 'ok'} />
                      <span className="flex min-w-0 flex-1 items-center gap-1.5 text-inkSecondary">
                        <span className="truncate text-warn">{tun.iran_node_name}</span>
                        <span className="tabular-nums">:{tun.listen_port}</span>
                        <span className="text-inkMuted">───</span>
                        <ArrowRight size={11} className="shrink-0 text-inkMuted" />
                        <span className="truncate text-ok">{tun.foreign_node_name}</span>
                        <span className="tabular-nums">:{tun.target_port}</span>
                      </span>
                      <span className="mg-sharp px-1.5 py-0.5 text-[10px] font-semibold uppercase text-inkSecondary">{tun.mode}</span>
                      <span className="tabular-nums text-inkMuted">
                        {tun.latency_ms.toFixed(1)} ms · {tun.packet_loss.toFixed(0)}%
                      </span>
                      <span className="w-14 text-end text-[10px] text-inkMuted">{label}</span>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          <div className="mg-glass p-5">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <h2 className="flex items-center gap-2 text-sm font-semibold text-ink">
                <Trophy size={17} className="text-accent" />
                {t.info.topTrafficTitle}
              </h2>
              <span className="text-[11px] text-inkMuted">{t.info.topFiveBadge}</span>
            </div>
            {topClients.length === 0 ? (
              <div className="py-6 text-center text-xs text-inkMuted">
                {t.info.noClientTrafficYet}
              </div>
            ) : (
              <div className="divide-y divide-hairline">
                {topClients.slice(0, 5).map((client, idx) => {
                  const total = client.total_traffic_bytes || client.upload_bytes + client.download_bytes;
                  const limit = client.traffic_limit_bytes || 0;
                  const maxTotal = Math.max(...topClients.slice(0, 5).map((c) => c.total_traffic_bytes || c.upload_bytes + c.download_bytes), 1);
                  const pct = limit > 0 ? clampPct((total / limit) * 100) : clampPct((total / maxTotal) * 100);
                  const dotTone: Tone = !client.enabled ? 'bad' : client.online ? 'ok' : 'muted';
                  return (
                    <div key={client.id} className="grid grid-cols-[auto_minmax(0,1fr)_auto] items-center gap-3 py-2.5">
                      <span dir="ltr" className="w-4 text-center font-mono text-xs font-semibold tabular-nums text-inkMuted">
                        {idx + 1}
                      </span>
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <Led tone={dotTone} pulse={dotTone === 'ok'} />
                          <span className="truncate text-xs font-medium text-ink">{client.email_or_name}</span>
                        </div>
                        <div className="mt-1.5 h-[3px] w-full bg-divider">
                          <div
                            className="h-full transition-all duration-500"
                            style={{ width: `${pct}%`, background: limit > 0 ? loadTone(pct) : 'rgb(var(--accent))' }}
                          />
                        </div>
                      </div>
                      <div dir="ltr" className="text-end font-mono tabular-nums">
                        <div className="text-xs font-semibold text-ink">{formatBytes(total)}</div>
                        {limit > 0 && <div className="text-[10px] text-inkMuted">/ {formatBytes(limit)}</div>}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </div>

      {nodePanels.length > 0 && (
        <div className="mg-glass p-5">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <h2 className="flex items-center gap-2 text-sm font-semibold text-ink">
              <Globe size={17} className="text-accent" />
              {t.info.remotePanelsGroup}
            </h2>
            <Badge tone="emerald">
              {nodePanels.filter((p) => p.status === 'online').length}/{nodePanels.length} {t.online}
            </Badge>
          </div>
          <div className="divide-y divide-hairline">
            {nodePanels.map((panel) => {
              const is3xui = panel.panel_type === '3xui';
              const tone: Tone = panel.status === 'online' ? 'ok' : panel.status === 'auth_error' ? 'warn' : 'bad';
              const statusText =
                panel.status === 'online' ? t.online : panel.status === 'auth_error' ? t.info.authError : t.offline;
              return (
                <div key={panel.id} className="py-3">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex min-w-0 items-center gap-3">
                      <Tile icon={is3xui ? Globe : HardDrives} tone={is3xui ? 'warn' : 'ok'} />
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="truncate text-sm font-semibold text-ink">{panel.name}</span>
                          <Badge tone={is3xui ? 'amber' : 'emerald'}>
                            {is3xui ? t.info.roleNodePanel3xui : t.info.roleNodePanelMixGate}
                          </Badge>
                        </div>
                        <div dir="ltr" className="truncate font-mono text-[11px] text-inkMuted">
                          {panel.base_url}
                          {panel.detected_version ? ` · ${panel.detected_version}` : ''}
                        </div>
                      </div>
                    </div>
                    <span className="inline-flex items-center gap-1.5 text-[11px] text-inkMuted">
                      <Led tone={tone} pulse={tone === 'ok'} />
                      {statusText}
                    </span>
                  </div>
                  <div className="mg-sharp mt-2.5 flex flex-wrap items-stretch">
                    <StatusCell label={`${t.info.cpu}:`} value={`${clampPct(panel.cpu_usage)}%`} tone="muted" />
                    <StatusCell label={`${t.info.ram}:`} value={`${clampPct(panel.ram_usage)}%`} tone="muted" />
                    <StatusCell label={`${t.info.activeClients}:`} value={String(panel.online_clients)} tone="muted" />
                    <StatusCell label={`${t.nodes.inboundsCount}:`} value={String(panel.inbound_count)} tone="muted" />
                    <StatusCell
                      label={`${t.info.lastSeen}:`}
                      value={panel.last_seen ? formatLocalTime(panel.last_seen) : t.info.never}
                      tone="muted"
                    />
                  </div>
                  {panel.last_error && (
                    <div className="mt-2 flex items-start gap-2 text-[11px] text-bad">
                      <WarningCircle size={14} className="mt-0.5 shrink-0" />
                      <span dir="ltr" className="break-all font-mono">
                        {panel.last_error}
                      </span>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      <div className="mg-sharp flex flex-wrap items-stretch text-xs">
        <StripCell>
          <Clock size={13} className="text-inkMuted" />
          <span className="text-inkMuted">{t.info.osUptime}</span>
          <span dir="ltr" className="font-mono font-semibold tabular-nums text-ink">
            {formatUptime(maxOsUptimeSec)}
          </span>
        </StripCell>
        <StripCell>
          <ShieldCheck size={13} className="text-inkMuted" />
          <span className="text-inkMuted">{t.info.xrayUptime}</span>
          <span dir="ltr" className="font-mono font-semibold tabular-nums text-ink">
            {formatUptime(maxXrayUptimeSec)}
          </span>
        </StripCell>
        <StripCell>
          <Memory size={13} className="text-inkMuted" />
          <span className="text-inkMuted">{t.info.panelRam}</span>
          <span dir="ltr" className="font-mono font-semibold tabular-nums text-ink">
            {formatBytes(data?.panel_ram_bytes ?? 0)}
          </span>
        </StripCell>
        <StripCell>
          <Cpu size={13} className="text-inkMuted" />
          <span className="text-inkMuted">{t.info.goroutines}</span>
          <span dir="ltr" className="font-mono font-semibold tabular-nums text-ink">
            {data?.panel_goroutines ?? 0}
          </span>
        </StripCell>
      </div>

      <Modal
        open={configModalOpen}
        title={t.info.configModalTitle}
        onClose={() => setConfigModalOpen(false)}
        size="xl"
      >
        <div className="space-y-3.5">
          {vpnNodes.length === 0 ? (
            <div className="py-8 text-center text-xs text-inkMuted">{t.info.configNoNodes}</div>
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="w-60">
                  <Select
                    value={configNodeId}
                    onChange={setConfigNodeId}
                    options={vpnNodes.map((n) => ({
                      value: String(n.id),
                      label: `${n.name} (${n.status})`,
                    }))}
                  />
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone="amber">{t.info.configRedactedBadge}</Badge>
                  {xrayConfigQuery.data && (
                    <Badge tone={xrayConfigQuery.data.source === 'agent' ? 'emerald' : 'neutral'}>
                      {xrayConfigQuery.data.source === 'agent'
                        ? t.info.configSourceAgent
                        : t.info.configSourceRendered}
                    </Badge>
                  )}
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={!xrayConfigQuery.data?.config_json}
                    onClick={async () => {
                      if (!xrayConfigQuery.data?.config_json) return;
                      const ok = await copyToClipboard(xrayConfigQuery.data.config_json);
                      if (ok) {
                        setConfigCopied(true);
                        setTimeout(() => setConfigCopied(false), 1800);
                      }
                    }}
                  >
                    {configCopied ? <Check size={14} /> : <CloneIcon size={14} />}
                    {configCopied ? t.copied : t.copy}
                  </Button>
                </div>
              </div>

              {xrayConfigQuery.isLoading ? (
                <div className="flex items-center justify-center gap-2 py-12 text-xs text-inkMuted">
                  <CircleNotch size={16} className="animate-spin" />
                  {t.loading}
                </div>
              ) : xrayConfigQuery.isError ? (
                <div className="mg-sharp border-bad/30 bg-bad/10 p-3 text-xs text-bad">
                  {xrayConfigQuery.error instanceof ApiError
                    ? xrayConfigQuery.error.message
                    : t.info.configLoadError}
                </div>
              ) : (
                <pre
                  dir="ltr"
                  className="mg-sharp max-h-[60vh] overflow-auto bg-subtle p-3.5 font-mono text-[11px] leading-relaxed text-inkSecondary"
                >
                  {xrayConfigQuery.data?.config_json || '{}'}
                </pre>
              )}
            </>
          )}
        </div>
      </Modal>

      <Modal
        open={metricsModalOpen}
        title={t.info.xrayMetricsModalTitle}
        onClose={() => setMetricsModalOpen(false)}
        size="xl"
      >
        <div className="space-y-4">
          {vpnNodes.length === 0 ? (
            <div className="py-8 text-center text-xs text-inkMuted">{t.info.configNoNodes}</div>
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="w-60">
                  <Select
                    value={metricsNodeId}
                    onChange={setMetricsNodeId}
                    options={vpnNodes.map((n) => ({
                      value: String(n.id),
                      label: `${n.name} (${n.status})`,
                    }))}
                  />
                </div>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={xrayMetricsQuery.isFetching}
                  onClick={() => xrayMetricsQuery.refetch()}
                >
                  <ArrowsClockwise
                    size={13}
                    className={xrayMetricsQuery.isFetching ? 'animate-spin' : undefined}
                  />
                  {t.refresh}
                </Button>
              </div>

              {xrayMetricsQuery.isLoading ? (
                <div className="flex items-center justify-center gap-2 py-12 text-xs text-inkMuted">
                  <CircleNotch size={16} className="animate-spin" />
                  {t.loading}
                </div>
              ) : xrayMetricsQuery.isError ? (
                <div className="mg-sharp border-bad/30 bg-bad/10 p-3 text-xs text-bad">
                  {xrayMetricsQuery.error instanceof ApiError
                    ? xrayMetricsQuery.error.message
                    : t.noData}
                </div>
              ) : xrayMetricsQuery.data ? (
                <div className="space-y-4">
                  <div>
                    <div className="mb-2 text-xs font-semibold text-ink">{t.info.xrayCoreStats}</div>
                    <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                      <div className="mg-sharp p-2.5">
                        <div className="text-[10px] text-inkMuted">{t.status}</div>
                        <div className="mt-1 flex items-center gap-1.5 text-xs font-semibold text-ink">
                          <Led tone={xrayMetricsQuery.data.core.running ? 'ok' : 'bad'} pulse={xrayMetricsQuery.data.core.running} />
                          {xrayMetricsQuery.data.core.running ? t.info.running : t.info.stopped}
                        </div>
                      </div>
                      <div className="mg-sharp p-2.5">
                        <div className="text-[10px] text-inkMuted">{t.info.xrayUptime}</div>
                        <div dir="ltr" className="mt-1 font-mono text-xs font-semibold text-ink">
                          {formatUptime(xrayMetricsQuery.data.core.uptime_sec)}
                        </div>
                      </div>
                      <div className="mg-sharp p-2.5">
                        <div className="text-[10px] text-inkMuted">{t.info.goroutines}</div>
                        <div dir="ltr" className="mt-1 font-mono text-xs font-semibold text-ink">
                          {xrayMetricsQuery.data.core.goroutines}
                        </div>
                      </div>
                      <div className="mg-sharp p-2.5">
                        <div className="text-[10px] text-inkMuted">{t.info.xrayHeapAlloc}</div>
                        <div dir="ltr" className="mt-1 font-mono text-xs font-semibold text-ink">
                          {formatBytes(xrayMetricsQuery.data.core.alloc_bytes)}
                        </div>
                      </div>
                      <div className="mg-sharp p-2.5">
                        <div className="text-[10px] text-inkMuted">{t.info.xraySysMem}</div>
                        <div dir="ltr" className="mt-1 font-mono text-xs font-semibold text-ink">
                          {formatBytes(xrayMetricsQuery.data.core.sys_bytes)}
                        </div>
                      </div>
                      <div className="mg-sharp p-2.5">
                        <div className="text-[10px] text-inkMuted">{t.info.xrayGcCycles}</div>
                        <div dir="ltr" className="mt-1 font-mono text-xs font-semibold text-ink">
                          {xrayMetricsQuery.data.core.num_gc}
                        </div>
                      </div>
                      <div className="mg-sharp p-2.5">
                        <div className="text-[10px] text-inkMuted">{t.info.xrayLiveObjects}</div>
                        <div dir="ltr" className="mt-1 font-mono text-xs font-semibold text-ink">
                          {xrayMetricsQuery.data.core.live_objects}
                        </div>
                      </div>
                      <div className="mg-sharp p-2.5">
                        <div className="text-[10px] text-inkMuted">Xray</div>
                        <div dir="ltr" className="mt-1 font-mono text-xs font-semibold text-ink">
                          {xrayMetricsQuery.data.core.version || '-'}
                        </div>
                      </div>
                    </div>
                  </div>

                  <div>
                    <div className="mb-2 text-xs font-semibold text-ink">{t.info.xrayInboundCounters}</div>
                    {xrayMetricsQuery.data.inbounds.length === 0 ? (
                      <div className="mg-sharp py-4 text-center text-xs text-inkMuted">{t.info.xrayNoCounters}</div>
                    ) : (
                      <div className="mg-sharp overflow-x-auto">
                        <table className="w-full text-start text-xs">
                          <thead className="border-b border-hairline bg-subtle text-[10px] uppercase text-inkMuted">
                            <tr>
                              <th className="px-3 py-2 text-start">{t.info.colTag}</th>
                              <th className="px-3 py-2 text-start">{t.info.colProtocol}</th>
                              <th className="px-3 py-2 text-end">{t.info.colUplink}</th>
                              <th className="px-3 py-2 text-end">{t.info.colDownlink}</th>
                              <th className="px-3 py-2 text-end">{t.info.colLiveRate}</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-hairline">
                            {xrayMetricsQuery.data.inbounds.map((row) => (
                              <tr key={row.tag}>
                                <td dir="ltr" className="px-3 py-2 font-mono font-semibold text-ink">{row.tag}</td>
                                <td dir="ltr" className="px-3 py-2 font-mono uppercase text-inkSecondary">
                                  {row.protocol || '-'}{row.port ? ` :${row.port}` : ''}
                                </td>
                                <td dir="ltr" className="px-3 py-2 text-end font-mono tabular-nums text-inkSecondary">
                                  {formatBytes(row.uplink_bytes)}
                                </td>
                                <td dir="ltr" className="px-3 py-2 text-end font-mono tabular-nums text-ink">
                                  {formatBytes(row.downlink_bytes)}
                                </td>
                                <td dir="ltr" className="px-3 py-2 text-end font-mono text-[11px] tabular-nums">
                                  <span className="text-inkSecondary">↑ {formatBytes(row.tx_rate)}/s</span>
                                  <span className="mx-1 text-inkMuted">·</span>
                                  <span className="text-ok">↓ {formatBytes(row.rx_rate)}/s</span>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>

                  <div>
                    <div className="mb-2 text-xs font-semibold text-ink">{t.info.xrayOutboundCounters}</div>
                    {xrayMetricsQuery.data.outbounds.length === 0 ? (
                      <div className="mg-sharp py-4 text-center text-xs text-inkMuted">{t.info.xrayNoCounters}</div>
                    ) : (
                      <div className="mg-sharp overflow-x-auto">
                        <table className="w-full text-start text-xs">
                          <thead className="border-b border-hairline bg-subtle text-[10px] uppercase text-inkMuted">
                            <tr>
                              <th className="px-3 py-2 text-start">{t.info.colTag}</th>
                              <th className="px-3 py-2 text-start">{t.info.colProtocol}</th>
                              <th className="px-3 py-2 text-end">{t.info.colUplink}</th>
                              <th className="px-3 py-2 text-end">{t.info.colDownlink}</th>
                              <th className="px-3 py-2 text-end">{t.info.colLiveRate}</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-hairline">
                            {xrayMetricsQuery.data.outbounds.map((row) => (
                              <tr key={row.tag}>
                                <td dir="ltr" className="px-3 py-2 font-mono font-semibold text-ink">{row.tag}</td>
                                <td dir="ltr" className="px-3 py-2 font-mono uppercase text-inkSecondary">
                                  {row.protocol || '-'}
                                </td>
                                <td dir="ltr" className="px-3 py-2 text-end font-mono tabular-nums text-inkSecondary">
                                  {formatBytes(row.uplink_bytes)}
                                </td>
                                <td dir="ltr" className="px-3 py-2 text-end font-mono tabular-nums text-ink">
                                  {formatBytes(row.downlink_bytes)}
                                </td>
                                <td dir="ltr" className="px-3 py-2 text-end font-mono text-[11px] tabular-nums">
                                  <span className="text-inkSecondary">↑ {formatBytes(row.tx_rate)}/s</span>
                                  <span className="mx-1 text-inkMuted">·</span>
                                  <span className="text-ok">↓ {formatBytes(row.rx_rate)}/s</span>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                </div>
              ) : null}
            </>
          )}
        </div>
      </Modal>

      <Modal
        open={panelVersionModalOpen}
        title={t.info.panelVersionModalTitle}
        onClose={() => {
          setPanelVersionModalOpen(false);
          setSelectedPanelRelease(null);
          setPanelUpdateError(null);
        }}
        size="lg"
      >
        <div className="space-y-3.5">
          <div className="mg-sharp flex items-center justify-between bg-subtle px-3 py-2 text-xs">
            <span className="text-inkMuted">
              {t.info.currentVersion}{' '}
              <span dir="ltr" className="font-mono font-semibold text-ink">
                {releasesQuery.data?.current_panel_version || masterVersion}
              </span>
            </span>
            <a
              href="https://github.com/Mrzinex/MixGate/releases"
              target="_blank"
              rel="noopener noreferrer"
              dir="ltr"
              className="inline-flex items-center gap-1 font-mono text-[11px] text-accent hover:underline"
            >
              Releases <ArrowSquareOut size={12} />
            </a>
          </div>

          {releasesQuery.isLoading ? (
            <div className="flex items-center justify-center gap-2 py-8 text-xs text-inkMuted">
              <CircleNotch size={16} className="animate-spin" />
              {t.info.fetchingReleases}
            </div>
          ) : releasesQuery.data?.panel_error ? (
            <div className="mg-sharp border-bad/30 bg-bad/10 p-3 text-xs text-bad">
              {releasesQuery.data.panel_error}
            </div>
          ) : (
            <div className="max-h-72 space-y-1.5 overflow-y-auto pe-1">
              {(releasesQuery.data?.panel_releases ?? []).map((rel) => {
                const isSelected = selectedPanelRelease?.tag_name === rel.tag_name;
                const isCurrent = rel.is_current || rel.direction === 'current';
                return (
                  <button
                    key={rel.tag_name}
                    type="button"
                    disabled={isCurrent}
                    onClick={() => setSelectedPanelRelease(rel)}
                    className={`mg-sharp flex w-full items-center justify-between px-3 py-2 text-start transition-colors ${
                      isCurrent
                        ? 'cursor-default border-ok/30 bg-ok/5 opacity-80'
                        : isSelected
                          ? 'border-accent bg-accent/10'
                          : 'bg-surface hover:border-hairlineHover hover:bg-subtle'
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span dir="ltr" className="font-mono text-xs font-semibold text-ink">
                          {rel.tag_name}
                        </span>
                        {rel.is_latest && <Badge tone="emerald">{t.info.latestBadge}</Badge>}
                        {isCurrent && <Badge tone="neutral">{t.info.currentBadge}</Badge>}
                        {rel.direction === 'upgrade' && (
                          <Badge tone="emerald">
                            <ArrowCircleUp size={12} />
                            {t.info.upgradeBadge}
                          </Badge>
                        )}
                        {rel.direction === 'downgrade' && (
                          <Badge tone="amber">
                            <ArrowCircleDown size={12} />
                            {t.info.downgradeBadge}
                          </Badge>
                        )}
                      </div>
                      {rel.published_at && (
                        <div dir="ltr" className="mt-0.5 font-mono text-[10px] text-inkMuted">
                          {rel.published_at.slice(0, 10)}
                        </div>
                      )}
                    </div>
                    {isSelected && <Check size={16} className="shrink-0 text-accent" />}
                  </button>
                );
              })}
              {(releasesQuery.data?.panel_releases ?? []).length === 0 && (
                <div className="py-6 text-center text-xs text-inkMuted">{t.noData}</div>
              )}
            </div>
          )}

          {selectedPanelRelease && (
            <div className="mg-sharp border-warn/30 bg-warn/10 p-2.5 text-xs text-warn">
              {t.info.panelSwitchConfirm.replace('{tag}', selectedPanelRelease.tag_name)}
            </div>
          )}

          {releasesQuery.data?.update_preflight &&
            releasesQuery.data.update_preflight.needs_privileged_helper &&
            !releasesQuery.data.update_preflight.ready && (
              <div className="mg-sharp space-y-2 border-warn/30 bg-warn/10 p-2.5 text-xs text-warn">
                <div>
                  {t.info.updatePreflightWarning.replace(
                    '{message}',
                    releasesQuery.data.update_preflight.message || releasesQuery.data.update_preflight.code || '',
                  )}
                </div>
                {releasesQuery.data.update_preflight.remediation && (
                  <div dir="ltr" className="break-all bg-surface p-2 font-mono text-[10px] text-ink">
                    {releasesQuery.data.update_preflight.remediation}
                  </div>
                )}
              </div>
            )}

          {versionApplying && (
            <div className="mg-sharp flex items-center gap-2 bg-subtle p-2.5 text-xs text-inkSecondary">
              <CircleNotch size={14} className="shrink-0 animate-spin" />
              <span>
                {panelUpdateStatus?.state === 'restarting'
                  ? t.info.updateStageRestarting.replace('{tag}', panelUpdateStatus.target_version || selectedPanelRelease?.tag_name || '')
                  : panelUpdateStatus?.state === 'verifying'
                    ? t.info.updateStageVerifying
                    : t.info.updateStageDownloading}
              </span>
            </div>
          )}

          {panelUpdateError && (
            <div className="mg-sharp space-y-2 border-bad/30 bg-bad/10 p-2.5 text-xs text-bad">
              <div className="font-semibold">
                {panelUpdateError.rolledBack ? t.info.updateRolledBackTitle : t.info.updateFailedTitle}
              </div>
              <div dir="auto" className="break-words">{panelUpdateError.text}</div>
              {panelUpdateError.remediation && (
                <>
                  <div>{t.info.updateRunAsRoot}</div>
                  <div dir="ltr" className="break-all bg-surface p-2 font-mono text-[10px] text-ink">
                    {panelUpdateError.remediation}
                  </div>
                  <Button
                    variant="secondary"
                    onClick={async () => {
                      await copyToClipboard(panelUpdateError.remediation);
                      setRemediationCopied(true);
                    }}
                  >
                    {remediationCopied ? t.info.updateCommandCopied : t.info.updateCopyCommand}
                  </Button>
                </>
              )}
            </div>
          )}

          <div className="flex justify-end gap-2">
            <Button
              variant="secondary"
              onClick={() => {
                setPanelVersionModalOpen(false);
                setSelectedPanelRelease(null);
              }}
            >
              {t.cancel}
            </Button>
            <Button
              variant="primary"
              disabled={!selectedPanelRelease || versionApplying}
              onClick={handleApplyPanelVersion}
            >
              {versionApplying ? <CircleNotch size={14} className="animate-spin" /> : <CloudArrowDown size={14} />}
              {selectedPanelRelease
                ? t.info.installTag.replace('{tag}', selectedPanelRelease.tag_name)
                : t.info.selectVersion}
            </Button>
          </div>
        </div>
      </Modal>

      <Modal
        open={xrayVersionModalOpen}
        title={t.info.xrayVersionModalTitle}
        onClose={() => {
          setXrayVersionModalOpen(false);
          setSelectedXrayRelease(null);
        }}
        size="lg"
      >
        <div className="space-y-3.5">
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.info.targetNode}
              </label>
              <Select
                value={xrayTargetNodeId}
                onChange={setXrayTargetNodeId}
                options={[
                  {
                    value: 'all',
                    label: `${t.info.allOnlineVpnNodes} (${vpnNodes.filter((n) => n.status === 'online').length})`,
                  },
                  ...vpnNodes.map((n) => ({
                    value: String(n.id),
                    label: `${n.name} (${n.engine_status?.xray_version || n.status})`,
                  })),
                ]}
              />
            </div>
            <div className="flex flex-col justify-end">
              <div className="mg-sharp bg-subtle px-3 py-2 text-xs">
                <span className="text-inkMuted">{t.info.activeVersion} </span>
                <span dir="ltr" className="font-mono font-semibold text-ink">
                  {liveXrayVersion || '-'}
                </span>
              </div>
            </div>
          </div>

          {releasesQuery.isLoading ? (
            <div className="flex items-center justify-center gap-2 py-8 text-xs text-inkMuted">
              <CircleNotch size={16} className="animate-spin" />
              {t.info.fetchingXrayReleases}
            </div>
          ) : releasesQuery.data?.xray_error ? (
            <div className="mg-sharp border-bad/30 bg-bad/10 p-3 text-xs text-bad">
              {releasesQuery.data.xray_error}
            </div>
          ) : (
            <div className="max-h-72 space-y-1.5 overflow-y-auto pe-1">
              {(releasesQuery.data?.xray_releases ?? []).map((rel) => {
                const isSelected = selectedXrayRelease?.tag_name === rel.tag_name;
                const isCurrent = rel.is_current || rel.direction === 'current';
                return (
                  <button
                    key={rel.tag_name}
                    type="button"
                    onClick={() => setSelectedXrayRelease(rel)}
                    className={`mg-sharp flex w-full items-center justify-between px-3 py-2 text-start transition-colors ${
                      isSelected
                        ? 'border-accent bg-accent/10'
                        : isCurrent
                          ? 'border-ok/30 bg-ok/5 hover:border-hairlineHover'
                          : 'bg-surface hover:border-hairlineHover hover:bg-subtle'
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span dir="ltr" className="font-mono text-xs font-semibold text-ink">
                          {rel.tag_name}
                        </span>
                        {rel.is_latest && <Badge tone="emerald">{t.info.latestBadge}</Badge>}
                        {isCurrent && <Badge tone="neutral">{t.info.currentBadge}</Badge>}
                        {rel.direction === 'upgrade' && (
                          <Badge tone="emerald">
                            <ArrowCircleUp size={12} />
                            {t.info.upgradeBadge}
                          </Badge>
                        )}
                        {rel.direction === 'downgrade' && (
                          <Badge tone="amber">
                            <ArrowCircleDown size={12} />
                            {t.info.downgradeBadge}
                          </Badge>
                        )}
                      </div>
                      {rel.published_at && (
                        <div dir="ltr" className="mt-0.5 font-mono text-[10px] text-inkMuted">
                          {rel.published_at.slice(0, 10)}
                        </div>
                      )}
                    </div>
                    {isSelected && <Check size={16} className="shrink-0 text-accent" />}
                  </button>
                );
              })}
              {(releasesQuery.data?.xray_releases ?? []).length === 0 && (
                <div className="py-6 text-center text-xs text-inkMuted">{t.noData}</div>
              )}
            </div>
          )}

          <div className="flex justify-end gap-2">
            <Button
              variant="secondary"
              onClick={() => {
                setXrayVersionModalOpen(false);
                setSelectedXrayRelease(null);
              }}
            >
              {t.cancel}
            </Button>
            <Button
              variant="primary"
              disabled={!selectedXrayRelease || versionApplying}
              onClick={handleApplyXrayVersion}
            >
              {versionApplying ? <CircleNotch size={14} className="animate-spin" /> : <ShieldCheck size={14} />}
              {selectedXrayRelease
                ? t.info.applyXrayTag.replace('{tag}', selectedXrayRelease.tag_name)
                : t.info.selectVersion}
            </Button>
          </div>
        </div>
      </Modal>

      <StepUpModal
        open={stepUpAction !== null}
        totpEnabled={Boolean(currentAdmin?.totp_enabled)}
        busy={backupBusy}
        onCancel={() => setStepUpAction(null)}
        onConfirm={(creds) => {
          const action = stepUpAction;
          setStepUpAction(null);
          action?.(creds);
        }}
      />

      <Modal open={restoreOpen} title={t.settings.restoreConfirmTitle} onClose={() => setRestoreOpen(false)}>
        <div className="space-y-4">
          <div className="mg-sharp flex items-start gap-2.5 border-warn/30 bg-warn/10 p-3 text-xs text-warn">
            <ArrowCounterClockwise size={16} className="mt-0.5 shrink-0" />
            <div>
              <div className="font-semibold">{restoreFile?.name}</div>
              <p className="mt-1">{t.settings.restoreConfirmWarn}</p>
            </div>
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">
              {t.settings.restorePassphraseOpt}
            </label>
            <Input
              type="password"
              value={restorePassphrase}
              onChange={(e) => setRestorePassphrase(e.target.value)}
            />
          </div>
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setRestoreOpen(false)}>
              {t.cancel}
            </Button>
            <Button
              variant="primary"
              disabled={backupBusy || !restoreFile}
              onClick={() => {
                setRestoreOpen(false);
                requestStepUp((creds) => void handleConfirmQuickRestore(creds));
              }}
            >
              {backupBusy ? <CircleNotch size={14} className="animate-spin" /> : <ArrowCounterClockwise size={14} />}
              {t.settings.restoreBtn}
            </Button>
          </div>
        </div>
      </Modal>

      <Modal open={restartConfirmOpen} title={t.info.restartPanel} onClose={() => setRestartConfirmOpen(false)}>
        <div className="space-y-4">
          <p className="text-xs text-inkSecondary">{t.info.restartPanelConfirm}</p>
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setRestartConfirmOpen(false)}>
              {t.cancel}
            </Button>
            <Button variant="danger" onClick={handleConfirmRestartPanel}>
              <Power size={14} />
              {t.info.restartPanel}
            </Button>
          </div>
        </div>
      </Modal>
    </div>
  );
}
