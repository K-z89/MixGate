import { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowsClockwise,
  Cloud,
  DownloadSimple,
  Globe,
  HardDrives,
  Lightning,
  PencilSimple,
  Plus,
  Pulse,
  ShieldCheck,
  Sparkle,
  Trash,
} from '../components/icons';
import { api, ApiError } from '../lib/api';
import { useI18n } from '../i18n/I18nContext';
import { cn } from '../lib/utils';
import type { Admin, Outbound, OutboundProtocol } from '../types';
import { Badge, Button, Card, Input, Modal } from '../components/ui/Primitives';
import { useConfirm } from '../components/ui/ConfirmModal';
import { Select, type SelectOption } from '../components/ui/Select';
import { MultiSelect } from '../components/ui/MultiSelect';
import { SegmentedControl, Switch } from '../components/ui/Controls';
import { CommercialVpnPanel, TorOutboundPanel } from '../components/outbounds/ProviderPanels';
import { flagEmoji, providerDisplayName } from '../components/outbounds/providerMeta';
import { TorCountrySelect } from '../components/outbounds/TorCountrySelect';
import { torCountryName } from '../components/outbounds/torCountries';

interface OutboundsPageProps {
  currentAdmin: Admin;
}

const PROTOCOL_FILTERS: Array<{ value: string; label: string }> = [
  { value: 'all', label: 'All' },
  { value: 'wireguard', label: 'WireGuard' },
  { value: 'warp', label: 'WARP' },
  { value: 'vless', label: 'VLESS' },
  { value: 'vmess', label: 'VMess' },
  { value: 'trojan', label: 'Trojan' },
  { value: 'shadowsocks', label: 'Shadowsocks' },
  { value: 'socks', label: 'SOCKS5' },
  { value: 'http', label: 'HTTP' },
  { value: 'tor', label: 'Tor' },
  { value: 'freedom', label: 'Freedom' },
  { value: 'blackhole', label: 'Blackhole' },
];

const PROTOCOL_LABELS: Record<OutboundProtocol, string> = {
  wireguard: 'WireGuard',
  warp: 'WARP',
  vless: 'VLESS',
  vmess: 'VMess',
  freedom: 'Freedom',
  blackhole: 'Blackhole',
  socks: 'SOCKS5',
  http: 'HTTP',
  trojan: 'Trojan',
  shadowsocks: 'Shadowsocks',
  tor: 'Tor',
};

const SS_METHODS: SelectOption[] = [
  { value: 'aes-256-gcm', label: 'aes-256-gcm' },
  { value: 'aes-128-gcm', label: 'aes-128-gcm' },
  { value: 'chacha20-ietf-poly1305', label: 'chacha20-ietf-poly1305' },
  { value: 'xchacha20-ietf-poly1305', label: 'xchacha20-ietf-poly1305' },
  { value: '2022-blake3-aes-256-gcm', label: '2022-blake3-aes-256-gcm' },
  { value: '2022-blake3-aes-128-gcm', label: '2022-blake3-aes-128-gcm' },
  { value: '2022-blake3-chacha20-poly1305', label: '2022-blake3-chacha20-poly1305' },
  { value: 'none', label: 'none' },
];

const DOMAIN_STRATEGIES: SelectOption[] = [
  { value: 'AsIs', label: 'AsIs' },
  { value: 'UseIP', label: 'UseIP' },
  { value: 'UseIPv4', label: 'UseIPv4' },
  { value: 'UseIPv6', label: 'UseIPv6' },
];

const VLESS_TRANSPORTS: SelectOption[] = [
  { value: 'raw', label: 'RAW / TCP' },
  { value: 'xhttp', label: 'XHTTP' },
  { value: 'ws', label: 'WebSocket (WS)' },
  { value: 'grpc', label: 'gRPC' },
  { value: 'httpupgrade', label: 'HTTPUpgrade' },
];

const VMESS_TRANSPORTS: SelectOption[] = [
  { value: 'raw', label: 'RAW / TCP' },
  { value: 'ws', label: 'WebSocket (WS)' },
  { value: 'grpc', label: 'gRPC' },
  { value: 'httpupgrade', label: 'HTTPUpgrade' },
];

const VMESS_SECURITIES: SelectOption[] = [
  { value: 'auto', label: 'auto' },
  { value: 'aes-128-gcm', label: 'aes-128-gcm' },
  { value: 'chacha20-poly1305', label: 'chacha20-poly1305' },
  { value: 'none', label: 'none' },
];

const VLESS_SECURITIES: SelectOption[] = [
  { value: 'none', label: 'None' },
  { value: 'tls', label: 'TLS' },
  { value: 'reality', label: 'Reality' },
];

const FINGERPRINT_OPTIONS: SelectOption[] = [
  { value: '', label: 'Default' },
  { value: 'chrome', label: 'chrome' },
  { value: 'firefox', label: 'firefox' },
  { value: 'safari', label: 'safari' },
  { value: 'ios', label: 'ios' },
  { value: 'android', label: 'android' },
  { value: 'edge', label: 'edge' },
  { value: 'random', label: 'random' },
  { value: 'randomized', label: 'randomized' },
];

const ALPN_OPTIONS = [
  { value: 'h2', label: 'h2' },
  { value: 'http/1.1', label: 'http/1.1' },
  { value: 'h3', label: 'h3' },
];

const FLOW_OPTIONS: SelectOption[] = [
  { value: '', label: 'None' },
  { value: 'xtls-rprx-vision', label: 'xtls-rprx-vision' },
  { value: 'xtls-rprx-vision-udp443', label: 'xtls-rprx-vision-udp443' },
];

function parseOutboundSettings(ob: Outbound): Record<string, unknown> {
  try {
    return JSON.parse(ob.settings_json || '{}') as Record<string, unknown>;
  } catch {
    return {};
  }
}

function parseOutboundEndpointDisplay(ob: Outbound): string {
  const parsed = parseOutboundSettings(ob);
  if (ob.protocol === 'warp') {
    return String(parsed.endpoint || 'engage.cloudflareclient.com:2408');
  }
  if (ob.protocol === 'wireguard') {
    return String(parsed.endpoint || '--');
  }
  if (ob.protocol === 'tor') {
    const socksPort = Number(parsed.socksPort ?? 0);
    return socksPort > 0 ? `127.0.0.1:${socksPort}` : 'Tor SOCKS';
  }
  const addr = String(parsed.address || '');
  const port = parsed.port ? String(parsed.port) : '';
  return addr && port ? `${addr}:${port}` : addr || '--';
}

function protocolBadgeTone(
  proto: OutboundProtocol,
): 'emerald' | 'amber' | 'rose' | 'sky' | 'neutral' {
  if (proto === 'warp' || proto === 'tor') return 'amber';
  if (proto === 'wireguard' || proto === 'freedom') return 'emerald';
  if (proto === 'blackhole') return 'rose';
  if (proto === 'trojan' || proto === 'shadowsocks') return 'sky';
  return 'neutral';
}

interface OutboundFormState {
  nodeId: string;
  tag: string;
  protocol: OutboundProtocol;
  enabled: boolean;
  secretKey: string;
  publicKey: string;
  presharedKey: string;
  endpoint: string;
  localAddresses: string;
  mtu: string;
  reserved: string;
  workers: string;
  licenseKey: string;
  address: string;
  port: string;
  uuid: string;
  flow: string;
  encryption: string;
  alterId: string;
  vmessSecurity: string;
  transport: string;
  path: string;
  host: string;
  serviceName: string;
  mode: string;
  security: string;
  vmessTls: boolean;
  sni: string;
  fingerprint: string;
  alpn: string[];
  realityPublicKey: string;
  shortId: string;
  spiderX: string;
  allowInsecure: boolean;
  username: string;
  password: string;
  method: string;
  domainStrategy: string;
  udp: boolean;
  socksPort: string;
  torExitCountry: string;
  metaProvider: string;
  metaCountryCode: string;
  metaCountryName: string;
  metaCity: string;
  metaSource: string;
}

function defaultFormState(defaultNodeId: string): OutboundFormState {
  return {
    nodeId: defaultNodeId,
    tag: '',
    protocol: 'warp',
    enabled: true,
    secretKey: '',
    publicKey: 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=',
    presharedKey: '',
    endpoint: 'engage.cloudflareclient.com:2408',
    localAddresses: '172.16.0.2/32',
    mtu: '1280',
    reserved: '0, 0, 0',
    workers: '0',
    licenseKey: '',
    address: '',
    port: '443',
    uuid: '',
    flow: '',
    encryption: 'none',
    alterId: '0',
    vmessSecurity: 'auto',
    transport: 'raw',
    path: '/',
    host: '',
    serviceName: '',
    mode: 'auto',
    security: 'tls',
    vmessTls: true,
    sni: '',
    fingerprint: 'chrome',
    alpn: [],
    realityPublicKey: '',
    shortId: '',
    spiderX: '',
    allowInsecure: false,
    username: '',
    password: '',
    method: 'aes-256-gcm',
    domainStrategy: 'AsIs',
    udp: false,
    socksPort: '0',
    torExitCountry: '',
    metaProvider: '',
    metaCountryCode: '',
    metaCountryName: '',
    metaCity: '',
    metaSource: '',
  };
}

function hydrateFormFromSettings(
  base: OutboundFormState,
  protocol: OutboundProtocol,
  settings: Record<string, unknown>,
): OutboundFormState {
  const next: OutboundFormState = { ...base, protocol };
  next.metaProvider = String(settings.provider ?? '');
  next.metaCountryCode = String(settings.countryCode ?? '');
  next.metaCountryName = String(settings.countryName ?? '');
  next.metaCity = String(settings.city ?? '');
  next.metaSource = String(settings.source ?? '');
  if (protocol === 'wireguard' || protocol === 'warp') {
    next.secretKey = String(settings.secretKey ?? '');
    next.publicKey = String(
      settings.publicKey ?? (protocol === 'warp' ? 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=' : ''),
    );
    next.presharedKey = String(settings.presharedKey ?? '');
    next.endpoint = String(
      settings.endpoint ?? (protocol === 'warp' ? 'engage.cloudflareclient.com:2408' : ''),
    );
    const addrs = Array.isArray(settings.localAddresses)
      ? settings.localAddresses.map((x) => String(x)).join(', ')
      : '';
    next.localAddresses = addrs || (protocol === 'warp' ? '172.16.0.2/32' : '10.0.0.2/32');
    next.mtu = String(settings.mtu ?? 1280);
    const res = Array.isArray(settings.reserved)
      ? settings.reserved.map((x) => String(x)).join(', ')
      : '';
    next.reserved = res || (protocol === 'warp' ? '0, 0, 0' : '');
    next.workers = String(settings.workers ?? 0);
    next.licenseKey = String(settings.licenseKey ?? '');
  } else if (protocol === 'vless') {
    next.address = String(settings.address ?? '');
    next.port = String(settings.port ?? 443);
    next.uuid = String(settings.uuid ?? '');
    next.flow = String(settings.flow ?? '');
    next.encryption = String(settings.encryption ?? 'none');
    next.transport = String(settings.transport ?? 'raw');
    next.path = String(settings.path ?? '');
    next.host = String(settings.host ?? '');
    next.serviceName = String(settings.serviceName ?? '');
    next.mode = String(settings.mode ?? 'auto');
    next.security = String(settings.security ?? 'none');
    next.sni = String(settings.sni ?? '');
    next.fingerprint = String(settings.fingerprint ?? '');
    next.alpn = Array.isArray(settings.alpn) ? settings.alpn.map((x) => String(x)) : [];
    next.realityPublicKey = String(settings.publicKey ?? '');
    next.shortId = String(settings.shortId ?? '');
    next.spiderX = String(settings.spiderX ?? '');
    next.allowInsecure = Boolean(settings.allowInsecure);
  } else if (protocol === 'vmess') {
    next.address = String(settings.address ?? '');
    next.port = String(settings.port ?? 443);
    next.uuid = String(settings.uuid ?? '');
    next.alterId = String(settings.alterId ?? 0);
    next.vmessSecurity = String(settings.security ?? 'auto');
    next.transport = String(settings.transport ?? 'raw');
    next.path = String(settings.path ?? '');
    next.host = String(settings.host ?? '');
    next.serviceName = String(settings.serviceName ?? '');
    next.vmessTls = Boolean(settings.tls);
    next.sni = String(settings.sni ?? '');
    next.fingerprint = String(settings.fingerprint ?? '');
    next.alpn = Array.isArray(settings.alpn) ? settings.alpn.map((x) => String(x)) : [];
    next.allowInsecure = Boolean(settings.allowInsecure);
  } else if (protocol === 'socks' || protocol === 'http') {
    next.address = String(settings.address ?? '');
    next.port = String(settings.port ?? (protocol === 'socks' ? 1080 : 8080));
    next.username = String(settings.username ?? '');
    next.password = String(settings.password ?? '');
    next.udp = Boolean(settings.udp);
  } else if (protocol === 'trojan') {
    next.address = String(settings.address ?? '');
    next.port = String(settings.port ?? 443);
    next.password = String(settings.password ?? '');
    next.sni = String(settings.sni ?? '');
    next.fingerprint = String(settings.fingerprint ?? '');
    next.alpn = Array.isArray(settings.alpn) ? settings.alpn.map((x) => String(x)) : [];
    next.allowInsecure = Boolean(settings.allowInsecure);
  } else if (protocol === 'shadowsocks') {
    next.address = String(settings.address ?? '');
    next.port = String(settings.port ?? 8388);
    next.password = String(settings.password ?? '');
    next.method = String(settings.method ?? 'aes-256-gcm');
    next.udp = Boolean(settings.udp);
  } else if (protocol === 'freedom') {
    next.domainStrategy = String(settings.domainStrategy ?? 'AsIs');
  } else if (protocol === 'tor') {
    next.socksPort = String(settings.socksPort ?? 0);
    next.torExitCountry = String(settings.exitCountry ?? '').toUpperCase();
  }
  return next;
}

function buildSettingsPayload(form: OutboundFormState): Record<string, unknown> {
  const splitCSV = (raw: string) =>
    raw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

  const parseReserved = (raw: string): number[] => {
    const parts = splitCSV(raw.replace(/[\[\]]/g, ''));
    if (parts.length === 0) return [];
    return parts.map((p) => Number.parseInt(p, 10)).filter((n) => !Number.isNaN(n));
  };

  const meta: Record<string, unknown> = {};
  if (form.metaProvider) meta.provider = form.metaProvider;
  if (form.metaCountryCode) meta.countryCode = form.metaCountryCode;
  if (form.metaCountryName) meta.countryName = form.metaCountryName;
  if (form.metaCity) meta.city = form.metaCity;
  if (form.metaSource) meta.source = form.metaSource;

  if (form.protocol === 'wireguard') {
    const reserved = parseReserved(form.reserved);
    return {
      ...meta,
      secretKey: form.secretKey.trim(),
      publicKey: form.publicKey.trim(),
      presharedKey: form.presharedKey.trim(),
      endpoint: form.endpoint.trim(),
      localAddresses: splitCSV(form.localAddresses),
      mtu: Number.parseInt(form.mtu, 10) || 1280,
      ...(reserved.length > 0 ? { reserved } : {}),
      workers: Number.parseInt(form.workers, 10) || 0,
    };
  }

  if (form.protocol === 'warp') {
    const reserved = parseReserved(form.reserved);
    return {
      secretKey: form.secretKey.trim(),
      publicKey: form.publicKey.trim() || 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=',
      endpoint: form.endpoint.trim() || 'engage.cloudflareclient.com:2408',
      localAddresses: splitCSV(form.localAddresses),
      reserved: reserved.length === 3 ? reserved : [0, 0, 0],
      mtu: Number.parseInt(form.mtu, 10) || 1280,
      licenseKey: form.licenseKey.trim(),
    };
  }

  if (form.protocol === 'vless') {
    return {
      address: form.address.trim(),
      port: Number.parseInt(form.port, 10) || 443,
      uuid: form.uuid.trim(),
      flow: form.flow.trim(),
      encryption: form.encryption.trim() || 'none',
      transport: form.transport,
      path: form.path.trim(),
      host: form.host.trim(),
      serviceName: form.serviceName.trim(),
      mode: form.mode.trim(),
      security: form.security,
      sni: form.sni.trim(),
      fingerprint: form.fingerprint.trim(),
      alpn: form.alpn,
      publicKey: form.realityPublicKey.trim(),
      shortId: form.shortId.trim(),
      spiderX: form.spiderX.trim(),
      allowInsecure: form.allowInsecure,
    };
  }

  if (form.protocol === 'freedom') {
    return { domainStrategy: form.domainStrategy };
  }

  if (form.protocol === 'blackhole') {
    return {};
  }

  if (form.protocol === 'socks' || form.protocol === 'http') {
    return {
      address: form.address.trim(),
      port: Number.parseInt(form.port, 10) || (form.protocol === 'socks' ? 1080 : 8080),
      username: form.username.trim(),
      password: form.password,
      ...(form.protocol === 'socks' ? { udp: form.udp } : {}),
    };
  }

  if (form.protocol === 'trojan') {
    return {
      address: form.address.trim(),
      port: Number.parseInt(form.port, 10) || 443,
      password: form.password,
      sni: form.sni.trim(),
      fingerprint: form.fingerprint.trim(),
      alpn: form.alpn,
      allowInsecure: form.allowInsecure,
    };
  }

  if (form.protocol === 'shadowsocks') {
    return {
      address: form.address.trim(),
      port: Number.parseInt(form.port, 10) || 8388,
      password: form.password,
      method: form.method,
      udp: form.udp,
    };
  }

  if (form.protocol === 'tor') {
    return {
      socksPort: Number.parseInt(form.socksPort, 10) || 0,
      provider: 'tor',
      ...(form.torExitCountry ? { exitCountry: form.torExitCountry } : {}),
    };
  }

  return {
    address: form.address.trim(),
    port: Number.parseInt(form.port, 10) || 443,
    uuid: form.uuid.trim(),
    alterId: Number.parseInt(form.alterId, 10) || 0,
    security: form.vmessSecurity,
    transport: form.transport,
    path: form.path.trim(),
    host: form.host.trim(),
    serviceName: form.serviceName.trim(),
    tls: form.vmessTls,
    sni: form.sni.trim(),
    fingerprint: form.fingerprint.trim(),
    alpn: form.alpn,
    allowInsecure: form.allowInsecure,
  };
}

export function OutboundsPage({ currentAdmin }: OutboundsPageProps) {
  const confirm = useConfirm();
  const { t, lang } = useI18n();
  const queryClient = useQueryClient();

  const [visibleCount, setVisibleCount] = useState(60);
  const [nodeFilter, setNodeFilter] = useState<string>('all');
  const [protocolFilter, setProtocolFilter] = useState<string>('all');
  const [modalOpen, setModalOpen] = useState(false);
  const [modalTab, setModalTab] = useState<'custom' | 'commercial' | 'tor'>('custom');
  const [editing, setEditing] = useState<Outbound | null>(null);
  const [form, setForm] = useState<OutboundFormState>(() => defaultFormState(''));
  const [importText, setImportText] = useState('');
  const [importNotice, setImportNotice] = useState('');
  const [formError, setFormError] = useState('');
  const [testingIds, setTestingIds] = useState<Record<number, boolean>>({});
  const [testMessages, setTestMessages] = useState<
    Record<number, { ok: boolean; text: string; exitIp?: string; countryCode?: string }>
  >({});

  const canMutate = currentAdmin.role === 'super_admin' || Boolean(currentAdmin.permissions.can_manage_outbounds);

  const nodesQuery = useQuery({
    queryKey: ['nodes'],
    queryFn: api.listNodes,
  });

  const outboundsQuery = useQuery({
    queryKey: ['outbounds', nodeFilter, protocolFilter],
    queryFn: () =>
      api.listOutbounds({
        node_id: nodeFilter !== 'all' ? Number(nodeFilter) : undefined,
        protocol: protocolFilter !== 'all' ? protocolFilter : undefined,
      }),
  });

  const nodes = nodesQuery.data?.nodes ?? [];
  const outbounds = outboundsQuery.data?.outbounds ?? [];
  const visibleOutbounds = outbounds.slice(0, visibleCount);

  useEffect(() => {
    setVisibleCount(60);
  }, [nodeFilter, protocolFilter]);

  const nodeOptions = useMemo<SelectOption[]>(
    () => [
      { value: 'all', label: t.outbounds.allNodes },
      ...nodes.map((n) => ({
        value: String(n.id),
        label: n.name,
        description: n.host,
      })),
    ],
    [nodes, t.outbounds.allNodes],
  );

  const modalNodeOptions = useMemo<SelectOption[]>(
    () =>
      nodes.map((n) => ({
        value: String(n.id),
        label: n.name,
        description: n.host,
      })),
    [nodes],
  );

  const saveMutation = useMutation({
    mutationFn: async () => {
      const needsPort = !['wireguard', 'warp', 'freedom', 'blackhole', 'tor'].includes(form.protocol);
      if (needsPort && form.port.trim()) {
        const parsedPort = Number(form.port);
        if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
          throw new Error(t.invalidPort);
        }
      }
      if ((form.protocol === 'wireguard' || form.protocol === 'warp') && form.mtu.trim()) {
        const parsedMtu = Number(form.mtu);
        if (!Number.isInteger(parsedMtu) || parsedMtu < 68 || parsedMtu > 65535) {
          throw new Error(t.invalidValue);
        }
      }
      if (form.protocol === 'wireguard' && form.workers.trim()) {
        const parsedWorkers = Number(form.workers);
        if (!Number.isInteger(parsedWorkers) || parsedWorkers < 0 || parsedWorkers > 1024) {
          throw new Error(t.invalidValue);
        }
      }
      if (form.alterId.trim()) {
        const parsedAlter = Number(form.alterId);
        if (!Number.isInteger(parsedAlter) || parsedAlter < 0) {
          throw new Error(t.invalidValue);
        }
      }
      const settings = buildSettingsPayload(form);
      if (editing) {
        return api.updateOutbound(editing.id, {
          tag: form.tag.trim(),
          protocol: form.protocol,
          settings,
          enabled: form.enabled,
        });
      }
      return api.createOutbound({
        node_id: Number(form.nodeId),
        tag: form.tag.trim(),
        protocol: form.protocol,
        settings,
        enabled: form.enabled,
      });
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['outbounds'] });
      setModalOpen(false);
      setEditing(null);
      setFormError('');
    },
    onError: (err) => {
      setFormError(err instanceof Error ? err.message : t.operationFailed);
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: number) => api.deleteOutbound(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['outbounds'] });
      queryClient.invalidateQueries({ queryKey: ['routing'] });
    },
  });

  const parseMutation = useMutation({
    mutationFn: (raw: string) => api.parseOutboundURI(raw),
    onSuccess: (res) => {
      setForm((prev) => {
        const hydrated = hydrateFormFromSettings(prev, res.protocol, res.settings);
        return {
          ...hydrated,
          tag: prev.tag.trim() ? prev.tag : res.tag,
        };
      });
      setImportNotice(t.outbounds.importSuccess);
      setFormError('');
    },
    onError: (err) => {
      setFormError(err instanceof ApiError ? err.message : t.operationFailed);
      setImportNotice('');
    },
  });

  const warpRegisterMutation = useMutation({
    mutationFn: () => api.registerWARP(form.licenseKey.trim() || undefined),
    onSuccess: (res) => {
      setForm((prev) => {
        const hydrated = hydrateFormFromSettings(prev, 'warp', res.settings);
        return {
          ...hydrated,
          tag: prev.tag.trim() ? prev.tag : 'cf-warp',
        };
      });
      setImportNotice(t.outbounds.warpGenerated);
      setFormError('');
    },
    onError: (err) => {
      setFormError(err instanceof ApiError ? err.message : t.operationFailed);
      setImportNotice('');
    },
  });

  const handleTestOutbound = async (ob: Outbound) => {
    setTestingIds((prev) => ({ ...prev, [ob.id]: true }));
    try {
      const res = await api.testOutbound(ob.id);
      const ok = res.status ? res.status === 'ok' : res.reachable;
      const latency = res.latency_ms ?? res.ping_ms;
      setTestMessages((prev) => ({
        ...prev,
        [ob.id]: {
          ok,
          text: ok
            ? `${latency} ms${res.source ? ` (${res.source})` : ''}`
            : res.error || t.outbounds.unreachable,
          exitIp: res.exit_ip || undefined,
          countryCode: res.country_code || undefined,
        },
      }));
      queryClient.invalidateQueries({ queryKey: ['outbounds'] });
    } catch (err) {
      setTestMessages((prev) => ({
        ...prev,
        [ob.id]: {
          ok: false,
          text: err instanceof ApiError ? err.message : t.outbounds.unreachable,
        },
      }));
    } finally {
      setTestingIds((prev) => ({ ...prev, [ob.id]: false }));
    }
  };

  const openCreateModal = () => {
    const defaultNode =
      nodeFilter !== 'all' ? nodeFilter : nodes.length > 0 ? String(nodes[0].id) : '';
    setEditing(null);
    setModalTab('custom');
    setForm(defaultFormState(defaultNode));
    setImportText('');
    setImportNotice('');
    setFormError('');
    setModalOpen(true);
  };

  const openEditModal = (ob: Outbound) => {
    let settings: Record<string, unknown> = {};
    try {
      settings = JSON.parse(ob.settings_json || '{}') as Record<string, unknown>;
    } catch {
      settings = {};
    }
    const base = defaultFormState(String(ob.node_id));
    const hydrated = hydrateFormFromSettings(base, ob.protocol, settings);
    hydrated.tag = ob.tag;
    hydrated.enabled = ob.enabled;
    setEditing(ob);
    setModalTab('custom');
    setForm(hydrated);
    setImportText('');
    setImportNotice('');
    setFormError('');
    setModalOpen(true);
  };

  const handleProtocolSwitch = (nextProto: OutboundProtocol) => {
    setForm((prev) => {
      const next = { ...prev, protocol: nextProto };
      if (nextProto === 'warp') {
        if (!next.publicKey) next.publicKey = 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=';
        if (!next.endpoint) next.endpoint = 'engage.cloudflareclient.com:2408';
        if (!next.localAddresses) next.localAddresses = '172.16.0.2/32';
        if (!next.reserved) next.reserved = '0, 0, 0';
      } else if (nextProto === 'wireguard') {
        if (next.endpoint === 'engage.cloudflareclient.com:2408') next.endpoint = '';
        if (next.publicKey === 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=') next.publicKey = '';
      }
      const defaultPorts: Partial<Record<OutboundProtocol, string>> = {
        vless: '443',
        vmess: '443',
        trojan: '443',
        shadowsocks: '8388',
        socks: '1080',
        http: '8080',
      };
      if (defaultPorts[nextProto] && ['443', '8388', '1080', '8080'].includes(next.port)) {
        next.port = defaultPorts[nextProto] as string;
      }
      return next;
    });
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-ink">{t.outbounds.title}</h1>
        </div>
        <div className="flex items-center gap-2">
          <Button
            variant="secondary"
            size="sm"
            onClick={() => queryClient.invalidateQueries({ queryKey: ['outbounds'] })}
          >
            <ArrowsClockwise size={14} />
            {t.refresh}
          </Button>
          {canMutate && (
            <Button size="sm" onClick={openCreateModal} disabled={nodes.length === 0}>
              <Plus size={14} />
              {t.outbounds.addOutbound}
            </Button>
          )}
        </div>
      </div>

      <Card className="p-3.5">
        <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
          <div className="w-full md:w-64">
            <Select
              value={nodeFilter}
              onChange={setNodeFilter}
              options={nodeOptions}
              placeholder={t.outbounds.allNodes}
            />
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            {PROTOCOL_FILTERS.map((pf) => {
              const active = protocolFilter === pf.value;
              return (
                <button
                  key={pf.value}
                  type="button"
                  onClick={() => setProtocolFilter(pf.value)}
                  className={cn(
                    'mg-sharp px-2.5 py-1 text-xs font-medium transition-colors',
                    active
                      ? 'border-accent bg-accent text-accentFg'
                      : 'bg-subtle text-inkSecondary hover:border-hairlineHover hover:text-ink',
                  )}
                >
                  {pf.value === 'all' ? t.all : pf.label}
                </button>
              );
            })}
          </div>
        </div>
      </Card>

      {outboundsQuery.isLoading ? (
        <Card className="p-8 text-center text-xs text-inkMuted">{t.loading}</Card>
      ) : outbounds.length === 0 ? (
        <Card className="p-10 text-center">
          <Globe size={32} className="mx-auto mb-2.5 text-inkMuted/60" />
          <p className="text-sm text-inkSecondary">{t.outbounds.empty}</p>
        </Card>
      ) : (
        <div className="grid grid-cols-1 gap-3.5 lg:grid-cols-2">
          {visibleOutbounds.map((ob) => {
            const settings = parseOutboundSettings(ob);
            const metaProvider = String(settings.provider ?? '');
            const metaCountryCode = String(settings.countryCode ?? '');
            const metaCountryName = String(settings.countryName ?? '');
            const metaCity = String(settings.city ?? '');
            const torExitCountry = String(settings.exitCountry ?? '').toUpperCase();
            const endpointStr =
              ob.protocol === 'freedom'
                ? t.outbounds.directLabel
                : ob.protocol === 'blackhole'
                  ? t.outbounds.blockedLabel
                  : parseOutboundEndpointDisplay(ob);
            const isTesting = Boolean(testingIds[ob.id]);
            const testMsg = testMessages[ob.id];
            const isUnused = ob.bound_inbounds_count === 0;
            return (
              <Card key={ob.id} className="flex flex-col justify-between gap-3.5 p-4">
                <div className="space-y-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="truncate font-mono text-sm font-semibold text-ink">
                          {ob.tag}
                        </span>
                        <Badge tone={protocolBadgeTone(ob.protocol)}>
                          {ob.protocol === 'warp' ? (
                            <Cloud size={12} />
                          ) : (
                            <ShieldCheck size={12} />
                          )}
                          {PROTOCOL_LABELS[ob.protocol] ?? ob.protocol.toUpperCase()}
                        </Badge>
                        {metaProvider && metaProvider !== 'tor' && (
                          <Badge tone="sky">
                            {flagEmoji(metaCountryCode) && (
                              <span>{flagEmoji(metaCountryCode)}</span>
                            )}
                            {providerDisplayName(metaProvider)}
                          </Badge>
                        )}
                        {ob.protocol === 'tor' && (
                          <Badge tone="amber">{t.outbounds.torTcpOnly}</Badge>
                        )}
                        {ob.protocol === 'tor' && (
                          <Badge tone="sky">
                            <span>{torExitCountry ? flagEmoji(torExitCountry) : '🌐'}</span>
                            {torExitCountry
                              ? torCountryName(torExitCountry, lang)
                              : t.outbounds.torAnyCountry}
                          </Badge>
                        )}
                        {!ob.enabled && <Badge tone="rose">{t.disabled}</Badge>}
                      </div>
                      <div className="mt-1 flex items-center gap-1.5 text-xs text-inkMuted">
                        <HardDrives size={13} className="shrink-0" />
                        <span className="truncate">{ob.node_name || `#${ob.node_id}`}</span>
                        {(metaCountryName || metaCity) && (
                          <span className="truncate">
                            {flagEmoji(metaCountryCode)}{' '}
                            {[metaCountryName, metaCity].filter(Boolean).join(' · ')}
                          </span>
                        )}
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-1.5">
                      {isUnused ? (
                        <Badge tone="neutral">{t.outbounds.unusedBadge}</Badge>
                      ) : (
                        <Badge tone="emerald">
                          {ob.bound_inbounds_count} {t.outbounds.boundCount}
                        </Badge>
                      )}
                    </div>
                  </div>

                  <div className="mg-sharp grid grid-cols-1 gap-2 bg-inset px-3 py-2.5 sm:grid-cols-2">
                    <div className="min-w-0">
                      <div className="text-[10px] uppercase tracking-wider text-inkMuted">
                        {t.outbounds.endpoint}
                      </div>
                      <div dir="ltr" className="mt-0.5 truncate font-mono text-xs text-ink">
                        {endpointStr}
                      </div>
                    </div>
                    <div className="min-w-0">
                      <div className="text-[10px] uppercase tracking-wider text-inkMuted">
                        {t.status}
                      </div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-1.5">
                        {testMsg ? (
                          <>
                            <Badge tone={testMsg.ok ? 'emerald' : 'rose'} className="max-w-full">
                              <Pulse size={12} className="shrink-0" />
                              <span dir="ltr" className="break-words text-start">
                                {testMsg.text}
                              </span>
                            </Badge>
                            {testMsg.exitIp && (
                              <Badge tone="sky">
                                {testMsg.countryCode && flagEmoji(testMsg.countryCode) && (
                                  <span>{flagEmoji(testMsg.countryCode)}</span>
                                )}
                                <span>
                                  {t.outbounds.exitIp}:{' '}
                                  <span dir="ltr" className="font-mono">
                                    {testMsg.exitIp}
                                  </span>
                                </span>
                              </Badge>
                            )}
                          </>
                        ) : ob.last_ping_ms !== null && ob.last_ping_ms !== undefined ? (
                          <Badge tone="emerald">
                            <Pulse size={12} />
                            <span dir="ltr">{ob.last_ping_ms} ms</span>
                          </Badge>
                        ) : (
                          <span className="text-xs text-inkMuted">{t.outbounds.notTested}</span>
                        )}
                      </div>
                    </div>
                  </div>
                </div>

                <div className="flex items-center justify-end gap-2 border-t border-hairline pt-3">
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={isTesting}
                    onClick={() => handleTestOutbound(ob)}
                  >
                    <Lightning size={14} className={cn(isTesting && 'animate-pulse')} />
                    {isTesting ? t.outbounds.testing : t.outbounds.testBtn}
                  </Button>
                  {canMutate && (
                    <>
                      <Button variant="secondary" size="sm" onClick={() => openEditModal(ob)}>
                        <PencilSimple size={14} />
                        {t.edit}
                      </Button>
                      <Button
                        variant="danger"
                        size="sm"
                        onClick={async () => {
                          if (await confirm(t.outbounds.deleteConfirm)) {
                            deleteMutation.mutate(ob.id);
                          }
                        }}
                      >
                        <Trash size={14} />
                      </Button>
                    </>
                  )}
                </div>
              </Card>
            );
          })}
        </div>
      )}
      {outbounds.length > visibleOutbounds.length && (
        <div className="flex flex-wrap items-center justify-center gap-3 pt-1">
          <span className="text-xs text-inkMuted">
            {t.outbounds.showingOutbounds
              .replace('{shown}', String(visibleOutbounds.length))
              .replace('{total}', String(outbounds.length))}
          </span>
          <Button variant="secondary" size="sm" onClick={() => setVisibleCount((count) => count + 60)}>
            {t.outbounds.showMoreOutbounds}
          </Button>
        </div>
      )}

      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        size={!editing && modalTab === 'commercial' ? 'xl' : 'lg'}
        title={editing ? t.outbounds.editOutbound : t.outbounds.addOutbound}
        footer={
          <>
            <Button variant="secondary" size="sm" onClick={() => setModalOpen(false)}>
              {editing || modalTab === 'custom' ? t.cancel : t.close}
            </Button>
            {(editing || modalTab === 'custom') && (
              <Button
                size="sm"
                disabled={saveMutation.isPending || !form.tag.trim() || !form.nodeId}
                onClick={() => saveMutation.mutate()}
              >
                {editing ? t.saveChanges : t.create}
              </Button>
            )}
          </>
        }
      >
        <div className="space-y-4">
          {!editing && (
            <SegmentedControl
              value={modalTab}
              onChange={(v) => setModalTab(v as 'custom' | 'commercial' | 'tor')}
              options={[
                { value: 'custom', label: t.outbounds.tabCustom },
                { value: 'commercial', label: t.outbounds.tabCommercial },
                { value: 'tor', label: t.outbounds.tabTor },
              ]}
            />
          )}
          {!editing && (
            <div className={modalTab === 'commercial' ? undefined : 'hidden'}>
            <CommercialVpnPanel
              nodeOptions={modalNodeOptions}
              defaultNodeId={form.nodeId || (nodes[0] ? String(nodes[0].id) : '')}
            />
            </div>
          )}
          {!editing && modalTab === 'tor' && (
            <TorOutboundPanel
              nodeOptions={modalNodeOptions}
              defaultNodeId={form.nodeId || (nodes[0] ? String(nodes[0].id) : '')}
            />
          )}
          {(editing || modalTab === 'custom') && (
            <>
          <div className="mg-sharp bg-inset p-3">
            <div className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-ink">
              <DownloadSimple size={14} className="text-accent" />
              <span>{t.outbounds.quickImportTitle}</span>
            </div>
            <div className="flex flex-col gap-2 sm:flex-row">
              <textarea
                dir="ltr"
                rows={2}
                value={importText}
                onChange={(e) => setImportText(e.target.value)}
                placeholder={t.outbounds.quickImportPlaceholder}
                className="mg-sharp w-full bg-subtle px-3 py-1.5 font-mono text-xs text-ink placeholder:text-inkMuted focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent"
              />
              <Button
                variant="secondary"
                size="sm"
                className="shrink-0 sm:self-start"
                disabled={!importText.trim() || parseMutation.isPending}
                onClick={() => parseMutation.mutate(importText)}
              >
                {parseMutation.isPending ? t.outbounds.importing : t.outbounds.importBtn}
              </Button>
            </div>
            {importNotice && (
              <p className="mt-1.5 text-[11px] font-medium text-ok">{importNotice}</p>
            )}
          </div>

          {formError && (
            <div className="mg-sharp border-bad/35 bg-bad/10 px-3 py-2 text-xs text-bad">
              {formError}
            </div>
          )}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.node}</label>
              <Select
                value={form.nodeId}
                onChange={(v) => setForm((prev) => ({ ...prev, nodeId: v }))}
                options={modalNodeOptions}
                disabled={Boolean(editing)}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.outbounds.tag}
              </label>
              <Input
                dir="ltr"
                value={form.tag}
                onChange={(e) => setForm((prev) => ({ ...prev, tag: e.target.value }))}
                placeholder="cf-warp-de"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="w-full sm:w-72">
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.protocol}
              </label>
              <Select
                value={form.protocol}
                onChange={(v) => handleProtocolSwitch(v as OutboundProtocol)}
                options={[
                  { value: 'warp', label: 'Cloudflare WARP' },
                  { value: 'wireguard', label: 'WireGuard' },
                  { value: 'vless', label: 'VLESS' },
                  { value: 'vmess', label: 'VMess' },
                  { value: 'trojan', label: 'Trojan' },
                  { value: 'shadowsocks', label: 'Shadowsocks' },
                  { value: 'socks', label: 'SOCKS5' },
                  { value: 'http', label: 'HTTP' },
                  { value: 'tor', label: 'Tor' },
                  { value: 'freedom', label: `Freedom (${t.outbounds.directLabel})` },
                  { value: 'blackhole', label: `Blackhole (${t.outbounds.blockedLabel})` },
                ]}
              />
            </div>
            <div className="pt-4">
              <Switch
                checked={form.enabled}
                onChange={(checked) => setForm((prev) => ({ ...prev, enabled: checked }))}
                label={t.enabled}
              />
            </div>
          </div>

          {editing && (
            <p className="text-[11px] text-inkMuted">{t.outbounds.secretKeepHint}</p>
          )}

          {form.protocol === 'warp' && (
            <div className="mg-sharp space-y-3 border-warn/30 bg-warn/5 p-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-ink">
                  <Cloud size={16} className="text-warn" />
                  <span>Cloudflare WARP WireGuard</span>
                </div>
                <Button
                  size="sm"
                  disabled={warpRegisterMutation.isPending}
                  onClick={() => warpRegisterMutation.mutate()}
                >
                  <Sparkle size={14} />
                  {warpRegisterMutation.isPending
                    ? t.outbounds.generatingWarp
                    : t.outbounds.autoGenerateWarp}
                </Button>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.secretKey}
                  </label>
                  <Input
                    type="password"
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.secretKey}
                    onChange={(e) => setForm((prev) => ({ ...prev, secretKey: e.target.value }))}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.publicKey}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.publicKey}
                    onChange={(e) => setForm((prev) => ({ ...prev, publicKey: e.target.value }))}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.endpoint}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.endpoint}
                    onChange={(e) => setForm((prev) => ({ ...prev, endpoint: e.target.value }))}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.reservedBytes}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.reserved}
                    onChange={(e) => setForm((prev) => ({ ...prev, reserved: e.target.value }))}
                    placeholder="12, 34, 56"
                  />
                </div>
                <div className="sm:col-span-2">
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.localAddresses}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.localAddresses}
                    onChange={(e) =>
                      setForm((prev) => ({ ...prev, localAddresses: e.target.value }))
                    }
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.mtu}
                  </label>
                  <Input
                    dir="ltr"
                    type="number"
                    className="font-mono text-xs"
                    value={form.mtu}
                    onChange={(e) => setForm((prev) => ({ ...prev, mtu: e.target.value }))}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.licenseKey}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.licenseKey}
                    onChange={(e) => setForm((prev) => ({ ...prev, licenseKey: e.target.value }))}
                  />
                </div>
              </div>
            </div>
          )}

          {form.protocol === 'wireguard' && (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.outbounds.secretKey}
                </label>
                <Input
                  type="password"
                  dir="ltr"
                  className="font-mono text-xs"
                  value={form.secretKey}
                  onChange={(e) => setForm((prev) => ({ ...prev, secretKey: e.target.value }))}
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.outbounds.publicKey}
                </label>
                <Input
                  dir="ltr"
                  className="font-mono text-xs"
                  value={form.publicKey}
                  onChange={(e) => setForm((prev) => ({ ...prev, publicKey: e.target.value }))}
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.outbounds.presharedKey}
                </label>
                <Input
                  type="password"
                  dir="ltr"
                  className="font-mono text-xs"
                  value={form.secretKey}
                  onChange={(e) => setForm((prev) => ({ ...prev, presharedKey: e.target.value }))}
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.outbounds.endpoint}
                </label>
                <Input
                  dir="ltr"
                  className="font-mono text-xs"
                  value={form.endpoint}
                  onChange={(e) => setForm((prev) => ({ ...prev, endpoint: e.target.value }))}
                  placeholder="1.2.3.4:51820"
                />
              </div>
              <div className="sm:col-span-2">
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.outbounds.localAddresses}
                </label>
                <Input
                  dir="ltr"
                  className="font-mono text-xs"
                  value={form.localAddresses}
                  onChange={(e) => setForm((prev) => ({ ...prev, localAddresses: e.target.value }))}
                  placeholder="10.66.0.2/32"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.outbounds.mtu}
                </label>
                <Input
                  dir="ltr"
                  type="number"
                  className="font-mono text-xs"
                  value={form.mtu}
                  onChange={(e) => setForm((prev) => ({ ...prev, mtu: e.target.value }))}
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.outbounds.reservedBytes}
                </label>
                <Input
                  dir="ltr"
                  className="font-mono text-xs"
                  value={form.reserved}
                  onChange={(e) => setForm((prev) => ({ ...prev, reserved: e.target.value }))}
                  placeholder="0, 0, 0"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.outbounds.workers}
                </label>
                <Input
                  dir="ltr"
                  type="number"
                  className="font-mono text-xs"
                  value={form.workers}
                  onChange={(e) => setForm((prev) => ({ ...prev, workers: e.target.value }))}
                />
              </div>
            </div>
          )}

          {form.protocol === 'vless' && (
            <div className="space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="sm:col-span-2">
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.address}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.address}
                    onChange={(e) => setForm((prev) => ({ ...prev, address: e.target.value }))}
                    placeholder="example.com"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.port}
                  </label>
                  <Input
                    dir="ltr"
                    type="number"
                    className="font-mono text-xs"
                    value={form.port}
                    onChange={(e) => setForm((prev) => ({ ...prev, port: e.target.value }))}
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.uuid}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.uuid}
                    onChange={(e) => setForm((prev) => ({ ...prev, uuid: e.target.value }))}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.flow}
                  </label>
                  <Select
                    value={form.flow}
                    onChange={(v) => setForm((prev) => ({ ...prev, flow: v }))}
                    options={FLOW_OPTIONS}
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.transport}
                  </label>
                  <Select
                    value={form.transport}
                    onChange={(v) => setForm((prev) => ({ ...prev, transport: v }))}
                    options={VLESS_TRANSPORTS}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.security}
                  </label>
                  <Select
                    value={form.security}
                    onChange={(v) => setForm((prev) => ({ ...prev, security: v }))}
                    options={VLESS_SECURITIES}
                  />
                </div>
              </div>

              {(form.transport === 'ws' ||
                form.transport === 'httpupgrade' ||
                form.transport === 'xhttp') && (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.outbounds.path}
                    </label>
                    <Input
                      dir="ltr"
                      className="font-mono text-xs"
                      value={form.path}
                      onChange={(e) => setForm((prev) => ({ ...prev, path: e.target.value }))}
                      placeholder="/"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.outbounds.host}
                    </label>
                    <Input
                      dir="ltr"
                      className="font-mono text-xs"
                      value={form.host}
                      onChange={(e) => setForm((prev) => ({ ...prev, host: e.target.value }))}
                    />
                  </div>
                  {form.transport === 'xhttp' && (
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">
                        {t.outbounds.xhttpMode}
                      </label>
                      <Input
                        dir="ltr"
                        className="font-mono text-xs"
                        value={form.mode}
                        onChange={(e) => setForm((prev) => ({ ...prev, mode: e.target.value }))}
                        placeholder="auto"
                      />
                    </div>
                  )}
                </div>
              )}

              {form.transport === 'grpc' && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.serviceName}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.serviceName}
                    onChange={(e) => setForm((prev) => ({ ...prev, serviceName: e.target.value }))}
                  />
                </div>
              )}

              {form.security !== 'none' && (
                <div className="mg-sharp grid grid-cols-1 gap-3 bg-inset p-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.outbounds.sni}
                    </label>
                    <Input
                      dir="ltr"
                      className="font-mono text-xs"
                      value={form.sni}
                      onChange={(e) => setForm((prev) => ({ ...prev, sni: e.target.value }))}
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.outbounds.fingerprint}
                    </label>
                    <Select
                      value={form.fingerprint}
                      onChange={(v) => setForm((prev) => ({ ...prev, fingerprint: v }))}
                      options={FINGERPRINT_OPTIONS}
                    />
                  </div>
                  {form.security === 'tls' && (
                    <>
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">
                          {t.outbounds.alpn}
                        </label>
                        <MultiSelect
                          values={form.alpn}
                          onChange={(vals) => setForm((prev) => ({ ...prev, alpn: vals }))}
                          options={ALPN_OPTIONS}
                        />
                      </div>
                      <div className="flex items-end pb-1">
                        <Switch
                          checked={form.allowInsecure}
                          onChange={(v) => setForm((prev) => ({ ...prev, allowInsecure: v }))}
                          label={t.outbounds.allowInsecure}
                        />
                      </div>
                    </>
                  )}
                  {form.security === 'reality' && (
                    <>
                      <div className="sm:col-span-2">
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">
                          {t.outbounds.realityPublicKey}
                        </label>
                        <Input
                          dir="ltr"
                          className="font-mono text-xs"
                          value={form.realityPublicKey}
                          onChange={(e) =>
                            setForm((prev) => ({ ...prev, realityPublicKey: e.target.value }))
                          }
                        />
                      </div>
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">
                          {t.outbounds.shortId}
                        </label>
                        <Input
                          dir="ltr"
                          className="font-mono text-xs"
                          value={form.shortId}
                          onChange={(e) => setForm((prev) => ({ ...prev, shortId: e.target.value }))}
                        />
                      </div>
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">
                          {t.outbounds.spiderX}
                        </label>
                        <Input
                          dir="ltr"
                          className="font-mono text-xs"
                          value={form.spiderX}
                          onChange={(e) => setForm((prev) => ({ ...prev, spiderX: e.target.value }))}
                        />
                      </div>
                    </>
                  )}
                </div>
              )}
            </div>
          )}

          {form.protocol === 'vmess' && (
            <div className="space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="sm:col-span-2">
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.address}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.address}
                    onChange={(e) => setForm((prev) => ({ ...prev, address: e.target.value }))}
                    placeholder="example.com"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.port}
                  </label>
                  <Input
                    dir="ltr"
                    type="number"
                    className="font-mono text-xs"
                    value={form.port}
                    onChange={(e) => setForm((prev) => ({ ...prev, port: e.target.value }))}
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="sm:col-span-2">
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.uuid}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.uuid}
                    onChange={(e) => setForm((prev) => ({ ...prev, uuid: e.target.value }))}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.alterId}
                  </label>
                  <Input
                    dir="ltr"
                    type="number"
                    className="font-mono text-xs"
                    value={form.alterId}
                    onChange={(e) => setForm((prev) => ({ ...prev, alterId: e.target.value }))}
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.security}
                  </label>
                  <Select
                    value={form.vmessSecurity}
                    onChange={(v) => setForm((prev) => ({ ...prev, vmessSecurity: v }))}
                    options={VMESS_SECURITIES}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.transport}
                  </label>
                  <Select
                    value={form.transport}
                    onChange={(v) => setForm((prev) => ({ ...prev, transport: v }))}
                    options={VMESS_TRANSPORTS}
                  />
                </div>
              </div>

              {(form.transport === 'ws' || form.transport === 'httpupgrade') && (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.outbounds.path}
                    </label>
                    <Input
                      dir="ltr"
                      className="font-mono text-xs"
                      value={form.path}
                      onChange={(e) => setForm((prev) => ({ ...prev, path: e.target.value }))}
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.outbounds.host}
                    </label>
                    <Input
                      dir="ltr"
                      className="font-mono text-xs"
                      value={form.host}
                      onChange={(e) => setForm((prev) => ({ ...prev, host: e.target.value }))}
                    />
                  </div>
                </div>
              )}

              {form.transport === 'grpc' && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.serviceName}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.serviceName}
                    onChange={(e) => setForm((prev) => ({ ...prev, serviceName: e.target.value }))}
                  />
                </div>
              )}

              <div className="mg-sharp space-y-3 bg-inset p-3">
                <Switch
                  checked={form.vmessTls}
                  onChange={(v) => setForm((prev) => ({ ...prev, vmessTls: v }))}
                  label={t.outbounds.enableTls}
                />
                {form.vmessTls && (
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">
                        {t.outbounds.sni}
                      </label>
                      <Input
                        dir="ltr"
                        className="font-mono text-xs"
                        value={form.sni}
                        onChange={(e) => setForm((prev) => ({ ...prev, sni: e.target.value }))}
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">
                        {t.outbounds.fingerprint}
                      </label>
                      <Select
                        value={form.fingerprint}
                        onChange={(v) => setForm((prev) => ({ ...prev, fingerprint: v }))}
                        options={FINGERPRINT_OPTIONS}
                      />
                    </div>
                    <div>
                      <label className="mb-1 block text-xs font-medium text-inkSecondary">
                        {t.outbounds.alpn}
                      </label>
                      <MultiSelect
                        values={form.alpn}
                        onChange={(vals) => setForm((prev) => ({ ...prev, alpn: vals }))}
                        options={ALPN_OPTIONS}
                      />
                    </div>
                    <div className="flex items-end pb-1">
                      <Switch
                        checked={form.allowInsecure}
                        onChange={(v) => setForm((prev) => ({ ...prev, allowInsecure: v }))}
                        label={t.outbounds.allowInsecure}
                      />
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}

          {form.protocol === 'freedom' && (
            <div className="mg-sharp space-y-3 bg-inset p-3.5">
              <p className="text-xs leading-relaxed text-inkMuted">{t.outbounds.freedomNote}</p>
              <div className="sm:w-72">
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.outbounds.domainStrategy}
                </label>
                <Select
                  value={form.domainStrategy}
                  onChange={(v) => setForm((prev) => ({ ...prev, domainStrategy: v }))}
                  options={DOMAIN_STRATEGIES}
                />
              </div>
            </div>
          )}

          {form.protocol === 'blackhole' && (
            <div className="mg-sharp border-bad/30 bg-bad/5 p-3.5">
              <p className="text-xs leading-relaxed text-inkMuted">{t.outbounds.blackholeNote}</p>
            </div>
          )}

          {(form.protocol === 'socks' || form.protocol === 'http') && (
            <div className="space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="sm:col-span-2">
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.address}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.address}
                    onChange={(e) => setForm((prev) => ({ ...prev, address: e.target.value }))}
                    placeholder="example.com"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.port}
                  </label>
                  <Input
                    dir="ltr"
                    type="number"
                    className="font-mono text-xs"
                    value={form.port}
                    onChange={(e) => setForm((prev) => ({ ...prev, port: e.target.value }))}
                  />
                </div>
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.username}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.username}
                    onChange={(e) => setForm((prev) => ({ ...prev, username: e.target.value }))}
                    autoComplete="off"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.password}
                  </label>
                  <Input
                    dir="ltr"
                    type="password"
                    className="font-mono text-xs"
                    value={form.password}
                    onChange={(e) => setForm((prev) => ({ ...prev, password: e.target.value }))}
                    placeholder={editing ? t.outbounds.secretKeepHint : undefined}
                    autoComplete="off"
                  />
                </div>
              </div>
              {form.protocol === 'socks' && (
                <Switch
                  checked={form.udp}
                  onChange={(v) => setForm((prev) => ({ ...prev, udp: v }))}
                  label={t.outbounds.enableUdp}
                />
              )}
            </div>
          )}

          {form.protocol === 'trojan' && (
            <div className="space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="sm:col-span-2">
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.address}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.address}
                    onChange={(e) => setForm((prev) => ({ ...prev, address: e.target.value }))}
                    placeholder="example.com"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.port}
                  </label>
                  <Input
                    dir="ltr"
                    type="number"
                    className="font-mono text-xs"
                    value={form.port}
                    onChange={(e) => setForm((prev) => ({ ...prev, port: e.target.value }))}
                  />
                </div>
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.password}
                  </label>
                  <Input
                    dir="ltr"
                    type="password"
                    className="font-mono text-xs"
                    value={form.password}
                    onChange={(e) => setForm((prev) => ({ ...prev, password: e.target.value }))}
                    placeholder={editing ? t.outbounds.secretKeepHint : undefined}
                    autoComplete="off"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.sni}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.sni}
                    onChange={(e) => setForm((prev) => ({ ...prev, sni: e.target.value }))}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.fingerprint}
                  </label>
                  <Select
                    value={form.fingerprint}
                    onChange={(v) => setForm((prev) => ({ ...prev, fingerprint: v }))}
                    options={FINGERPRINT_OPTIONS}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.alpn}
                  </label>
                  <MultiSelect
                    values={form.alpn}
                    onChange={(vals) => setForm((prev) => ({ ...prev, alpn: vals }))}
                    options={ALPN_OPTIONS}
                  />
                </div>
              </div>
              <Switch
                checked={form.allowInsecure}
                onChange={(v) => setForm((prev) => ({ ...prev, allowInsecure: v }))}
                label={t.outbounds.allowInsecure}
              />
            </div>
          )}

          {form.protocol === 'shadowsocks' && (
            <div className="space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="sm:col-span-2">
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.address}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={form.address}
                    onChange={(e) => setForm((prev) => ({ ...prev, address: e.target.value }))}
                    placeholder="example.com"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.port}
                  </label>
                  <Input
                    dir="ltr"
                    type="number"
                    className="font-mono text-xs"
                    value={form.port}
                    onChange={(e) => setForm((prev) => ({ ...prev, port: e.target.value }))}
                  />
                </div>
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.method}
                  </label>
                  <Select
                    value={form.method}
                    onChange={(v) => setForm((prev) => ({ ...prev, method: v }))}
                    options={SS_METHODS}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.password}
                  </label>
                  <Input
                    dir="ltr"
                    type="password"
                    className="font-mono text-xs"
                    value={form.password}
                    onChange={(e) => setForm((prev) => ({ ...prev, password: e.target.value }))}
                    placeholder={editing ? t.outbounds.secretKeepHint : undefined}
                    autoComplete="off"
                  />
                </div>
              </div>
              <Switch
                checked={form.udp}
                onChange={(v) => setForm((prev) => ({ ...prev, udp: v }))}
                label={t.outbounds.enableUdp}
              />
            </div>
          )}

          {form.protocol === 'tor' && (
            <div className="mg-sharp space-y-3 border-warn/30 bg-warn/5 p-3.5">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs font-semibold text-ink">Tor</span>
                <Badge tone="amber">{t.outbounds.torTcpOnly}</Badge>
              </div>
              <p className="text-xs leading-relaxed text-inkMuted">{t.outbounds.torNote}</p>
              <TorCountrySelect
                value={form.torExitCountry}
                onChange={(v) => setForm((prev) => ({ ...prev, torExitCountry: v }))}
              />
              <div className="sm:w-72">
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.outbounds.socksPort}
                </label>
                <Input
                  dir="ltr"
                  type="number"
                  className="font-mono text-xs"
                  value={form.socksPort}
                  onChange={(e) => setForm((prev) => ({ ...prev, socksPort: e.target.value }))}
                />
              </div>
            </div>
          )}
            </>
          )}
        </div>
      </Modal>
    </div>
  );
}
