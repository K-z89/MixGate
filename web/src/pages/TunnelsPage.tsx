import { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowRight,
  ArrowsClockwise,
  Broadcast,
  CaretDown,
  CaretUp,
  Check,
  CircleNotch,
  Clock,
  CloudArrowDown,
  Copy,
  DiceFive,
  Lightning,
  Network,
  PencilSimple,
  Plus,
  ShieldCheck,
  Stack,
  TerminalWindow,
  Trash,
  Warning,
  X,
} from '../components/icons';
import { api, localizedErrorMessage } from '../lib/api';
import { copyToClipboard } from '../lib/clipboard';
import { useI18n } from '../i18n/I18nContext';
import { cn, formatBytes } from '../lib/utils';
import type {
  EnrollTokenResponse,
  NodeServer,
  TunnelEngine,
  TunnelInboundLink,
  TunnelItem,
  TunnelMode,
  TunnelPreset,
  TunnelTestResponse,
} from '../types';
import { Badge, Button, Card, Input, Modal, UnitInput } from '../components/ui/Primitives';
import { useConfirm } from '../components/ui/ConfirmModal';
import { Tooltip } from '../components/ui/Tooltip';
import { Select, type SelectOption } from '../components/ui/Select';
import { Accordion, SegmentedControl, Switch, Tabs } from '../components/ui/Controls';

type TunnelsTab = 'tunnels' | 'relays' | 'engines';

const ENGINE_TRANSPORTS: Record<TunnelEngine, { value: TunnelMode; label: string; desc: string }[]> = {
  native: [
    { value: 'tcpmux', label: 'TCP-Mux (Recommended)', desc: 'Reverse TCP + SMUX multiplexing' },
    { value: 'tcp', label: 'TCP Pool', desc: 'Pre-warmed reverse TCP connection pool' },
    { value: 'stealth', label: 'Stealth TLS', desc: 'Encrypted TLS carrier, silent probe drop' },
    { value: 'ws', label: 'WebSocket', desc: 'HTTP WebSocket reverse pool' },
    { value: 'wsmux', label: 'WS-Mux', desc: 'WebSocket + SMUX multiplexing' },
    { value: 'wss', label: 'WSS (TLS)', desc: 'Secure WebSocket over TLS' },
    { value: 'wssmux', label: 'WSS-Mux (TLS)', desc: 'Secure WebSocket + SMUX multiplexing' },
    { value: 'udp', label: 'Raw UDP', desc: 'Minimal-overhead reverse UDP carrier' },
    { value: 'udp_kcp', label: 'KCP + FEC', desc: 'Reed-Solomon FEC over UDP for lossy links' },
    { value: 'udp_quic', label: 'QUIC (Encrypted)', desc: 'Self-tuning encrypted QUIC UDP carrier' },
    { value: 'icmp', label: 'ICMP (Root Linux)', desc: 'ICMP Echo tunnel when TCP/UDP filtered' },
    { value: 'direct', label: 'Direct Forward', desc: 'Stateless Iran to Kharej direct forward' },
  ],
  backhaul: [
    { value: 'tcpmux', label: 'TCP-Mux', desc: 'Backhaul SMUX v2 multiplexed TCP' },
    { value: 'tcp', label: 'TCP', desc: 'Backhaul raw pooled TCP' },
    { value: 'ws', label: 'WS', desc: 'Backhaul WebSocket transport' },
    { value: 'wsmux', label: 'WS-Mux', desc: 'Backhaul WebSocket + SMUX v2' },
    { value: 'wss', label: 'WSS', desc: 'Backhaul TLS WebSocket' },
    { value: 'wssmux', label: 'WSS-Mux', desc: 'Backhaul TLS WebSocket + SMUX v2' },
    { value: 'udp', label: 'UDP', desc: 'Backhaul UDP carrier' },
  ],
  rathole: [
    { value: 'noise', label: 'Noise (Curve25519)', desc: 'Encrypted Noise protocol with auto keypair' },
    { value: 'tcp', label: 'TCP', desc: 'High-speed Rust TCP reverse tunnel' },
    { value: 'tls', label: 'TLS', desc: 'TLS encrypted reverse tunnel' },
    { value: 'websocket', label: 'WebSocket', desc: 'WebSocket reverse transport' },
  ],
  gost: [
    { value: 'relay+mwss', label: 'Relay + MWSS', desc: 'Multiplexed Secure WebSocket relay' },
    { value: 'relay+tcp', label: 'Relay + TCP', desc: 'GOST v3 TCP reverse relay' },
    { value: 'relay+tls', label: 'Relay + TLS', desc: 'GOST v3 TLS reverse relay' },
    { value: 'relay+ws', label: 'Relay + WS', desc: 'GOST v3 WebSocket reverse relay' },
    { value: 'relay+wss', label: 'Relay + WSS', desc: 'GOST v3 Secure WebSocket relay' },
    { value: 'relay+kcp', label: 'Relay + KCP', desc: 'GOST v3 KCP UDP reverse relay' },
    { value: 'relay+quic', label: 'Relay + QUIC', desc: 'GOST v3 QUIC reverse relay' },
    { value: 'relay+grpc', label: 'Relay + gRPC', desc: 'GOST v3 gRPC reverse relay' },
    { value: 'relay+h2', label: 'Relay + HTTP/2', desc: 'GOST v3 HTTP/2 reverse relay' },
    { value: 'direct', label: 'Direct Forward', desc: 'GOST v3 direct TCP/UDP forwarder' },
  ],
  udp2raw: [
    { value: 'faketcp', label: 'FakeTCP (Gaming)', desc: 'WireGuard UDP inside fake TCP when UDP is blocked' },
  ],
};

function randomPort(): number {
  return Math.floor(Math.random() * 40000) + 12000;
}

function isUdpInboundProtocol(proto: string): boolean {
  return ['wireguard', 'amneziawg', 'hysteria2'].includes(proto);
}

function engineBadgeTone(engine: string): 'sky' | 'emerald' | 'amber' | 'indigo' {
  switch (engine) {
    case 'backhaul':
      return 'amber';
    case 'rathole':
      return 'emerald';
    case 'gost':
      return 'indigo';
    case 'udp2raw':
      return 'amber';
    default:
      return 'sky';
  }
}

function engineDisplayName(engine: string): string {
  switch (engine) {
    case 'backhaul':
      return 'Backhaul';
    case 'rathole':
      return 'Rathole';
    case 'gost':
      return 'GOST v3';
    case 'udp2raw':
      return 'udp2raw FakeTCP';
    default:
      return 'Native';
  }
}

interface TunnelLinkDraft {
  inbound_id: number;
  domain: string;
  listen_port: string;
  target_port: string;
}

function linkedInboundsOf(tun: TunnelItem): TunnelInboundLink[] {
  if (tun.inbounds && tun.inbounds.length > 0) {
    return tun.inbounds;
  }
  if (tun.inbound_id) {
    return [
      {
        inbound_id: tun.inbound_id,
        inbound_tag: tun.inbound_tag,
        inbound_protocol: tun.inbound_protocol,
        listen_port: tun.listen_port,
        target_port: tun.target_port,
      },
    ];
  }
  return [];
}

function requiredPortsForTunnel(tun: TunnelItem): string[] {
  const out: string[] = [];
  if (tun.engine === 'udp2raw') {
    if (tun.listen_port > 0) {
      out.push(`${tun.listen_port}/UDP (Iran Forward)`);
    }
    if (tun.transport_port > 0) {
      out.push(`${tun.transport_port}/TCP (Kharej FakeTCP)`);
    }
    return out;
  }
  const udpCarrier = ['udp', 'udp_kcp', 'udp_quic', 'relay+kcp', 'relay+quic'].includes(tun.mode);
  if (tun.transport_port > 0 && tun.mode !== 'direct' && tun.mode !== 'icmp') {
    out.push(`${tun.transport_port}/${udpCarrier ? 'UDP' : 'TCP'} (Carrier)`);
  }
  const carryTcp = tun.config?.carry_tcp ?? tun.protocol !== 'udp';
  const carryUdp = tun.config?.carry_udp ?? tun.protocol !== 'tcp';
  if (tun.listen_port > 0) {
    const label = carryTcp && carryUdp ? 'TCP+UDP' : carryUdp ? 'UDP' : 'TCP';
    out.push(`${tun.listen_port}/${label} (Forward)`);
  }
  return out;
}

export function TunnelsPage() {
  const confirm = useConfirm();
  const { t } = useI18n();
  const queryClient = useQueryClient();

  const [tab, setTab] = useState<TunnelsTab>('tunnels');
  const [engineFilter, setEngineFilter] = useState<string>('all');
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const [tunnelModalOpen, setTunnelModalOpen] = useState(false);
  const [editingTunnel, setEditingTunnel] = useState<TunnelItem | null>(null);
  const [tunName, setTunName] = useState('');
  const [tunEngine, setTunEngine] = useState<TunnelEngine>('native');
  const [tunMode, setTunMode] = useState<TunnelMode>('tcpmux');
  const [tunIranId, setTunIranId] = useState('');
  const [tunForeignId, setTunForeignId] = useState('');
  const [tunLinks, setTunLinks] = useState<TunnelLinkDraft[]>([]);
  const [tunInboundSearch, setTunInboundSearch] = useState('');
  const [tunPreset, setTunPreset] = useState<TunnelPreset>('balanced');
  const [tunCarryTcp, setTunCarryTcp] = useState(true);
  const [tunCarryUdp, setTunCarryUdp] = useState(false);
  const [tunListenPort, setTunListenPort] = useState('26704');
  const [tunTargetPort, setTunTargetPort] = useState('443');
  const [tunTransportPort, setTunTransportPort] = useState('0');
  const [tunLimitGB, setTunLimitGB] = useState('0');
  const [tunFallback, setTunFallback] = useState('');
  const [tunSni, setTunSni] = useState('');
  const [tunMtu, setTunMtu] = useState('1280');
  const [tunHeartbeat, setTunHeartbeat] = useState('20');
  const [tunMuxConns, setTunMuxConns] = useState('2');
  const [tunConnPool, setTunConnPool] = useState('4');
  const [tunChanSize, setTunChanSize] = useState('256');
  const [tunNoDelay, setTunNoDelay] = useState(true);
  const [tunWsPath, setTunWsPath] = useState('');
  const [tunAutoHost, setTunAutoHost] = useState(true);
  const [tunGamingStability, setTunGamingStability] = useState(false);
  const [tunGamingDupFactor, setTunGamingDupFactor] = useState('2');
  const [tunSendProxyProto, setTunSendProxyProto] = useState(false);
  const [tunProxyProtoVersion, setTunProxyProtoVersion] = useState('2');
  const [tunSyncInboundProxy, setTunSyncInboundProxy] = useState(true);
  const [tunError, setTunError] = useState('');

  const [testingId, setTestingId] = useState<number | null>(null);
  const [testResults, setTestResults] = useState<Record<number, TunnelTestResponse>>({});

  const [relayModalOpen, setRelayModalOpen] = useState(false);
  const [relayName, setRelayName] = useState('');
  const [enrollData, setEnrollData] = useState<EnrollTokenResponse | null>(null);
  const [remainingSec, setRemainingSec] = useState(0);
  const [enrollErr, setEnrollErr] = useState('');
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [expandedErrRelay, setExpandedErrRelay] = useState<number | null>(null);

  const [installingKey, setInstallingKey] = useState('');

  const nodesQuery = useQuery({
    queryKey: ['nodes'],
    queryFn: api.listNodes,
    refetchInterval: 10000,
  });

  const tunnelsQuery = useQuery({
    queryKey: ['tunnels'],
    queryFn: () => api.listTunnels(),
    refetchInterval: 10000,
  });

  const inboundsQuery = useQuery({
    queryKey: ['inbounds'],
    queryFn: () => api.listInbounds(),
    enabled: tunnelModalOpen,
  });

  const allNodes = nodesQuery.data?.nodes ?? [];
  const masterVersion = nodesQuery.data?.master_version ?? '';
  const vpnNodes = useMemo(
    () => allNodes.filter((n) => n.node_role !== 'mixel'),
    [allNodes],
  );
  const mixelRelays = useMemo(
    () => allNodes.filter((n) => n.node_role === 'mixel'),
    [allNodes],
  );
  const tunnels = tunnelsQuery.data?.tunnels ?? [];
  const filteredTunnels = useMemo(
    () =>
      engineFilter === 'all'
        ? tunnels
        : tunnels.filter((item) => (item.engine || 'native') === engineFilter),
    [tunnels, engineFilter],
  );

  useEffect(() => {
    if (!enrollData?.expires_at) {
      setRemainingSec(0);
      return;
    }
    const tick = () => {
      const diff = Math.max(0, Math.floor((new Date(enrollData.expires_at).getTime() - Date.now()) / 1000));
      setRemainingSec(diff);
    };
    tick();
    const timer = window.setInterval(tick, 1000);
    return () => window.clearInterval(timer);
  }, [enrollData]);

  const createRelayTokenMutation = useMutation({
    mutationFn: api.createEnrollToken,
    onSuccess: (res) => {
      setEnrollData(res);
      setEnrollErr('');
    },
    onError: (err) => setEnrollErr(localizedErrorMessage(err, t.operationFailed)),
  });

  const saveTunnelMutation = useMutation({
    mutationFn: async () => {
      const seenListenPorts = new Set<number>();
      for (const link of tunLinks) {
        const listenPort = Number(link.listen_port);
        const targetPort = Number(link.target_port);
        if (
          !Number.isInteger(listenPort) ||
          listenPort < 1 ||
          listenPort > 65535 ||
          !Number.isInteger(targetPort) ||
          targetPort < 1 ||
          targetPort > 65535
        ) {
          throw new Error(t.tunnels.linkPortInvalid);
        }
        if (seenListenPorts.has(listenPort)) {
          throw new Error(t.tunnels.duplicateLinkPort);
        }
        seenListenPorts.add(listenPort);
      }
      if (tunEngine === 'udp2raw') {
        for (const link of tunLinks) {
          const found = availableInbounds.find((i) => i.id === link.inbound_id);
          const stored = editingTunnel
            ? linkedInboundsOf(editingTunnel).find((l) => l.inbound_id === link.inbound_id)
            : undefined;
          const proto = found?.protocol || stored?.inbound_protocol || '';
          if (proto && !isUdpInboundProtocol(proto)) {
            throw new Error(t.tunnels.udp2rawTcpInboundError);
          }
        }
      }
      if (!tunName.trim()) {
        throw new Error(t.requiredField.replace('{field}', t.nodes.tunnelName));
      }
      if (!tunIranId || !tunForeignId) {
        throw new Error(t.requiredField.replace('{field}', t.node));
      }
      if (tunIranId === tunForeignId) {
        throw new Error(t.invalidValue);
      }
      const legacyPorts = tunLinks.length > 0 ? [] : [tunListenPort, tunTargetPort];
      for (const rawPort of [...legacyPorts, tunTransportPort]) {
        if (!rawPort.trim() || rawPort.trim() === '0') continue;
        const parsedPort = Number(rawPort);
        if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
          throw new Error(t.invalidPort);
        }
      }
      const numericFields: Array<[string, number, number]> = [
        [tunMtu, 68, 65535],
        [tunHeartbeat, 1, 3600],
        [tunMuxConns, 1, 1024],
        [tunConnPool, 1, 1024],
        [tunChanSize, 1, 100000],
      ];
      for (const [rawValue, minValue, maxValue] of numericFields) {
        if (!rawValue.trim()) continue;
        const parsedValue = Number(rawValue);
        if (!Number.isInteger(parsedValue) || parsedValue < minValue || parsedValue > maxValue) {
          throw new Error(t.invalidValue);
        }
      }
      const limitBytes = Math.max(0, Math.round((Number(tunLimitGB) || 0) * 1024 * 1024 * 1024));
      const payload = {
        name: tunName.trim(),
        iran_node_id: Number(tunIranId),
        foreign_node_id: Number(tunForeignId),
        inbound_id: tunLinks.length > 0 ? tunLinks[0].inbound_id : null,
        inbounds: tunLinks.map((link) => ({
          inbound_id: link.inbound_id,
          domain: link.domain.trim(),
          listen_port: Number(link.listen_port),
          target_port: Number(link.target_port),
        })),
        engine: tunEngine,
        mode: tunMode,
        carry_tcp: tunEngine === 'udp2raw' ? false : tunCarryTcp,
        carry_udp: tunEngine === 'udp2raw' ? true : tunCarryUdp,
        preset: tunPreset,
        listen_port: tunLinks.length > 0 ? Number(tunLinks[0].listen_port) || 0 : Number(tunListenPort) || 0,
        target_port: tunLinks.length > 0 ? Number(tunLinks[0].target_port) || 0 : Number(tunTargetPort) || 0,
        transport_port: Number(tunTransportPort) || 0,
        mtu: Number(tunMtu) || 1280,
        heartbeat_sec: Number(tunHeartbeat) || 20,
        mux_conns: Number(tunMuxConns) || 2,
        connection_pool: Number(tunConnPool) || 4,
        channel_size: Number(tunChanSize) || 256,
        nodelay: tunNoDelay,
        ws_path: tunWsPath.trim(),
        traffic_limit_bytes: limitBytes,
        fallback_mode: tunEngine === 'native' ? tunFallback : '',
        sni: tunSni.trim(),
        gaming_stability: tunGamingStability,
        gaming_dup_factor: tunGamingStability ? Number(tunGamingDupFactor) || 2 : 0,
        send_proxy_protocol: tunEngine === 'udp2raw' ? false : tunSendProxyProto,
        proxy_protocol_version: Number(tunProxyProtoVersion) === 1 ? 1 : 2,
        sync_inbound_proxy_protocol: tunEngine !== 'udp2raw' && tunSendProxyProto && tunSyncInboundProxy,
        auto_create_host: tunAutoHost,
      };
      if (editingTunnel) {
        return api.updateTunnel(editingTunnel.id, payload);
      }
      return api.createTunnel(payload);
    },
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['tunnels'] });
      queryClient.invalidateQueries({ queryKey: ['hosts'] });
      queryClient.invalidateQueries({ queryKey: ['inbounds'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
      setTunnelModalOpen(false);
      setTunError('');
      const syncValues = Object.values(res?.sync ?? {});
      const syncPending = syncValues.length === 0 || syncValues.some((v) => v !== 'sent');
      setFeedback({
        type: syncPending ? 'err' : 'ok',
        text: syncPending ? t.tunnels.tunnelSavedSyncPending : t.tunnels.tunnelSavedSynced,
      });
    },
    onError: (err) => setTunError(localizedErrorMessage(err, t.operationFailed)),
  });

  const toggleTunnelMutation = useMutation({
    mutationFn: api.toggleTunnel,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['tunnels'] });
      queryClient.invalidateQueries({ queryKey: ['hosts'] });
      queryClient.invalidateQueries({ queryKey: ['inbounds'] });
    },
  });

  const deleteTunnelMutation = useMutation({
    mutationFn: api.deleteTunnel,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['tunnels'] });
      queryClient.invalidateQueries({ queryKey: ['hosts'] });
      queryClient.invalidateQueries({ queryKey: ['inbounds'] });
    },
  });

  const deleteRelayMutation = useMutation({
    mutationFn: api.deleteNode,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['nodes'] });
      queryClient.invalidateQueries({ queryKey: ['tunnels'] });
    },
  });

  const updateRelayMutation = useMutation({
    mutationFn: (id: number) => api.updateNode(id, true),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['nodes'] });
      setFeedback({ type: 'ok', text: t.tunnels.relayUpdateSent });
    },
    onError: (err) => setFeedback({ type: 'err', text: localizedErrorMessage(err, t.operationFailed) }),
  });

  const restartRelayMutation = useMutation({
    mutationFn: ({ id, engine = 'tunnels' }: { id: number; engine?: string }) => api.restartNodeEngine(id, engine),
    onSuccess: () => {
      setFeedback({ type: 'ok', text: t.tunnels.relayRestartSent });
      queryClient.invalidateQueries({ queryKey: ['nodes'] });
    },
    onError: (err) => setFeedback({ type: 'err', text: localizedErrorMessage(err, t.operationFailed) }),
  });

  const openCreateTunnel = () => {
    setEditingTunnel(null);
    setTunName('');
    setTunEngine('native');
    setTunMode('tcpmux');
    setTunIranId(mixelRelays[0] ? String(mixelRelays[0].id) : '');
    setTunForeignId(vpnNodes[0] ? String(vpnNodes[0].id) : '');
    setTunLinks([]);
    setTunInboundSearch('');
    setTunPreset('balanced');
    setTunCarryTcp(true);
    setTunCarryUdp(false);
    setTunListenPort(String(randomPort()));
    setTunTargetPort('443');
    setTunTransportPort('0');
    setTunLimitGB('0');
    setTunFallback('');
    setTunSni('');
    setTunMtu('1280');
    setTunHeartbeat('20');
    setTunMuxConns('2');
    setTunConnPool('4');
    setTunChanSize('256');
    setTunNoDelay(true);
    setTunWsPath('');
    setTunAutoHost(true);
    setTunGamingStability(false);
    setTunGamingDupFactor('2');
    setTunSendProxyProto(false);
    setTunProxyProtoVersion('2');
    setTunSyncInboundProxy(true);
    setTunError('');
    setTunnelModalOpen(true);
  };

  const openEditTunnel = (tun: TunnelItem) => {
    setEditingTunnel(tun);
    setTunName(tun.name);
    const eng = (tun.engine || 'native') as TunnelEngine;
    setTunEngine(eng);
    setTunMode(tun.mode);
    setTunIranId(String(tun.iran_node_id));
    setTunForeignId(String(tun.foreign_node_id));
    setTunLinks(
      linkedInboundsOf(tun).map((link) => ({
        inbound_id: link.inbound_id,
        domain: link.domain || '',
        listen_port: String(link.listen_port || tun.listen_port || randomPort()),
        target_port: String(link.target_port || tun.target_port || 443),
      })),
    );
    setTunInboundSearch('');
    setTunPreset((tun.config?.preset as TunnelPreset) || 'balanced');
    setTunCarryTcp(tun.config?.carry_tcp ?? tun.protocol !== 'udp');
    setTunCarryUdp(tun.config?.carry_udp ?? tun.protocol !== 'tcp');
    setTunListenPort(String(tun.listen_port));
    setTunTargetPort(String(tun.target_port));
    setTunTransportPort(String(tun.transport_port || 0));
    setTunLimitGB(
      tun.traffic_limit_bytes && tun.traffic_limit_bytes > 0
        ? String(Math.round((tun.traffic_limit_bytes / (1024 * 1024 * 1024)) * 100) / 100)
        : '0',
    );
    setTunFallback(tun.config?.fallback_mode || '');
    setTunSni(tun.config?.sni || '');
    setTunMtu(String(tun.mtu || 1280));
    setTunHeartbeat(String(tun.config?.heartbeat_sec || tun.keepalive_sec || 20));
    setTunMuxConns(String(tun.config?.mux_conns || 2));
    setTunConnPool(String(tun.config?.connection_pool || 4));
    setTunChanSize(String(tun.config?.channel_size || 256));
    setTunNoDelay(tun.config?.nodelay ?? true);
    setTunWsPath(tun.config?.ws_path || '');
    setTunAutoHost(Boolean(tun.config?.auto_host_id));
    setTunGamingStability(Boolean(tun.config?.gaming_stability));
    setTunGamingDupFactor(tun.config?.gaming_dup_factor === 3 ? '3' : '2');
    setTunSendProxyProto(Boolean(tun.send_proxy_protocol));
    setTunProxyProtoVersion(tun.proxy_protocol_version === 1 ? '1' : '2');
    setTunSyncInboundProxy(true);
    setTunError('');
    setTunnelModalOpen(true);
  };

  const handleEngineChange = (nextEng: TunnelEngine) => {
    setTunEngine(nextEng);
    const modes = ENGINE_TRANSPORTS[nextEng];
    let nextMode = tunMode;
    if (modes.length > 0 && !modes.some((m) => m.value === tunMode)) {
      nextMode = modes[0].value;
      setTunMode(nextMode);
    }
    if (nextEng === 'udp2raw') {
      setTunCarryTcp(false);
      setTunCarryUdp(true);
      setTunMtu('1280');
      setTunSendProxyProto(false);
      setTunLinks((prev) =>
        prev.filter((link) => {
          const found = availableInbounds.find((i) => i.id === link.inbound_id);
          const stored = editingTunnel
            ? linkedInboundsOf(editingTunnel).find((l) => l.inbound_id === link.inbound_id)
            : undefined;
          const proto = found?.protocol || stored?.inbound_protocol || '';
          return !proto || isUdpInboundProtocol(proto);
        }),
      );
      if (tunLinks.length === 0 && tunTargetPort === '443') {
        setTunTargetPort('51820');
      }
    }
    if (nextEng !== 'udp2raw' && !(nextEng === 'native' && nextMode === 'udp')) {
      setTunGamingStability(false);
    }
  };

  const gamingEligible = tunEngine === 'udp2raw' || (tunEngine === 'native' && tunMode === 'udp');

  const handleTestTunnel = async (id: number) => {
    setTestingId(id);
    try {
      const res = await api.testTunnel(id);
      setTestResults((prev) => ({ ...prev, [id]: res }));
      queryClient.invalidateQueries({ queryKey: ['tunnels'] });
    } catch (err) {
      setTestResults((prev) => ({
        ...prev,
        [id]: {
          reachable: false,
          target_port_open: false,
          latency_ms: 0,
          jitter_ms: 0,
          packet_loss: 100,
          error: localizedErrorMessage(err, t.operationFailed),
        },
      }));
    } finally {
      setTestingId(null);
    }
  };

  const handleInstallEngine = async (nodeId: number, eng: 'backhaul' | 'rathole' | 'gost' | 'udp2raw') => {
    const key = `${nodeId}:${eng}`;
    setInstallingKey(key);
    setFeedback(null);
    try {
      const res = await api.installNodeEngine(nodeId, eng, 'latest');
      queryClient.invalidateQueries({ queryKey: ['nodes'] });
      setFeedback({
        type: 'ok',
        text: t.tunnels.engineInstalledOk
          .replace('{engine}', engineDisplayName(eng))
          .replace('{version}', res.version || '')
          .replace(/\s+/g, ' ')
          .trim(),
      });
    } catch (err) {
      setFeedback({
        type: 'err',
        text: localizedErrorMessage(err, `Failed to install ${eng}`),
      });
    } finally {
      setInstallingKey('');
    }
  };

  const availableInbounds = useMemo(() => {
    const list = inboundsQuery.data?.inbounds ?? [];
    if (!tunForeignId) return list;
    return list.filter((i) => String(i.node_id) === tunForeignId);
  }, [inboundsQuery.data, tunForeignId]);

  const iranOptions: SelectOption[] = mixelRelays.map((n) => ({
    value: String(n.id),
    label: `${n.name} (${n.host})`,
    description: n.status === 'online' ? t.online : t.offline,
  }));

  const foreignOptions: SelectOption[] = vpnNodes.map((n) => ({
    value: String(n.id),
    label: `${n.name} (${n.host})`,
    description: n.status === 'online' ? t.online : t.offline,
  }));

  const filteredAvailableInbounds = useMemo(() => {
    const query = tunInboundSearch.trim().toLowerCase();
    if (!query) return availableInbounds;
    return availableInbounds.filter(
      (i) =>
        i.tag.toLowerCase().includes(query) ||
        (i.remark || '').toLowerCase().includes(query) ||
        i.protocol.toLowerCase().includes(query) ||
        String(i.listen_port).includes(query),
    );
  }, [availableInbounds, tunInboundSearch]);

  const inboundLabel = (inboundId: number): string => {
    const found = availableInbounds.find((i) => i.id === inboundId);
    if (found) {
      return `${found.remark || found.tag} · ${found.protocol.toUpperCase()}`;
    }
    const stored = editingTunnel ? linkedInboundsOf(editingTunnel).find((l) => l.inbound_id === inboundId) : undefined;
    if (stored?.inbound_tag) {
      return stored.inbound_protocol
        ? `${stored.inbound_tag} · ${stored.inbound_protocol.toUpperCase()}`
        : stored.inbound_tag;
    }
    return `#${inboundId}`;
  };

  const toggleInboundLink = (inboundId: number) => {
    const existing = tunLinks.find((l) => l.inbound_id === inboundId);
    if (existing) {
      setTunLinks(tunLinks.filter((l) => l.inbound_id !== inboundId));
      return;
    }
    const found = availableInbounds.find((i) => i.id === inboundId);
    if (!found) return;
    const usedPorts = new Set(tunLinks.map((l) => Number(l.listen_port)));
    let listenPort = tunLinks.length === 0 ? Number(tunListenPort) || randomPort() : randomPort();
    while (usedPorts.has(listenPort)) {
      listenPort = randomPort();
    }
    setTunLinks([
      ...tunLinks,
      {
        inbound_id: inboundId,
        domain: '',
        listen_port: String(listenPort),
        target_port: String(found.listen_port),
      },
    ]);
    if (tunLinks.length === 0) {
      setTunTargetPort(String(found.listen_port));
    }
    if (isUdpInboundProtocol(found.protocol)) {
      setTunCarryUdp(true);
    } else if (tunEngine !== 'udp2raw') {
      setTunCarryTcp(true);
    }
    if (tunEngine !== 'udp2raw' && tunLinks.length === 0) {
      setTunCarryTcp(true);
      setTunCarryUdp(isUdpInboundProtocol(found.protocol));
    }
  };

  const updateInboundLink = (inboundId: number, patch: Partial<TunnelLinkDraft>) => {
    setTunLinks(tunLinks.map((l) => (l.inbound_id === inboundId ? { ...l, ...patch } : l)));
  };

  const transportOptions: SelectOption[] = ENGINE_TRANSPORTS[tunEngine].map((m) => ({
    value: m.value,
    label: m.label,
    description: m.desc,
  }));

  const fallbackOptions: SelectOption[] = [
    { value: '', label: t.tunnels.noAutoFallback },
    { value: 'tcpmux', label: 'TCP-Mux' },
    { value: 'tcp', label: 'TCP Pool' },
    { value: 'wssmux', label: 'WSS-Mux (TLS)' },
    { value: 'stealth', label: 'Stealth TLS' },
  ];

  const onlineRelaysCount = mixelRelays.filter((n) => n.status === 'online').length;
  const upTunnelsCount = tunnels.filter((tun) => tun.status === 'up').length;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Tabs value={tab} onChange={setTab} tabs={[
            { id: 'tunnels', label: `${t.tunnels.tabTunnels} (${upTunnelsCount}/${tunnels.length})` },
            { id: 'relays', label: `${t.tunnels.tabRelays} (${onlineRelaysCount}/${mixelRelays.length})` },
            { id: 'engines', label: t.tunnels.tabEngines },
          ]} />

        <div className="flex flex-wrap items-center gap-2">
          {tab === 'tunnels' && (
            <Button onClick={openCreateTunnel}>
              <Plus size={16} />
              {t.tunnels.newTunnel}
            </Button>
          )}
          {tab === 'relays' && (
            <Button
              onClick={() => {
                setRelayName('');
                setEnrollData(null);
                setEnrollErr('');
                setRelayModalOpen(true);
              }}
            >
              <Plus size={16} />
              {t.tunnels.addIranRelay}
            </Button>
          )}
        </div>
      </div>

      {feedback && (
        <div
          className={cn(
            'mg-sharp flex items-center justify-between px-4 py-2.5 text-xs font-medium',
            feedback.type === 'ok'
              ? 'border-ok/35 bg-ok/10 text-ok'
              : 'border-bad/35 bg-bad/10 text-bad',
          )}
        >
          <span>{feedback.text}</span>
          <button type="button" onClick={() => setFeedback(null)} className="opacity-70 hover:opacity-100">
            <X size={14} />
          </button>
        </div>
      )}

      {tab === 'tunnels' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            {(['all', 'native', 'backhaul', 'rathole', 'gost', 'udp2raw'] as const).map((eng) => (
              <button
                key={eng}
                type="button"
                onClick={() => setEngineFilter(eng)}
                className={cn(
                  'mg-sharp px-3 py-1 text-xs font-medium transition-colors duration-150',
                  engineFilter === eng
                    ? 'border-accent bg-accent text-accentFg'
                    : 'bg-subtle text-inkSecondary hover:border-hairlineHover hover:text-ink',
                )}
              >
                {eng === 'all' ? t.tunnels.allEngines : engineDisplayName(eng)}
              </button>
            ))}
          </div>

          {filteredTunnels.length === 0 ? (
            <Card className="p-10 text-center">
              <div className="mg-sharp mx-auto mb-3 flex h-12 w-12 items-center justify-center bg-accent/12 text-accent">
                <Network size={22} />
              </div>
              <div className="text-sm font-semibold text-ink">
                {tunnelsQuery.isLoading ? t.loading : tunnelsQuery.isError ? t.loadFailed : t.tunnels.noTunnelsTitle}
              </div>
              <p className="mx-auto mt-1 max-w-md text-xs text-inkMuted">
                {t.tunnels.noTunnelsDesc}
              </p>
              <div className="mt-4">
                <Button onClick={openCreateTunnel}>
                  <Plus size={16} />
                  {t.tunnels.createFirstTunnel}
                </Button>
              </div>
            </Card>
          ) : (
            <div className="space-y-3">
              {filteredTunnels.map((tun) => {
                const eng = tun.engine || 'native';
                const statusTone =
                  tun.status === 'up'
                    ? 'emerald'
                    : tun.status === 'degraded'
                      ? 'amber'
                      : tun.status === 'down'
                        ? 'rose'
                        : 'neutral';
                const reqPorts = testResults[tun.id]?.required_ports ?? requiredPortsForTunnel(tun);
                const rawLiveTest = testResults[tun.id];
                const storedErrors = [tun.iran_error, tun.foreign_error, tun.last_error].filter(Boolean);
                const liveTest =
                  rawLiveTest &&
                  !rawLiveTest.reachable &&
                  storedErrors.some(
                    (stored) =>
                      stored === rawLiveTest.error ||
                      stored === rawLiveTest.detail ||
                      (rawLiveTest.detail || '').startsWith(stored as string),
                  )
                    ? undefined
                    : rawLiveTest;
                const totalBytes = (tun.rx_bytes || 0) + (tun.tx_bytes || 0);
                const limitBytes = tun.traffic_limit_bytes || 0;
                const limitPct = limitBytes > 0 ? Math.min(100, Math.round((totalBytes / limitBytes) * 100)) : 0;
                const hasProxyProto = Boolean(
                  tun.send_proxy_protocol || (tun.config as { send_proxy_protocol?: boolean } | undefined)?.send_proxy_protocol,
                );
                const hasActualFailure =
                  tun.enabled &&
                  (tun.status === 'down' || tun.status === 'degraded') &&
                  Boolean(tun.iran_error || tun.foreign_error || tun.last_error);

                return (
                  <Card key={tun.id} className="p-4 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex min-w-0 flex-wrap items-center gap-2">
                        <span className="truncate text-sm font-semibold text-ink">{tun.name}</span>
                        <Badge tone={statusTone} dot>
                          {tun.status.toUpperCase()}
                        </Badge>
                        {reqPorts.map((p) => (
                          <Tooltip key={p} content={t.tunnels.iranFirewallPort}>
                            <span
                              dir="ltr"
                              className="mg-sharp bg-subtle px-1.5 py-0.5 font-mono text-[10px] text-inkMuted"
                            >
                              {p}
                            </span>
                          </Tooltip>
                        ))}
                      </div>

                      <div className="flex items-center gap-1.5">
                        <Button
                          size="sm"
                          variant="secondary"
                          disabled={testingId === tun.id}
                          onClick={() => handleTestTunnel(tun.id)}
                        >
                          {testingId === tun.id ? (
                            <CircleNotch size={14} className="animate-spin" />
                          ) : (
                            <Lightning size={14} />
                          )}
                          {t.nodes.testLink}
                        </Button>
                        <Switch
                          checked={tun.enabled}
                          onChange={() => toggleTunnelMutation.mutate(tun.id)}
                        />
                        <Tooltip content={t.edit}>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-8 w-8 p-0"
                            aria-label={t.edit}
                            onClick={() => openEditTunnel(tun)}
                          >
                            <PencilSimple size={15} />
                          </Button>
                        </Tooltip>
                        <Tooltip content={t.delete}>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-8 w-8 p-0 hover:bg-bad/10 hover:text-bad"
                            aria-label={t.delete}
                            onClick={async () => {
                              if (await confirm(t.confirmDelete)) {
                                deleteTunnelMutation.mutate(tun.id);
                              }
                            }}
                          >
                            <Trash size={15} />
                          </Button>
                        </Tooltip>
                      </div>
                    </div>

                    <div
                      dir="ltr"
                      className="mg-sharp grid gap-2 bg-inset p-3 text-xs lg:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)] lg:items-center"
                    >
                      <div className="min-w-0">
                        <div className="text-[10px] font-medium uppercase tracking-wider text-inkMuted">
                          {t.nodes.iranEntry} · {tun.iran_node_name || 'mixel'}
                        </div>
                        <div className="mt-0.5 truncate font-mono font-semibold text-ink">
                          {tun.iran_node_host || tun.iran_node_name}:{tun.listen_port}
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5 border-y border-hairline py-2 lg:border-y-0 lg:px-3 lg:py-0">
                        <ArrowRight size={14} className="hidden text-inkMuted lg:inline" />
                        <Badge tone={engineBadgeTone(eng)}>{engineDisplayName(eng)}</Badge>
                        <Badge tone="neutral" className="font-mono">
                          {tun.mode.toUpperCase()}
                        </Badge>
                        {tun.config?.gaming_stability && (
                          <Badge tone="amber" className="font-mono">
                            GAMING x{tun.config.gaming_dup_factor === 3 ? 3 : 2}
                          </Badge>
                        )}
                        {hasProxyProto && (
                          <Badge tone="emerald" className="font-mono">
                            PROXY v{tun.proxy_protocol_version || 2}
                          </Badge>
                        )}
                        <Badge tone="neutral" className="font-mono">
                          {tun.latency_ms > 0 ? `${tun.latency_ms.toFixed(1)} ms` : '— ms'}
                        </Badge>
                        <Badge tone="neutral" className="font-mono">
                          {formatBytes(totalBytes)}
                        </Badge>
                        <ArrowRight size={14} className="hidden text-inkMuted lg:inline" />
                      </div>

                      <div className="min-w-0 lg:text-end">
                        <div className="text-[10px] font-medium uppercase tracking-wider text-inkMuted">
                          {t.nodes.kharejExit} · {tun.foreign_node_name || 'node_mix'}
                        </div>
                        <div className="mt-0.5 truncate font-mono font-semibold text-ink">
                          {tun.foreign_node_host || tun.foreign_node_name}:{tun.target_port}
                        </div>
                      </div>
                    </div>

                    {linkedInboundsOf(tun).length > 0 && (
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-[11px] font-medium text-inkMuted">
                          {t.tunnels.linkedInboundsCount.replace(
                            '{count}',
                            String(linkedInboundsOf(tun).length),
                          )}
                        </span>
                        {linkedInboundsOf(tun).map((link) => (
                          <span
                            key={link.inbound_id}
                            dir="ltr"
                            className="mg-sharp inline-flex max-w-full items-center gap-1.5 bg-subtle px-2 py-1 font-mono text-[11px] text-inkSecondary"
                          >
                            <span className="truncate font-semibold text-ink">
                              {link.inbound_tag || `#${link.inbound_id}`}
                            </span>
                            {link.inbound_protocol && (
                              <span className="shrink-0 text-inkMuted">
                                {link.inbound_protocol.toUpperCase()}
                              </span>
                            )}
                            <span className="truncate">
                              {link.domain || tun.iran_node_host || tun.iran_node_name || ''}
                              {link.listen_port ? `:${link.listen_port}` : ''}
                            </span>
                            {link.target_port ? (
                              <span className="shrink-0 text-inkMuted">-&gt; :{link.target_port}</span>
                            ) : null}
                          </span>
                        ))}
                      </div>
                    )}

                    {limitBytes > 0 && (
                      <div>
                        <div className="mb-1 flex justify-between text-[11px] text-inkMuted">
                          <span>{t.tunnels.trafficCap}</span>
                          <span dir="ltr" className="font-mono">
                            {formatBytes(totalBytes)} / {formatBytes(limitBytes)} ({limitPct}%)
                          </span>
                        </div>
                        <div className="h-[3px] overflow-hidden rounded-full bg-hairline">
                          <div
                            className={cn(
                              'h-full rounded-full transition-all',
                              limitPct >= 90 ? 'bg-bad' : 'bg-accent',
                            )}
                            style={{ width: `${limitPct}%` }}
                          />
                        </div>
                      </div>
                    )}

                    {hasActualFailure && (
                      <div className="mg-sharp space-y-1 border-bad/35 bg-bad/10 px-3 py-2 text-[11px] text-bad">
                        {tun.iran_error && (
                          <div dir="ltr" className="font-mono">
                            Iran (mixel): {tun.iran_error}
                          </div>
                        )}
                        {tun.foreign_error && (
                          <div dir="ltr" className="font-mono">
                            Kharej (node_mix): {tun.foreign_error}
                          </div>
                        )}
                        {!tun.iran_error && !tun.foreign_error && tun.last_error && (
                          <div dir="ltr" className="font-mono">
                            {tun.last_error}
                          </div>
                        )}
                      </div>
                    )}

                    {liveTest && (
                      <div
                        className={cn(
                          'mg-sharp px-3 py-2 text-xs',
                          liveTest.reachable && liveTest.target_port_open
                            ? 'border-ok/35 bg-ok/10 text-ok'
                            : 'border-bad/35 bg-bad/10 text-bad',
                        )}
                      >
                        {liveTest.detail || liveTest.error}
                      </div>
                    )}
                  </Card>
                );
              })}
            </div>
          )}
        </div>
      )}

      {tab === 'relays' && (
        <div className="space-y-4">
          {mixelRelays.length === 0 ? (
            <Card className="p-10 text-center">
              <div className="mg-sharp mx-auto mb-3 flex h-12 w-12 items-center justify-center bg-accent/12 text-accent">
                <Broadcast size={22} />
              </div>
              <div className="text-sm font-semibold text-ink">
                {nodesQuery.isLoading ? t.loading : nodesQuery.isError ? t.loadFailed : t.tunnels.noRelaysTitle}
              </div>
              <p className="mx-auto mt-1 max-w-md text-xs text-inkMuted">
                {t.tunnels.noRelaysDesc}
              </p>
              <div className="mt-4">
                <Button
                  onClick={() => {
                    setRelayName('');
                    setEnrollData(null);
                    setEnrollErr('');
                    setRelayModalOpen(true);
                  }}
                >
                  <Plus size={16} />
                  {t.tunnels.addIranRelay}
                </Button>
              </div>
            </Card>
          ) : (
            <div className="grid gap-4 md:grid-cols-2">
              {mixelRelays.map((relay: NodeServer) => {
                const isOnline = relay.status === 'online';
                const outdated =
                  Boolean(masterVersion) &&
                  Boolean(relay.agent_version) &&
                  relay.agent_version !== masterVersion;
                const showErrs = expandedErrRelay === relay.id;

                return (
                  <Card key={relay.id} className="p-5 space-y-4">
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="truncate text-[15px] font-semibold text-ink">{relay.name}</span>
                          <Badge tone={isOnline ? 'emerald' : 'rose'} dot>
                            {isOnline ? t.online : t.offline}
                          </Badge>
                          <Badge tone="sky">mixel</Badge>
                          {relay.agent_version && (
                            <Badge tone={outdated ? 'amber' : 'neutral'}>{relay.agent_version}</Badge>
                          )}
                        </div>
                        <div dir="ltr" className="mt-1 font-mono text-xs text-inkMuted">
                          {relay.host}
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5">
                        <Button
                          size="sm"
                          variant={outdated ? 'primary' : 'secondary'}
                          onClick={() => updateRelayMutation.mutate(relay.id)}
                          disabled={!isOnline || updateRelayMutation.isPending}
                        >
                          <CloudArrowDown size={14} />
                          {t.update}
                        </Button>
                        <Tooltip content={t.tunnels.restartTunnelEngines}>
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => restartRelayMutation.mutate({ id: relay.id, engine: 'tunnels' })}
                            disabled={!isOnline || restartRelayMutation.isPending}
                          >
                            <ArrowsClockwise size={14} />
                            {t.restart}
                          </Button>
                        </Tooltip>
                        <Tooltip content={t.info.restartAgent}>
                          <Button
                            size="sm"
                            variant="ghost"
                            onClick={async () => {
                              if (await confirm(t.info.restartAgentConfirm)) {
                                restartRelayMutation.mutate({ id: relay.id, engine: 'agent' });
                              }
                            }}
                            disabled={!isOnline || restartRelayMutation.isPending}
                          >
                            {t.info.restartAgent}
                          </Button>
                        </Tooltip>
                        <Button
                          size="sm"
                          variant="ghost"
                          className="h-8 w-8 p-0 hover:bg-bad/10 hover:text-bad"
                          onClick={async () => {
                            if (await confirm(t.confirmDelete)) {
                              deleteRelayMutation.mutate(relay.id);
                            }
                          }}
                        >
                          <Trash size={15} />
                        </Button>
                      </div>
                    </div>

                    <div className="grid grid-cols-3 gap-2.5">
                      <div className="mg-sharp bg-inset px-3 py-2">
                        <div className="text-[10px] text-inkMuted">{t.info.cpu}</div>
                        <div dir="ltr" className="font-mono text-xs font-semibold text-ink tabular-nums">
                          {Math.round(relay.cpu_usage)}%
                        </div>
                      </div>
                      <div className="mg-sharp bg-inset px-3 py-2">
                        <div className="text-[10px] text-inkMuted">{t.info.ram}</div>
                        <div dir="ltr" className="font-mono text-xs font-semibold text-ink tabular-nums">
                          {Math.round(relay.ram_usage)}%
                        </div>
                      </div>
                      <div className="mg-sharp bg-inset px-3 py-2">
                        <div className="text-[10px] text-inkMuted">{t.tunnels.activeTunnelsShort}</div>
                        <div dir="ltr" className="font-mono text-xs font-semibold text-ink tabular-nums">
                          {relay.active_tunnels}
                        </div>
                      </div>
                    </div>

                    {relay.error_logs && relay.error_logs.length > 0 && (
                      <div>
                        <button
                          type="button"
                          onClick={() => setExpandedErrRelay(showErrs ? null : relay.id)}
                          className="inline-flex items-center gap-1.5 text-xs font-medium text-warn"
                        >
                          <Warning size={14} />
                          <span>
                            {t.info.errorLogs} ({relay.error_logs.length})
                          </span>
                          {showErrs ? <CaretUp size={13} /> : <CaretDown size={13} />}
                        </button>
                        {showErrs && (
                          <div dir="ltr" className="mg-sharp mt-2 max-h-36 overflow-y-auto bg-inset p-2.5 font-mono text-[11px] text-inkSecondary">
                            {relay.error_logs.map((line, i) => (
                              <div key={i}>{line}</div>
                            ))}
                          </div>
                        )}
                      </div>
                    )}
                  </Card>
                );
              })}
            </div>
          )}
        </div>
      )}

      {tab === 'engines' && (
        <div className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
            {[
              {
                key: 'native',
                name: 'MixGate Native',
                tone: 'sky' as const,
                desc: t.tunnels.nativeDesc,
              },
              {
                key: 'backhaul',
                name: 'Backhaul',
                tone: 'amber' as const,
                desc: t.tunnels.backhaulDesc,
              },
              {
                key: 'rathole',
                name: 'Rathole',
                tone: 'emerald' as const,
                desc: t.tunnels.ratholeDesc,
              },
              {
                key: 'gost',
                name: 'GOST v3',
                tone: 'indigo' as const,
                desc: t.tunnels.gostDesc,
              },
              {
                key: 'udp2raw',
                name: 'udp2raw FakeTCP',
                tone: 'amber' as const,
                desc: t.tunnels.udp2rawDesc,
              },
            ].map((item) => (
              <Card key={item.key} className="p-4 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-sm font-semibold text-ink">{item.name}</span>
                  <Badge tone={item.tone}>
                    {item.key === 'native' ? t.tunnels.builtInBadge : t.tunnels.officialBadge}
                  </Badge>
                </div>
                <p className="text-xs leading-relaxed text-inkMuted">{item.desc}</p>
              </Card>
            ))}
          </div>

          <div className="mg-sharp overflow-hidden">
            <div className="flex items-center justify-between border-b border-[var(--border-sharp)] bg-subtle/50 px-5 py-3.5">
              <div className="flex items-center gap-2 text-sm font-semibold text-ink">
                <Stack size={16} className="text-accent" />
                {t.tunnels.engineMatrixTitle}
              </div>
              <Badge tone="neutral">
                {allNodes.length} {t.tunnels.serversCount}
              </Badge>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-start text-xs">
                <thead className="border-b border-[var(--border-sharp)] bg-subtle/40 text-inkMuted">
                  <tr>
                    <th className="px-5 py-3 text-start font-medium">{t.tunnels.colServer}</th>
                    <th className="px-4 py-3 text-start font-medium">Native</th>
                    <th className="px-4 py-3 text-start font-medium">Backhaul</th>
                    <th className="px-4 py-3 text-start font-medium">Rathole</th>
                    <th className="px-4 py-3 text-start font-medium">GOST v3</th>
                    <th className="px-4 py-3 text-start font-medium">udp2raw</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-hairline)]">
                  {allNodes.map((n) => {
                    const engines = n.engine_status?.tunnel_engines ?? {};
                    const isOnline = n.status === 'online';
                    return (
                      <tr key={n.id} className="transition-colors hover:bg-subtle/60">
                        <td className="px-5 py-3.5">
                          <div className="flex items-center gap-2">
                            <span
                              className={cn(
                                'h-2 w-2 rounded-full',
                                isOnline ? 'bg-ok' : 'bg-bad',
                              )}
                            />
                            <span className="font-semibold text-ink">{n.name}</span>
                            <Badge tone={n.node_role === 'mixel' ? 'sky' : 'neutral'}>
                              {n.node_role === 'mixel' ? t.info.roleIranRelay : t.info.roleNodeServer}
                            </Badge>
                          </div>
                          <div dir="ltr" className="mt-0.5 ps-4 font-mono text-[11px] text-inkMuted">
                            {n.host}
                          </div>
                        </td>
                        <td className="px-4 py-3.5">
                          <Badge tone="emerald">
                            <Check size={12} />
                            {engines.native?.version || n.agent_version || 'v0.4.0'}
                          </Badge>
                        </td>
                        {(['backhaul', 'rathole', 'gost', 'udp2raw'] as const).map((eng) => {
                          const info = engines[eng];
                          const busy = installingKey === `${n.id}:${eng}`;
                          return (
                            <td key={eng} className="px-4 py-3.5">
                              <div className="flex items-center gap-2">
                                {info?.installed ? (
                                  <Badge tone="emerald">{info.version || t.tunnels.installed}</Badge>
                                ) : (
                                  <Badge tone="neutral">{t.tunnels.notInstalled}</Badge>
                                )}
                                <Button
                                  size="sm"
                                  variant="secondary"
                                  disabled={!isOnline || busy}
                                  onClick={() => handleInstallEngine(n.id, eng)}
                                >
                                  {busy ? (
                                    <CircleNotch size={12} className="animate-spin" />
                                  ) : (
                                    <CloudArrowDown size={13} />
                                  )}
                                  {info?.installed ? t.update : t.install}
                                </Button>
                              </div>
                            </td>
                          );
                        })}
                      </tr>
                    );
                  })}
                  {allNodes.length === 0 && (
                    <tr>
                      <td colSpan={6} className="px-5 py-8 text-center text-inkMuted">
                        {t.noData}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      <Modal
        open={tunnelModalOpen}
        onClose={() => setTunnelModalOpen(false)}
        title={editingTunnel ? t.tunnels.editTunnel : t.tunnels.createTunnel}
        size="lg"
        footer={
          <>
            <Button variant="secondary" onClick={() => setTunnelModalOpen(false)}>
              {t.cancel}
            </Button>
            <Button
              disabled={saveTunnelMutation.isPending || !tunName.trim() || !tunIranId || !tunForeignId}
              onClick={() => saveTunnelMutation.mutate()}
            >
              {saveTunnelMutation.isPending && <CircleNotch size={14} className="animate-spin" />}
              {editingTunnel ? t.saveChanges : t.create}
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <div>
            <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
              {t.tunnels.selectEngine}
            </label>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
              {(['native', 'backhaul', 'rathole', 'gost', 'udp2raw'] as TunnelEngine[]).map((eng) => (
                <button
                  key={eng}
                  type="button"
                  onClick={() => handleEngineChange(eng)}
                  className={cn(
                    'mg-sharp px-3 py-2.5 text-start transition-colors duration-150',
                    tunEngine === eng
                      ? 'border-accent bg-accent/12 text-ink'
                      : 'bg-subtle text-inkSecondary hover:border-hairlineHover hover:text-ink',
                  )}
                >
                  <div className="text-xs font-semibold">{engineDisplayName(eng)}</div>
                  <div className="mt-0.5 text-[10px] opacity-75">
                    {eng === 'native'
                      ? 'Pure-Go'
                      : eng === 'backhaul'
                        ? 'SMUX v2'
                        : eng === 'rathole'
                          ? 'Rust Noise'
                          : eng === 'udp2raw'
                            ? 'FakeTCP Gaming'
                            : 'Relay v3'}
                  </div>
                </button>
              ))}
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.nodes.tunnelName}
              </label>
              <Input
                value={tunName}
                onChange={(e) => setTunName(e.target.value)}
                placeholder="tehran-to-frankfurt"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.tunnels.transport}
              </label>
              <Select
                value={tunMode}
                onChange={(v) => {
                  setTunMode(v as TunnelMode);
                  if (tunEngine !== 'udp2raw' && !(tunEngine === 'native' && v === 'udp')) {
                    setTunGamingStability(false);
                  }
                }}
                options={transportOptions}
              />
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.tunnels.iranRelayLabel}
              </label>
              <Select
                value={tunIranId}
                onChange={setTunIranId}
                options={iranOptions}
                placeholder={t.tunnels.selectIranRelay}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.tunnels.kharejNodeLabel}
              </label>
              <Select
                value={tunForeignId}
                onChange={(v) => {
                  setTunForeignId(v);
                  setTunLinks([]);
                  setTunInboundSearch('');
                }}
                options={foreignOptions}
                placeholder={t.tunnels.selectForeignNode}
              />
            </div>
          </div>

          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="block text-xs font-medium text-inkSecondary">
                {t.tunnels.linkedInboundOpt}
              </label>
              {tunLinks.length > 0 && (
                <Badge tone="sky">
                  {t.tunnels.linkedInboundsCount.replace('{count}', String(tunLinks.length))}
                </Badge>
              )}
            </div>
            <p className="text-[11px] leading-relaxed text-inkMuted">{t.tunnels.linkedInboundsHint}</p>
            {availableInbounds.length > 8 && (
              <Input
                value={tunInboundSearch}
                onChange={(e) => setTunInboundSearch(e.target.value)}
                placeholder={t.tunnels.searchInbounds}
              />
            )}
            <div className="mg-sharp max-h-44 space-y-1 overflow-y-auto bg-inset p-1.5">
              {availableInbounds.length === 0 && (
                <div className="px-2 py-3 text-center text-xs text-inkMuted">
                  {inboundsQuery.isLoading ? t.loading : t.tunnels.noInboundsOnNode}
                </div>
              )}
              {availableInbounds.length > 0 && filteredAvailableInbounds.length === 0 && (
                <div className="px-2 py-3 text-center text-xs text-inkMuted">
                  {t.tunnels.noInboundSearchMatch}
                </div>
              )}
              {filteredAvailableInbounds.map((inb) => {
                const active = tunLinks.some((l) => l.inbound_id === inb.id);
                const udpOnlyBlocked = tunEngine === 'udp2raw' && !isUdpInboundProtocol(inb.protocol);
                return (
                  <button
                    key={inb.id}
                    type="button"
                    aria-pressed={active}
                    disabled={udpOnlyBlocked && !active}
                    title={udpOnlyBlocked ? t.tunnels.udp2rawUdpOnlyInbound : undefined}
                    onClick={() => toggleInboundLink(inb.id)}
                    className={cn(
                      'flex w-full items-center gap-2 rounded-[4px] border px-2.5 py-1.5 text-start text-xs transition-colors',
                      active
                        ? 'border-accent/45 bg-accent/12 text-ink'
                        : 'border-transparent text-inkSecondary hover:border-hairlineHover hover:text-ink',
                    )}
                  >
                    <span
                      className={cn(
                        'flex h-4 w-4 shrink-0 items-center justify-center rounded-[3px] border',
                        active
                          ? 'border-accent bg-accent text-accentFg'
                          : 'border-[var(--border-sharp)] bg-surface text-transparent',
                      )}
                    >
                      <Check size={11} />
                    </span>
                    <span className="min-w-0 flex-1 truncate font-medium">{inb.remark || inb.tag}</span>
                    {udpOnlyBlocked && (
                      <span className="shrink-0 text-[10px] font-medium text-warn">
                        {t.tunnels.udp2rawUdpOnlyInbound}
                      </span>
                    )}
                    <span dir="ltr" className="shrink-0 font-mono text-[11px] text-inkMuted">
                      {inb.protocol.toUpperCase()} :{inb.listen_port}
                    </span>
                  </button>
                );
              })}
            </div>
            {tunLinks.map((link) => (
              <div key={link.inbound_id} className="mg-sharp space-y-2 bg-inset p-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="min-w-0 truncate text-xs font-semibold text-ink">
                    {inboundLabel(link.inbound_id)}
                  </span>
                  <Tooltip content={t.tunnels.removeLink}>
                    <Button
                      size="sm"
                      variant="ghost"
                      type="button"
                      className="h-7 w-7 shrink-0 p-0 hover:bg-bad/10 hover:text-bad"
                      aria-label={t.tunnels.removeLink}
                      onClick={() => toggleInboundLink(link.inbound_id)}
                    >
                      <X size={14} />
                    </Button>
                  </Tooltip>
                </div>
                <div className="grid gap-2 sm:grid-cols-3">
                  <div className="sm:col-span-1">
                    <label className="mb-1 block text-[11px] text-inkMuted">{t.tunnels.linkDomain}</label>
                    <Input
                      dir="ltr"
                      className="font-mono"
                      value={link.domain}
                      onChange={(e) => updateInboundLink(link.inbound_id, { domain: e.target.value })}
                      placeholder={t.tunnels.linkDomainPlaceholder}
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-[11px] text-inkMuted">{t.tunnels.linkListenPort}</label>
                    <div className="flex gap-1.5">
                      <Input
                        type="number"
                        dir="ltr"
                        value={link.listen_port}
                        onChange={(e) => updateInboundLink(link.inbound_id, { listen_port: e.target.value })}
                      />
                      <Button
                        size="sm"
                        variant="secondary"
                        type="button"
                        onClick={() =>
                          updateInboundLink(link.inbound_id, { listen_port: String(randomPort()) })
                        }
                      >
                        <DiceFive size={15} />
                      </Button>
                    </div>
                  </div>
                  <div>
                    <label className="mb-1 block text-[11px] text-inkMuted">{t.tunnels.linkTargetPort}</label>
                    <Input
                      type="number"
                      dir="ltr"
                      value={link.target_port}
                      onChange={(e) => updateInboundLink(link.inbound_id, { target_port: e.target.value })}
                    />
                  </div>
                </div>
              </div>
            ))}
          </div>

          <div className={cn('grid gap-3', tunLinks.length > 0 ? 'sm:grid-cols-1' : 'sm:grid-cols-3')}>
            {tunLinks.length === 0 && (
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.tunnels.iranListenPort}
              </label>
              <div className="flex gap-1.5">
                <Input
                  type="number"
                  dir="ltr"
                  value={tunListenPort}
                  onChange={(e) => setTunListenPort(e.target.value)}
                />
                <Button
                  size="sm"
                  variant="secondary"
                  type="button"
                  onClick={() => setTunListenPort(String(randomPort()))}
                >
                  <DiceFive size={15} />
                </Button>
              </div>
            </div>
            )}
            {tunLinks.length === 0 && (
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.tunnels.kharejTargetPort}
              </label>
              <Input
                type="number"
                dir="ltr"
                value={tunTargetPort}
                onChange={(e) => setTunTargetPort(e.target.value)}
              />
            </div>
            )}
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.tunnels.carrierPortAuto}
              </label>
              <Input
                type="number"
                dir="ltr"
                value={tunTransportPort}
                onChange={(e) => setTunTransportPort(e.target.value)}
              />
            </div>
          </div>

          {tunEngine === 'udp2raw' && (
            <div className="mg-sharp flex items-start gap-2 border-warn/35 bg-warn/10 px-3.5 py-2.5 text-xs leading-relaxed text-warn">
              <Warning size={15} className="mt-0.5 shrink-0" />
              <span>{t.tunnels.faketcpHint}</span>
            </div>
          )}

          <div className="mg-sharp flex flex-wrap items-center gap-5 bg-inset px-4 py-3">
            <Switch
              checked={tunCarryTcp}
              onChange={setTunCarryTcp}
              label="Carry TCP"
              disabled={tunEngine === 'udp2raw'}
            />
            <Switch
              checked={tunCarryUdp}
              onChange={setTunCarryUdp}
              label="Carry UDP"
              disabled={tunEngine === 'udp2raw'}
            />
            <Switch
              checked={tunAutoHost}
              onChange={setTunAutoHost}
              label={t.tunnels.autoCreateManagedHost}
            />
          </div>

          {gamingEligible && (
            <div className="mg-sharp space-y-2.5 bg-inset p-3">
              <Switch
                checked={tunGamingStability}
                onChange={setTunGamingStability}
                label={t.tunnels.gamingStability}
              />
              {tunGamingStability && (
                <div className="space-y-2.5 pt-1">
                  <div className="flex items-start gap-2 text-xs leading-relaxed text-warn">
                    <Warning size={15} className="mt-0.5 shrink-0" />
                    <span>
                      {t.tunnels.gamingStabilityDesc.split('{factor}').join(tunGamingDupFactor)}
                    </span>
                  </div>
                  <div className="mg-sharp flex items-start gap-2 border-warn/35 bg-warn/10 px-3 py-2 text-xs leading-relaxed text-warn">
                    <Warning size={15} className="mt-0.5 shrink-0" />
                    <span>
                      {t.tunnels.gamingCoefficientWarning.split('{factor}').join(tunGamingDupFactor)}
                      {tunLinks.length > 0 && (
                        <span className="mt-1 block">
                          {t.tunnels.gamingCoefficientLinks.replace(
                            '{names}',
                            tunLinks.map((l) => inboundLabel(l.inbound_id)).join(', '),
                          )}
                        </span>
                      )}
                    </span>
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-inkMuted">
                      {t.tunnels.gamingDupFactor}
                    </label>
                    <SegmentedControl
                      value={tunGamingDupFactor}
                      onChange={setTunGamingDupFactor}
                      options={[
                        { value: '2', label: 'x2' },
                        { value: '3', label: 'x3' },
                      ]}
                    />
                  </div>
                </div>
              )}
            </div>
          )}

          <div className="mg-sharp space-y-2.5 bg-inset p-3">
            <Switch
              checked={tunEngine === 'udp2raw' ? false : tunSendProxyProto}
              onChange={setTunSendProxyProto}
              label={t.tunnels.forwardRealIp}
              disabled={tunEngine === 'udp2raw'}
            />
            {tunEngine !== 'udp2raw' && tunSendProxyProto && (
              <div className="grid gap-3 pt-1 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs text-inkMuted">
                    {t.tunnels.proxyProtoVersion}
                  </label>
                  <Select
                    value={tunProxyProtoVersion}
                    onChange={setTunProxyProtoVersion}
                    options={[
                      { value: '2', label: 'v2 (Binary - Recommended)' },
                      { value: '1', label: 'v1 (Text)' },
                    ]}
                  />
                </div>
                {tunLinks.length > 0 && (
                  <div className="flex items-end pb-1">
                    <Switch
                      checked={tunSyncInboundProxy}
                      onChange={setTunSyncInboundProxy}
                      label={t.tunnels.syncInboundProxy}
                    />
                  </div>
                )}
              </div>
            )}
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.nodes.preset}
              </label>
              <SegmentedControl
                value={tunPreset}
                onChange={(v) => setTunPreset(v as TunnelPreset)}
                options={[
                  { value: 'balanced', label: 'Balanced' },
                  { value: 'turbo', label: 'Turbo' },
                  { value: 'aggressive', label: 'Aggressive' },
                  { value: 'throughput', label: 'Throughput' },
                ]}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.tunnels.trafficLimitZero}
              </label>
              <UnitInput
                type="number"
                min={0}
                unit="GB"
                value={tunLimitGB}
                onChange={(e) => setTunLimitGB(e.target.value)}
              />
            </div>
          </div>

          <Accordion title={t.tunnels.advancedTuning}>
            <div className="grid gap-3 sm:grid-cols-3">
              <div>
                <label className="mb-1 block text-xs text-inkMuted">MTU</label>
                <Input type="number" dir="ltr" value={tunMtu} onChange={(e) => setTunMtu(e.target.value)} />
              </div>
              <div>
                <label className="mb-1 block text-xs text-inkMuted">Heartbeat (s)</label>
                <Input type="number" dir="ltr" value={tunHeartbeat} onChange={(e) => setTunHeartbeat(e.target.value)} />
              </div>
              <div>
                <label className="mb-1 block text-xs text-inkMuted">Mux Conns</label>
                <Input type="number" dir="ltr" value={tunMuxConns} onChange={(e) => setTunMuxConns(e.target.value)} />
              </div>
              <div>
                <label className="mb-1 block text-xs text-inkMuted">Connection Pool</label>
                <Input type="number" dir="ltr" value={tunConnPool} onChange={(e) => setTunConnPool(e.target.value)} />
              </div>
              <div>
                <label className="mb-1 block text-xs text-inkMuted">Channel Size</label>
                <Input type="number" dir="ltr" value={tunChanSize} onChange={(e) => setTunChanSize(e.target.value)} />
              </div>
              <div>
                <label className="mb-1 block text-xs text-inkMuted">SNI / Camouflage Host</label>
                <Input dir="ltr" value={tunSni} onChange={(e) => setTunSni(e.target.value)} placeholder="cdn.example.com" />
              </div>
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs text-inkMuted">WebSocket Path</label>
                <Input dir="ltr" value={tunWsPath} onChange={(e) => setTunWsPath(e.target.value)} placeholder="/ws/auto" />
              </div>
              {tunEngine === 'native' && (
                <div>
                  <label className="mb-1 block text-xs text-inkMuted">
                    {t.tunnels.autoFallbackTransport}
                  </label>
                  <Select value={tunFallback} onChange={setTunFallback} options={fallbackOptions} />
                </div>
              )}
            </div>
            <Switch checked={tunNoDelay} onChange={setTunNoDelay} label="TCP_NODELAY (Low Latency)" />
          </Accordion>

          {tunError && (
            <div className="mg-sharp border-bad/35 bg-bad/10 px-3.5 py-2.5 text-xs text-bad">
              {tunError}
            </div>
          )}
        </div>
      </Modal>

      <Modal
        open={relayModalOpen}
        onClose={() => setRelayModalOpen(false)}
        title={t.tunnels.enrollIranRelay}
        footer={
          <Button variant="secondary" onClick={() => setRelayModalOpen(false)}>
            {t.close}
          </Button>
        }
      >
        <div className="space-y-4">
          {!enrollData ? (
            <>
              <div>
                <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
                  {t.tunnels.iranRelayName}
                </label>
                <Input
                  value={relayName}
                  onChange={(e) => setRelayName(e.target.value)}
                  placeholder="ir-tehran-1"
                />
              </div>
              {enrollErr && (
                <div className="mg-sharp border-bad/35 bg-bad/10 px-3 py-2 text-xs text-bad">
                  {enrollErr}
                </div>
              )}
              <Button
                className="w-full"
                disabled={!relayName.trim() || createRelayTokenMutation.isPending}
                onClick={() =>
                  createRelayTokenMutation.mutate({
                    node_name: relayName.trim(),
                    target_type: 'mixel',
                  })
                }
              >
                {createRelayTokenMutation.isPending ? (
                  <CircleNotch size={15} className="animate-spin" />
                ) : (
                  <ShieldCheck size={16} />
                )}
                {t.tunnels.generateBootstrapCmd}
              </Button>
            </>
          ) : (
            <div className="space-y-3">
              <div className="flex items-center justify-between text-xs text-inkMuted">
                <span className="flex items-center gap-1.5">
                  <TerminalWindow size={15} className="text-accent" />
                  {t.tunnels.runOnIranServer}
                </span>
                <span className="flex items-center gap-1 font-mono">
                  <Clock size={14} />
                  {Math.floor(remainingSec / 60)}:{String(remainingSec % 60).padStart(2, '0')}
                </span>
              </div>
              <pre
                dir="ltr"
                className="mg-sharp overflow-x-auto bg-inset p-3.5 font-mono text-xs text-accent"
              >
                {enrollData.command}
              </pre>
              <Button
                className="w-full"
                onClick={async () => {
                  const ok = await copyToClipboard(enrollData.command);
                  if (ok) {
                    setCopiedCmd(true);
                    window.setTimeout(() => setCopiedCmd(false), 2000);
                  }
                }}
              >
                {copiedCmd ? <Check size={15} /> : <Copy size={15} />}
                {copiedCmd ? t.copied : t.copy}
              </Button>
            </div>
          )}
        </div>
      </Modal>
    </div>
  );
}
