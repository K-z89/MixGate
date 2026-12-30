import React, { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  ArrowsClockwise,
  CaretDown,
  CaretUp,
  Check,
  CircleNotch,
  Clock,
  CloudArrowDown,
  Copy,
  Eye,
  EyeSlash,
  HardDrives,
  Lock,
  Plus,
  TerminalWindow,
  Trash,
  Warning,
} from '../components/icons';
import { api, localizedErrorMessage } from '../lib/api';
import { copyToClipboard } from '../lib/clipboard';
import { useI18n } from '../i18n/I18nContext';
import { formatBytes, formatTimeOnly } from '../lib/utils';
import type { EnrollTokenResponse, NodeServer } from '../types';
import { Badge, Button, Card, Input, Modal } from '../components/ui/Primitives';
import { useConfirm } from '../components/ui/ConfirmModal';
import { Tabs } from '../components/ui/Controls';
import { NodePanelsTab } from '../components/NodePanelsTab';

type NodesTab = 'servers' | 'panels';

export function NodesPage() {
  const confirm = useConfirm();
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const [tab, setTab] = useState<NodesTab>('servers');

  const [enrollModalOpen, setEnrollModalOpen] = useState(false);
  const [nodeName, setNodeName] = useState('');
  const [enrollData, setEnrollData] = useState<EnrollTokenResponse | null>(null);
  const [remainingSec, setRemainingSec] = useState(0);
  const [copied, setCopied] = useState(false);
  const [enrollError, setEnrollError] = useState('');
  const [expandedNodeErr, setExpandedNodeErr] = useState<number | null>(null);
  const [expandedMtlsNode, setExpandedMtlsNode] = useState<number | null>(null);
  const [revealedFp, setRevealedFp] = useState<Record<number, boolean>>({});
  const [nodeActionFeedback, setNodeActionFeedback] = useState<{
    type: 'ok' | 'err';
    text: string;
  } | null>(null);
  const [installingKey, setInstallingKey] = useState('');

  const nodesQuery = useQuery({
    queryKey: ['nodes'],
    queryFn: api.listNodes,
    refetchInterval: 10000,
  });

  const nodePanelsQuery = useQuery({
    queryKey: ['node-panels'],
    queryFn: api.listNodePanels,
    refetchInterval: 15000,
  });

  const createTokenMutation = useMutation({
    mutationFn: api.createEnrollToken,
    onSuccess: (res) => {
      setEnrollData(res);
      setEnrollError('');
    },
    onError: (err) =>
      setEnrollError(localizedErrorMessage(err, t.operationFailed)),
  });

  const deleteNodeMutation = useMutation({
    mutationFn: api.deleteNode,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['nodes'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
    },
  });

  const updateNodeMutation = useMutation({
    mutationFn: (id: number) => api.updateNode(id, true),
    onSuccess: () => {
      setNodeActionFeedback({ type: 'ok', text: t.nodes.updateDispatched });
      queryClient.invalidateQueries({ queryKey: ['nodes'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
    },
    onError: (err) =>
      setNodeActionFeedback({
        type: 'err',
        text: localizedErrorMessage(err, t.operationFailed),
      }),
  });

  const updateAllMutation = useMutation({
    mutationFn: api.updateAllNodes,
    onSuccess: (res) => {
      const count = res.triggered?.length ?? 0;
      setNodeActionFeedback({
        type: 'ok',
        text: `${t.nodes.updateDispatched} (${count})`,
      });
      queryClient.invalidateQueries({ queryKey: ['nodes'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
    },
    onError: (err) =>
      setNodeActionFeedback({
        type: 'err',
        text: localizedErrorMessage(err, t.operationFailed),
      }),
  });

  const restartEngineMutation = useMutation({
    mutationFn: (id: number) => api.restartNodeEngine(id, 'all'),
    onSuccess: () => {
      setNodeActionFeedback({ type: 'ok', text: t.info.engineRestartSent });
      queryClient.invalidateQueries({ queryKey: ['nodes'] });
    },
    onError: (err) =>
      setNodeActionFeedback({
        type: 'err',
        text: localizedErrorMessage(err, t.operationFailed),
      }),
  });

  useEffect(() => {
    if (!enrollData) {
      setRemainingSec(0);
      return;
    }
    const updateCountdown = () => {
      const diff = Math.max(
        0,
        Math.floor((new Date(enrollData.expires_at).getTime() - Date.now()) / 1000),
      );
      setRemainingSec(diff);
    };
    updateCountdown();
    const timer = window.setInterval(updateCountdown, 1000);
    return () => window.clearInterval(timer);
  }, [enrollData]);

  const handleCopy = async (text: string) => {
    const ok = await copyToClipboard(text);
    if (ok) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    }
  };

  const formatMMSS = (sec: number) => {
    const m = Math.floor(sec / 60);
    const s = sec % 60;
    return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
  };

  const allNodes = nodesQuery.data?.nodes ?? [];
  const masterVersion = nodesQuery.data?.master_version ?? '';
  const vpnNodes = useMemo(
    () => allNodes.filter((n) => n.node_role !== 'mixel'),
    [allNodes],
  );
  const mixelNodes = useMemo(
    () => allNodes.filter((n) => n.node_role === 'mixel'),
    [allNodes],
  );
  const isNodeOutdated = (n: NodeServer) =>
    Boolean(
      masterVersion &&
        !masterVersion.includes('-dev') &&
        n.agent_version &&
        n.agent_version !== masterVersion,
    );
  const outdatedOnlineCount = useMemo(
    () => vpnNodes.filter((n) => n.status === 'online' && isNodeOutdated(n)).length,
    [vpnNodes, masterVersion],
  );

  const engineDisplayName = (eng: string): string => {
    switch (eng) {
      case 'backhaul':
        return 'Backhaul';
      case 'rathole':
        return 'Rathole';
      case 'gost':
        return 'GOST v3';
      case 'udp2raw':
        return 'udp2raw FakeTCP';
      default:
        return t.nodes.engineNative;
    }
  };

  const handleInstallEngine = async (
    node: NodeServer,
    eng: 'backhaul' | 'rathole' | 'gost' | 'udp2raw',
  ) => {
    const key = `${node.id}:${eng}`;
    setInstallingKey(key);
    setNodeActionFeedback(null);
    try {
      const res = await api.installNodeEngine(node.id, eng, 'latest');
      queryClient.invalidateQueries({ queryKey: ['nodes'] });
      setNodeActionFeedback({
        type: 'ok',
        text: t.nodes.engineInstallOk
          .replace('{engine}', engineDisplayName(eng))
          .replace('{version}', res.version || '')
          .replace('{node}', node.name)
          .replace(/\s+/g, ' ')
          .trim(),
      });
    } catch (err) {
      setNodeActionFeedback({
        type: 'err',
        text: t.nodes.engineInstallFailed
          .replace('{engine}', engineDisplayName(eng))
          .replace('{node}', node.name)
          .replace('{error}', localizedErrorMessage(err, 'install failed')),
      });
    } finally {
      setInstallingKey('');
    }
  };

  const renderEnginePanel = (node: NodeServer) => {
    const engines = node.engine_status?.tunnel_engines ?? {};
    const isOnline = node.status === 'online';
    return (
      <div className="mg-sharp mt-3 space-y-2 bg-inset p-3">
        <div className="text-xs font-semibold text-ink">{t.nodes.tunnelEngines}</div>
        <p className="text-[11px] leading-relaxed text-inkMuted">{t.nodes.tunnelEnginesHint}</p>
        {!isOnline && (
          <p className="text-[11px] font-medium text-warn">{t.nodes.engineOfflineHint}</p>
        )}
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-medium text-inkSecondary">{t.nodes.engineNative}</span>
            <Badge tone="emerald">
              <Check size={12} />
              {engines.native?.version || node.agent_version || t.nodes.engineInstalled}
            </Badge>
          </div>
          {(['backhaul', 'rathole', 'gost', 'udp2raw'] as const).map((eng) => {
            const info = engines[eng];
            const busy = installingKey === `${node.id}:${eng}`;
            return (
              <div key={eng} className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-medium text-inkSecondary">{engineDisplayName(eng)}</span>
                <span className="flex items-center gap-1.5">
                  {info?.installed ? (
                    <Badge tone="emerald">{info.version || t.nodes.engineInstalled}</Badge>
                  ) : (
                    <Badge tone="neutral">{t.nodes.engineNotInstalled}</Badge>
                  )}
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={!isOnline || busy}
                    onClick={() => handleInstallEngine(node, eng)}
                  >
                    {busy ? (
                      <CircleNotch size={12} className="animate-spin" />
                    ) : (
                      <CloudArrowDown size={13} />
                    )}
                    {busy ? t.nodes.engineInstalling : info?.installed ? t.update : t.install}
                  </Button>
                </span>
              </div>
            );
          })}
        </div>
      </div>
    );
  };

  const openEnrollModal = () => {
    setNodeName('');
    setEnrollData(null);
    setEnrollError('');
    setEnrollModalOpen(true);
  };

  const renderNodeCard = (node: NodeServer) => {
    const expanded = expandedNodeErr === node.id;
    const mtlsOpen = expandedMtlsNode === node.id;
    const fpVisible = Boolean(revealedFp[node.id]);
    const outdated = isNodeOutdated(node);
    const upStatus = node.update_status || '';
    const isUpdating =
      upStatus === 'downloading' || upStatus === 'verifying' || upStatus === 'restarting';
    const maskedFp = node.cert_fingerprint
      ? `${node.cert_fingerprint.slice(0, 6)}••••••••••••${node.cert_fingerprint.slice(-4)}`
      : '-';

    return (
      <Card key={node.id} className="p-5">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="mg-sharp flex h-9 w-9 items-center justify-center bg-subtle text-inkSecondary">
              <HardDrives size={18} />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-sm font-semibold text-ink">{node.name}</span>
                <Badge tone="blue">{node.node_role === 'mixel' ? t.info.roleIranRelay : t.info.roleNodeServer}</Badge>
                {upStatus === 'downloading' && (
                  <Badge tone="amber">{t.nodes.updatingBadge}</Badge>
                )}
                {upStatus === 'verifying' && (
                  <Badge tone="amber">{t.info.updateVerifying}</Badge>
                )}
                {upStatus === 'restarting' && (
                  <Badge tone="blue">{t.nodes.restartingBadge}</Badge>
                )}
                {upStatus === 'failed' && <Badge tone="rose">{t.info.updateFailed}</Badge>}
                {!isUpdating && outdated && (
                  <Badge tone="amber">
                    {t.nodes.updateAvailable}: {node.agent_version} → {masterVersion}
                  </Badge>
                )}
              </div>
              <div dir="ltr" className="mt-0.5 font-mono text-xs text-inkMuted tabular-nums">
                {node.host}
              </div>
            </div>
          </div>
          <div className="flex items-center gap-1.5">
            <Badge tone={node.status === 'online' ? 'emerald' : 'rose'} dot>
              {node.status === 'online' ? t.online : t.offline}
            </Badge>
            <Button
              size="sm"
              variant="ghost"
              className="h-8 w-8 p-0 hover:bg-bad/10 hover:text-bad"
              onClick={async () => {
                if (await confirm(`${t.nodes.revokeConfirm} "${node.name}"?`)) {
                  deleteNodeMutation.mutate(node.id);
                }
              }}
            >
              <Trash size={15} />
            </Button>
          </div>
        </div>

        <div className="mg-sharp mt-4 grid grid-cols-3 gap-2 bg-inset p-3 text-xs">
          <div>
            <div className="text-[11px] text-inkMuted">{t.info.cpu}</div>
            <div dir="ltr" className="mt-0.5 font-mono font-semibold text-ink tabular-nums">
              {Math.round(node.cpu_usage)}%
            </div>
          </div>
          <div>
            <div className="text-[11px] text-inkMuted">{t.info.ram}</div>
            <div dir="ltr" className="mt-0.5 font-mono font-semibold text-ink tabular-nums">
              {Math.round(node.ram_usage)}%
            </div>
          </div>
          <div>
            <div className="text-[11px] text-inkMuted">{t.info.netSpeed}</div>
            <div dir="ltr" className="mt-0.5 font-mono text-[11px] font-semibold text-inkSecondary tabular-nums">
              ↓{formatBytes(node.net_rx_rate)}/s
            </div>
          </div>
        </div>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-[11px] text-inkMuted">
          <span>
            {t.nodes.version}:{' '}
            <code dir="ltr" className="font-mono text-inkSecondary">
              {node.agent_version || '-'}
            </code>
          </span>
          <span>
            {t.info.lastSeen}:{' '}
            <code dir="ltr" className="font-mono text-inkSecondary">
              {node.last_seen ? formatTimeOnly(node.last_seen, t.info.never) : t.info.never}
            </code>
          </span>
        </div>

        {node.status === 'online' && (
          <div className="mt-3.5 flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              variant={outdated ? 'primary' : 'secondary'}
              disabled={updateNodeMutation.isPending || isUpdating}
              onClick={() => updateNodeMutation.mutate(node.id)}
            >
              {isUpdating ? (
                <CircleNotch size={14} className="animate-spin" />
              ) : (
                <CloudArrowDown size={14} />
              )}
              {t.nodes.updateNow}
            </Button>
            <Button
              size="sm"
              variant="secondary"
              disabled={restartEngineMutation.isPending}
              onClick={() => restartEngineMutation.mutate(node.id)}
            >
              <ArrowsClockwise size={14} />
              {t.nodes.restartEngine}
            </Button>
          </div>
        )}

        {renderEnginePanel(node)}

        <div className="mt-3 space-y-2">
          <button
            type="button"
            onClick={() => setExpandedMtlsNode(mtlsOpen ? null : node.id)}
            className="mg-sharp flex w-full items-center justify-between bg-subtle px-3.5 py-2 text-xs text-inkSecondary transition-colors hover:border-hairlineHover hover:text-ink"
          >
            <span className="flex items-center gap-1.5">
              <Lock size={14} className="text-accent" />
              {t.nodes.mtlsDetails}
            </span>
            {mtlsOpen ? (
              <CaretUp size={14} />
            ) : (
              <CaretDown size={14} />
            )}
          </button>
          {mtlsOpen && (
            <div className="mg-sharp space-y-2 bg-inset p-3 text-[11px]">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-inkMuted">{t.nodes.fingerprint}</span>
                <div className="flex items-center gap-1.5">
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() =>
                      setRevealedFp((prev) => ({ ...prev, [node.id]: !prev[node.id] }))
                    }
                  >
                    {fpVisible ? (
                      <EyeSlash size={14} />
                    ) : (
                      <Eye size={14} />
                    )}
                    {fpVisible ? t.nodes.hide : t.nodes.reveal}
                  </Button>
                  {node.cert_fingerprint && (
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => handleCopy(node.cert_fingerprint)}
                    >
                      <Copy size={14} />
                    </Button>
                  )}
                </div>
              </div>
              <div dir="ltr" className="break-all font-mono text-accent">
                {fpVisible ? node.cert_fingerprint || '-' : maskedFp}
              </div>
            </div>
          )}

          {node.error_logs.length > 0 && (
            <>
              <button
                type="button"
                onClick={() => setExpandedNodeErr(expanded ? null : node.id)}
                className="mg-sharp flex w-full items-center justify-between border-warn/35 bg-warn/10 px-3 py-2 text-xs text-warn transition-colors"
              >
                <span className="flex items-center gap-1.5">
                  <Warning size={14} />
                  {t.info.errorLogs} ({node.error_logs.length})
                </span>
                {expanded ? (
                  <CaretUp size={14} />
                ) : (
                  <CaretDown size={14} />
                )}
              </button>
              {expanded && (
                <div
                  dir="ltr"
                  className="mg-sharp max-h-28 overflow-y-auto bg-inset p-2.5 font-mono text-[11px] text-inkSecondary"
                >
                  {node.error_logs.map((line, idx) => (
                    <div
                      key={idx}
                      className="border-b border-hairline py-1 break-all last:border-0"
                    >
                      {line}
                    </div>
                  ))}
                </div>
              )}
            </>
          )}
        </div>
      </Card>
    );
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <h1 className="text-xl font-semibold tracking-tight text-ink">{t.nodes.title}</h1>
        <div className="flex flex-wrap items-center gap-2">
          {outdatedOnlineCount > 0 && (
            <Button
              size="sm"
              variant="primary"
              disabled={updateAllMutation.isPending}
              onClick={() => updateAllMutation.mutate()}
            >
              {updateAllMutation.isPending ? (
                <CircleNotch size={14} className="animate-spin" />
              ) : (
                <CloudArrowDown size={14} />
              )}
              {t.nodes.updateAllNodes} ({outdatedOnlineCount})
            </Button>
          )}
          {tab === 'servers' && (
            <Button size="sm" onClick={openEnrollModal}>
              <Plus size={14} />
              {t.nodes.addNode}
            </Button>
          )}
        </div>
      </div>

      {nodeActionFeedback && (
        <div
          className={
            nodeActionFeedback.type === 'ok'
              ? 'mg-sharp border-ok/35 bg-ok/10 px-4 py-2.5 text-xs text-ok'
              : 'mg-sharp border-bad/35 bg-bad/10 px-4 py-2.5 text-xs text-bad'
          }
        >
          {nodeActionFeedback.text}
        </div>
      )}

      <Tabs<NodesTab> value={tab} onChange={setTab} tabs={[
          {
            id: 'servers',
            label: `${t.nodes.tabServers} (${vpnNodes.length})`,
          },
          {
            id: 'panels',
            label: `${t.nodes.tabPanels} (${(nodePanelsQuery.data?.panels ?? []).length})`,
          },
        ]} />

      {tab === 'servers' && (
        <div className="space-y-5">
          <div className="grid gap-4 md:grid-cols-2">
            {vpnNodes.map((node) => renderNodeCard(node))}
            {vpnNodes.length === 0 && (
              <Card className="col-span-full p-10 text-center text-xs text-inkMuted">
                {nodesQuery.isLoading ? t.loading : nodesQuery.isError ? t.loadFailed : t.info.noNodes}
              </Card>
            )}
          </div>
          {mixelNodes.length > 0 && (
            <div className="space-y-3">
              <h2 className="text-sm font-semibold text-ink">{t.nodes.iranRelaysEngines}</h2>
              <div className="grid gap-4 md:grid-cols-2">
                {mixelNodes.map((node) => renderNodeCard(node))}
              </div>
            </div>
          )}
        </div>
      )}

      {tab === 'panels' && <NodePanelsTab />}

      <Modal
        open={enrollModalOpen}
        title={t.nodes.enrollTitle}
        onClose={() => setEnrollModalOpen(false)}
      >
        <div className="space-y-4">
          <p className="text-xs text-inkMuted">{t.nodes.enrollDesc}</p>

          {!enrollData ? (
            <form
              onSubmit={(e: React.FormEvent) => {
                e.preventDefault();
                createTokenMutation.mutate({
                  node_name: nodeName.trim(),
                  target_type: 'node_mix',
                });
              }}
              className="space-y-4"
            >
              <div>
                <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
                  {t.nodes.nodeName}
                </label>
                <Input
                  required
                  dir="ltr"
                  value={nodeName}
                  onChange={(e) => setNodeName(e.target.value)}
                  placeholder={t.nodes.nodeNamePlaceholder}
                />
              </div>
              {enrollError && (
                <div className="mg-sharp border-bad/35 bg-bad/10 px-3.5 py-2 text-xs text-bad">
                  {enrollError}
                </div>
              )}
              <div className="flex justify-end gap-2">
                <Button
                  type="button"
                  variant="secondary"
                  onClick={() => setEnrollModalOpen(false)}
                >
                  {t.cancel}
                </Button>
                <Button type="submit" disabled={createTokenMutation.isPending}>
                  <TerminalWindow size={15} />
                  {createTokenMutation.isPending ? t.nodes.generating : t.nodes.generateCmd}
                </Button>
              </div>
            </form>
          ) : (
            <div className="space-y-4">
              <div className="mg-sharp flex items-center justify-between bg-subtle px-3.5 py-2.5 text-xs">
                <span className="font-semibold text-ink">{enrollData.node_name}</span>
                <Badge tone={remainingSec > 0 ? 'amber' : 'rose'}>
                  <Clock size={12} />
                  {remainingSec > 0
                    ? `${t.nodes.expiresIn} ${formatMMSS(remainingSec)}`
                    : t.nodes.expired}
                </Badge>
              </div>

              <div>
                <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
                  {t.nodes.installCmd}
                </label>
                <div
                  dir="ltr"
                  className="mg-sharp bg-inset p-3.5 font-mono text-xs text-accent break-all"
                >
                  {enrollData.command}
                </div>
              </div>

              <div className="flex justify-end gap-2">
                <Button
                  variant={copied ? 'primary' : 'secondary'}
                  onClick={() => handleCopy(enrollData.command)}
                >
                  {copied ? <Check size={14} /> : <Copy size={14} />}
                  {copied ? t.copied : t.copy}
                </Button>
                <Button onClick={() => setEnrollModalOpen(false)}>{t.close}</Button>
              </div>
            </div>
          )}
        </div>
      </Modal>
    </div>
  );
}
