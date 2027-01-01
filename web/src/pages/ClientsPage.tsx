import React, { useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import QRCode from 'qrcode';
import {
  ArrowCounterClockwise,
  ArrowSquareOut,
  CalendarPlus,
  Check,
  CheckSquare,
  Clock,
  Copy,
  DeviceMobile,
  DownloadSimple,
  FolderPlus,
  HardDrive,
  Info,
  Link,
  MagnifyingGlass,
  Note,
  PencilSimple,
  Plus,
  Power,
  QrCode,
  Square,
  SquaresFour,
  Stack,
  Table,
  Tag,
  Trash,
  Warning,
  X,
} from '../components/icons';
import { api, localizedErrorMessage } from '../lib/api';
import { copyToClipboard } from '../lib/clipboard';
import { useI18n } from '../i18n/I18nContext';
import { bytesToGB, cn, formatBytes, gbToBytes } from '../lib/utils';
import type { Admin, BulkCreateClientsResponse, ClientExportResponse, ClientGroup, ClientItem, Inbound } from '../types';
import { Badge, Button, Card, Input, Modal, UnitInput } from '../components/ui/Primitives';
import { useConfirm } from '../components/ui/ConfirmModal';
import { Tooltip } from '../components/ui/Tooltip';
import { Select } from '../components/ui/Select';
import { Checkbox, SegmentedControl, Switch } from '../components/ui/Controls';
import { DateDurationPicker } from '../components/ui/DateDurationPicker';
import { ClientInfoDrawer } from '../components/ClientInfoDrawer';
import { sanitizeWireGuardFilename } from '../utils/wireguardFilename';

interface ClientsPageProps {
  currentAdmin: Admin;
}

const GROUP_COLORS = ['#10b981', '#0ea5e9', '#f59e0b', '#ec4899', '#8b5cf6', '#ef4444', '#14b8a6', '#71717a'];

type BulkModalKind = '' | 'attach_inbounds' | 'detach_inbounds' | 'adjust_expiry' | 'adjust_traffic' | 'set_group';

function InboundMultiPicker({
  inbounds,
  selectedIds,
  onChange,
  selectAllLabel,
  clearAllLabel,
  selectedLabel,
}: {
  inbounds: Inbound[];
  selectedIds: number[];
  onChange: (next: number[]) => void;
  selectAllLabel: string;
  clearAllLabel: string;
  selectedLabel: string;
}) {
  const grouped = useMemo(() => {
    const map = new Map<string, Inbound[]>();
    for (const inb of inbounds) {
      const key = inb.node_name || `Node #${inb.node_id}`;
      const list = map.get(key) ?? [];
      list.push(inb);
      map.set(key, list);
    }
    return Array.from(map.entries());
  }, [inbounds]);

  const toggle = (id: number) => {
    if (selectedIds.includes(id)) {
      onChange(selectedIds.filter((x) => x !== id));
    } else {
      onChange([...selectedIds, id]);
    }
  };

  return (
    <div className="mg-sharp space-y-2 bg-subtle p-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline pb-2">
        <span className="text-[11px] font-medium text-inkMuted">
          {selectedIds.length} / {inbounds.length} {selectedLabel}
        </span>
        <div className="flex items-center gap-1.5">
          <Button
            type="button"
            size="sm"
            variant="secondary"
            onClick={() => onChange(inbounds.map((i) => i.id))}
          >
            {selectAllLabel}
          </Button>
          <Button type="button" size="sm" variant="ghost" onClick={() => onChange([])}>
            {clearAllLabel}
          </Button>
        </div>
      </div>
      <div className="max-h-52 space-y-2.5 overflow-y-auto pe-1">
        {grouped.map(([nodeName, list]) => (
          <div key={nodeName} className="space-y-1">
            <div className="text-[10px] font-semibold uppercase tracking-wide text-inkMuted">
              {nodeName}
            </div>
            <div className="grid gap-1.5 sm:grid-cols-2">
              {list.map((inb) => {
                const checked = selectedIds.includes(inb.id);
                return (
                  <button
                    key={inb.id}
                    type="button"
                    onClick={() => toggle(inb.id)}
                    className={cn(
                      'mg-sharp flex items-center justify-between gap-2 px-2.5 py-1.5 text-start text-xs transition-colors',
                      checked
                        ? 'border-accent bg-accent/10 text-ink'
                        : 'bg-surface text-inkSecondary hover:border-hairlineHover',
                    )}
                  >
                    <span className="flex min-w-0 items-center gap-2">
                      {checked ? (
                        <CheckSquare size={14} className="shrink-0 text-accent" />
                      ) : (
                        <Square size={14} className="shrink-0 text-inkMuted" />
                      )}
                      <span className="truncate font-medium">{inb.tag}</span>
                    </span>
                    <span className="flex shrink-0 items-center gap-1">
                      <Badge tone={checked ? 'emerald' : 'neutral'}>{inb.protocol.toUpperCase()}</Badge>
                      <span dir="ltr" className="font-mono text-[10px] text-inkMuted">
                        :{inb.listen_port}
                      </span>
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        ))}
        {inbounds.length === 0 && (
          <div className="py-3 text-center text-xs text-inkMuted">--</div>
        )}
      </div>
    </div>
  );
}

export function ClientsPage({ currentAdmin }: ClientsPageProps) {
  const confirm = useConfirm();
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const [searchParams, setSearchParams] = useSearchParams();

  const [viewMode, setViewMode] = useState<'table' | 'cards'>('table');
  const [infoClientId, setInfoClientId] = useState<number | null>(null);

  const [search, setSearch] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [nodeFilter, setNodeFilter] = useState('');
  const [inboundFilter, setInboundFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [groupFilter, setGroupFilter] = useState<string>('');

  const [selectedIds, setSelectedIds] = useState<number[]>([]);
  const [bulkModal, setBulkModal] = useState<BulkModalKind>('');
  const [bulkInboundIds, setBulkInboundIds] = useState<number[]>([]);
  const [bulkDays, setBulkDays] = useState('30');
  const [bulkTimeOp, setBulkTimeOp] = useState<'add' | 'sub'>('add');
  const [bulkTimeUnit, setBulkTimeUnit] = useState<'days' | 'hours'>('days');
  const [bulkTrafficGB, setBulkTrafficGB] = useState('10');
  const [bulkTrafficOp, setBulkTrafficOp] = useState<'add' | 'sub'>('add');
  const [bulkTrafficUnit, setBulkTrafficUnit] = useState<'gb' | 'mb'>('gb');
  const [bulkTargetGroup, setBulkTargetGroup] = useState('');
  const [bulkFeedback, setBulkFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const [bulkCreateOpen, setBulkCreateOpen] = useState(false);
  const [bcPrefix, setBcPrefix] = useState('vip-');
  const [bcCount, setBcCount] = useState('10');
  const [bcStartNum, setBcStartNum] = useState('1');
  const [bcZeroPad, setBcZeroPad] = useState('2');
  const [bcRandomSuffix, setBcRandomSuffix] = useState(false);
  const [bcUnlimited, setBcUnlimited] = useState(false);
  const [bcTrafficGB, setBcTrafficGB] = useState('30');
  const [bcExpiryMode, setBcExpiryMode] = useState<'days' | 'on_hold' | 'never'>('days');
  const [bcExpiryDays, setBcExpiryDays] = useState('30');
  const [bcMaxDevices, setBcMaxDevices] = useState('2');
  const [bcGroupId, setBcGroupId] = useState('');
  const [bcEnabled, setBcEnabled] = useState(true);
  const [bcNote, setBcNote] = useState('');
  const [bcInboundIds, setBcInboundIds] = useState<number[]>([]);
  const [bcError, setBcError] = useState('');
  const [bcResult, setBcResult] = useState<BulkCreateClientsResponse | null>(null);
  const [bcCopiedAll, setBcCopiedAll] = useState(false);

  const [groupModalOpen, setGroupModalOpen] = useState(false);
  const [editingGroup, setEditingGroup] = useState<ClientGroup | null>(null);
  const [grpName, setGrpName] = useState('');
  const [grpColor, setGrpColor] = useState(GROUP_COLORS[0]);
  const [grpDesc, setGrpDesc] = useState('');
  const [grpDefaultInbounds, setGrpDefaultInbounds] = useState<number[]>([]);
  const [grpError, setGrpError] = useState('');

  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<ClientItem | null>(null);
  const [formError, setFormError] = useState('');

  const [selectedInboundIds, setSelectedInboundIds] = useState<number[]>([]);
  const [groupId, setGroupId] = useState('');
  const [note, setNote] = useState('');
  const [emailOrName, setEmailOrName] = useState('');
  const [trafficLimitGB, setTrafficLimitGB] = useState('0');
  const [expiryDate, setExpiryDate] = useState('');
  const [onHold, setOnHold] = useState(false);
  const [onHoldDays, setOnHoldDays] = useState('30');
  const [maxDevices, setMaxDevices] = useState('1');
  const [enabled, setEnabled] = useState(true);

  const [exportModalOpen, setExportModalOpen] = useState(false);
  const [exportData, setExportData] = useState<ClientExportResponse | null>(null);
  const [exportIndex, setExportIndex] = useState(0);
  const [exportClientId, setExportClientId] = useState<number | undefined>(undefined);
  const [qrUrl, setQrUrl] = useState('');
  const [copiedKey, setCopiedKey] = useState('');

  const nodesQuery = useQuery({ queryKey: ['nodes'], queryFn: api.listNodes });
  const inboundsQuery = useQuery({ queryKey: ['inbounds'], queryFn: () => api.listInbounds() });
  const groupsQuery = useQuery({ queryKey: ['client-groups'], queryFn: api.listClientGroups });
  const settingsQuery = useQuery({ queryKey: ['settings'], queryFn: api.getSettings });
  const clientsQuery = useQuery({
    queryKey: ['clients', nodeFilter, inboundFilter, groupFilter, statusFilter, debouncedSearch],
    queryFn: () =>
      api.listClients({
        node_id: nodeFilter ? Number(nodeFilter) : undefined,
        inbound_id: inboundFilter ? Number(inboundFilter) : undefined,
        group_id: groupFilter ? Number(groupFilter) : undefined,
        status: statusFilter || undefined,
        q: debouncedSearch.trim() || undefined,
      }),
    refetchInterval: 15000,
  });

  useEffect(() => {
    const id = window.setTimeout(() => setDebouncedSearch(search), 300);
    return () => window.clearTimeout(id);
  }, [search]);

  const canCreate = currentAdmin.role === 'super_admin' || currentAdmin.permissions.can_create_client;
  const canEdit = currentAdmin.role === 'super_admin' || currentAdmin.permissions.can_edit_client;
  const canDelete = currentAdmin.role === 'super_admin' || currentAdmin.permissions.can_delete_client;

  useEffect(() => {
    const prefillInbound = searchParams.get('createInbound');
    if (prefillInbound && canCreate) {
      setEditing(null);
      setFormError('');
      const parsedInbound = Number(prefillInbound);
      setSelectedInboundIds(Number.isInteger(parsedInbound) && parsedInbound > 0 ? [parsedInbound] : []);
      setGroupId('');
      setNote('');
      setEmailOrName('');
      setTrafficLimitGB('0');
      setExpiryDate('');
      setOnHold(false);
      setOnHoldDays('30');
      setMaxDevices('1');
      setEnabled(true);
      setModalOpen(true);
      setSearchParams({}, { replace: true });
    }
  }, [searchParams, setSearchParams, canCreate]);

  useEffect(() => {
    if (!exportData || !exportData.configs[exportIndex]) {
      setQrUrl('');
      return;
    }
    const payload = exportData.configs[exportIndex].content;
    if (!payload) {
      setQrUrl('');
      return;
    }
    let active = true;
    QRCode.toDataURL(payload, { width: 220, margin: 1 })
      .then((url) => {
        if (active) setQrUrl(url);
      })
      .catch(() => {
        if (active) setQrUrl('');
      });
    return () => {
      active = false;
    };
  }, [exportData, exportIndex]);

  const createMutation = useMutation({
    mutationFn: api.createClient,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['clients'] });
      queryClient.invalidateQueries({ queryKey: ['inbounds'] });
      queryClient.invalidateQueries({ queryKey: ['client-groups'] });
      setModalOpen(false);
    },
    onError: (err) => setFormError(localizedErrorMessage(err, t.operationFailed)),
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, payload }: { id: number; payload: Parameters<typeof api.updateClient>[1] }) =>
      api.updateClient(id, payload),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['clients'] });
      queryClient.invalidateQueries({ queryKey: ['inbounds'] });
      queryClient.invalidateQueries({ queryKey: ['client-groups'] });
      setModalOpen(false);
    },
    onError: (err) => setFormError(localizedErrorMessage(err, t.operationFailed)),
  });

  const toggleMutation = useMutation({
    mutationFn: api.toggleClient,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['clients'] }),
  });

  const resetMutation = useMutation({
    mutationFn: api.resetClientTraffic,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['clients'] }),
  });

  const deleteMutation = useMutation({
    mutationFn: api.deleteClient,
    onSuccess: (_res, deletedId) => {
      setSelectedIds((prev) => prev.filter((id) => id !== deletedId));
      setInfoClientId((prev) => (prev === deletedId ? null : prev));
      queryClient.invalidateQueries({ queryKey: ['clients'] });
      queryClient.invalidateQueries({ queryKey: ['client-groups'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
    },
  });

  const bulkCreateMutation = useMutation({
    mutationFn: api.bulkCreateClients,
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['clients'] });
      queryClient.invalidateQueries({ queryKey: ['client-groups'] });
      setBulkCreateOpen(false);
      setBcError('');
      setBcCopiedAll(false);
      setBcResult(res);
    },
    onError: (err) => setBcError(localizedErrorMessage(err, t.operationFailed)),
  });

  const bulkMutation = useMutation({
    mutationFn: api.bulkClientAction,
    onSuccess: (res) => {
      setBulkModal('');
      setSelectedIds([]);
      setBulkFeedback({
        type: 'ok',
        text: `${t.clients.bulkSuccess}: ${res.affected} (${res.skipped} skipped)`,
      });
      queryClient.invalidateQueries({ queryKey: ['clients'] });
      queryClient.invalidateQueries({ queryKey: ['inbounds'] });
      queryClient.invalidateQueries({ queryKey: ['client-groups'] });
      queryClient.invalidateQueries({ queryKey: ['dashboard-info'] });
    },
    onError: (err) =>
      setBulkFeedback({
        type: 'err',
        text: localizedErrorMessage(err, t.operationFailed),
      }),
  });

  const saveGroupMutation = useMutation({
    mutationFn: async () => {
      const payload = {
        name: grpName.trim(),
        color: grpColor,
        description: grpDesc.trim(),
        default_inbound_ids: grpDefaultInbounds,
      };
      if (editingGroup) {
        return api.updateClientGroup(editingGroup.id, payload);
      }
      return api.createClientGroup(payload);
    },
    onSuccess: () => {
      setEditingGroup(null);
      setGrpName('');
      setGrpDesc('');
      setGrpColor(GROUP_COLORS[0]);
      setGrpDefaultInbounds([]);
      setGrpError('');
      queryClient.invalidateQueries({ queryKey: ['client-groups'] });
      queryClient.invalidateQueries({ queryKey: ['clients'] });
    },
    onError: (err) => setGrpError(localizedErrorMessage(err, t.operationFailed)),
  });

  const deleteGroupMutation = useMutation({
    mutationFn: api.deleteClientGroup,
    onSuccess: (_res, deletedGroupId) => {
      if (groupFilter === String(deletedGroupId)) {
        setGroupFilter('');
      }
      if (groupId === String(deletedGroupId)) {
        setGroupId('');
      }
      if (bulkTargetGroup === String(deletedGroupId)) {
        setBulkTargetGroup('');
      }
      if (bcGroupId === String(deletedGroupId)) {
        setBcGroupId('');
      }
      queryClient.invalidateQueries({ queryKey: ['client-groups'] });
      queryClient.invalidateQueries({ queryKey: ['clients'] });
    },
  });

  const nodes = nodesQuery.data?.nodes ?? [];
  const inbounds = inboundsQuery.data?.inbounds ?? [];
  const groups = groupsQuery.data?.groups ?? [];
  const clients = clientsQuery.data?.clients ?? [];

  const openCreate = () => {
    setEditing(null);
    setFormError('');
    const firstInb = inbounds[0];
    setSelectedInboundIds(firstInb ? [firstInb.id] : []);
    setGroupId(groupFilter || '');
    if (groupFilter) {
      const g = groups.find((x) => String(x.id) === groupFilter);
      if (g && g.default_inbound_ids.length > 0) {
        setSelectedInboundIds(g.default_inbound_ids);
      }
    }
    setNote('');
    setEmailOrName('');
    setTrafficLimitGB('0');
    setExpiryDate('');
    setOnHold(false);
    setOnHoldDays('30');
    setMaxDevices('1');
    setEnabled(true);
    setModalOpen(true);
  };

  const openEdit = (cl: ClientItem) => {
    setEditing(cl);
    setFormError('');
    const attachedIds =
      cl.inbound_ids && cl.inbound_ids.length > 0 ? cl.inbound_ids : [cl.inbound_id];
    setSelectedInboundIds(attachedIds);
    setGroupId(cl.group_id ? String(cl.group_id) : '');
    setNote(cl.note || '');
    setEmailOrName(cl.email_or_name);
    setTrafficLimitGB(String(bytesToGB(cl.traffic_limit_bytes)));
    setExpiryDate(cl.expiry_time ? cl.expiry_time.slice(0, 10) : '');
    setOnHold(cl.on_hold);
    setOnHoldDays(String(Math.max(1, Math.round(cl.on_hold_duration_sec / 86400))));
    setMaxDevices(String(cl.max_devices || 1));
    setEnabled(cl.enabled);
    setModalOpen(true);
  };

  const openExport = async (cl: ClientItem) => {
    try {
      const res = await api.exportClient(cl.id);
      setExportClientId(cl.id);
      setExportData(res);
      setExportIndex(0);
      setExportModalOpen(true);
    } catch {
    }
  };

  const handleCopy = async (key: string, val: string) => {
    const ok = await copyToClipboard(val);
    if (ok) {
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(''), 2000);
    }
  };

  const handleDownload = (filename: string, content: string, wireGuard = false) => {
    const blob = new Blob([content], {
      type: wireGuard ? 'application/octet-stream' : 'text/plain;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = wireGuard
      ? sanitizeWireGuardFilename(filename, exportClientId)
      : filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setFormError('');
    if (selectedInboundIds.length === 0) {
      setFormError(t.clients.selectInboundRequired);
      return;
    }
    const trafficGb = Number(trafficLimitGB);
    if (trafficLimitGB.trim() !== '' && (!Number.isFinite(trafficGb) || trafficGb < 0)) {
      setFormError(t.invalidValue);
      return;
    }
    const trafficBytes = gbToBytes(trafficGb || 0);
    const holdSec = onHold ? Math.max(1, Number(onHoldDays) || 30) * 86400 : 0;
    const expiryIso = !onHold && expiryDate ? `${expiryDate}T23:59:59Z` : '';
    const devLimit = Math.min(10, Math.max(1, Number(maxDevices) || 1));
    const parsedGroupId = groupId ? Number(groupId) : 0;

    if (editing) {
      updateMutation.mutate({
        id: editing.id,
        payload: {
          inbound_ids: selectedInboundIds,
          group_id: parsedGroupId,
          note: note.trim(),
          email_or_name: emailOrName.trim(),
          traffic_limit_bytes: trafficBytes,
          expiry_time: expiryIso,
          on_hold: onHold,
          on_hold_duration_sec: holdSec,
          max_devices: devLimit,
          enabled,
        },
      });
    } else {
      createMutation.mutate({
        inbound_ids: selectedInboundIds,
        group_id: parsedGroupId > 0 ? parsedGroupId : null,
        note: note.trim(),
        email_or_name: emailOrName.trim(),
        traffic_limit_bytes: trafficBytes,
        expiry_time: expiryIso || undefined,
        on_hold: onHold,
        on_hold_duration_sec: holdSec,
        max_devices: devLimit,
        enabled,
      });
    }
  };

  const toggleSelectClient = (id: number) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const allVisibleSelected = clients.length > 0 && clients.every((c) => selectedIds.includes(c.id));
  const toggleSelectAllVisible = () => {
    if (allVisibleSelected) {
      setSelectedIds([]);
    } else {
      setSelectedIds(clients.map((c) => c.id));
    }
  };

  const activeConfig = exportData?.configs?.[exportIndex];
  const infoClient = useMemo(
    () => (infoClientId !== null ? clients.find((c) => c.id === infoClientId) ?? null : null),
    [clients, infoClientId],
  );
  const subBaseUrl =
    settingsQuery.data?.settings.effective_sub_url ||
    (typeof window !== 'undefined' ? `${window.location.protocol}//${window.location.hostname}:2096` : '');
  const buildClientSubUrl = (token: string) => `${subBaseUrl}/sub/${token}`;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <h1 className="text-xl font-semibold tracking-tight text-ink">{t.clients.title}</h1>
          <Badge tone="neutral" className="font-mono">
            {clients.length}
          </Badge>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="mg-sharp hidden rounded-[4px] bg-inset p-0.5 md:inline-flex">
            <Tooltip content={t.tableView}>
              <button
                type="button"
                onClick={() => setViewMode('table')}
                aria-label={t.tableView}
                className={cn(
                  'rounded-[3px] px-2 py-1 text-xs transition-colors',
                  viewMode === 'table' ? 'bg-elevated text-ink ring-1 ring-[var(--border-sharp)]' : 'text-inkMuted hover:text-ink',
                )}
              >
                <Table size={15} />
              </button>
            </Tooltip>
            <Tooltip content={t.cardView}>
              <button
                type="button"
                onClick={() => setViewMode('cards')}
                aria-label={t.cardView}
                className={cn(
                  'rounded-[3px] px-2 py-1 text-xs transition-colors',
                  viewMode === 'cards' ? 'bg-elevated text-ink ring-1 ring-[var(--border-sharp)]' : 'text-inkMuted hover:text-ink',
                )}
              >
                <SquaresFour size={15} />
              </button>
            </Tooltip>
          </div>
          {(canCreate || canEdit) && (
            <Button
              size="sm"
              variant="secondary"
              onClick={() => {
                setEditingGroup(null);
                setGrpName('');
                setGrpDesc('');
                setGrpColor(GROUP_COLORS[0]);
                setGrpDefaultInbounds([]);
                setGrpError('');
                setGroupModalOpen(true);
              }}
            >
              <FolderPlus size={15} />
              {t.clients.manageGroups}
            </Button>
          )}
          {canCreate && (
            <>
              <Button
                size="sm"
                variant="secondary"
                onClick={() => {
                  setBcError('');
                  setBcInboundIds(inbounds.length > 0 ? [inbounds[0].id] : []);
                  setBulkCreateOpen(true);
                }}
              >
                <Stack size={14} />
                {t.clients.bulkCreate}
              </Button>
              <Button size="sm" onClick={openCreate}>
                <Plus size={14} />
                {t.clients.addClient}
              </Button>
            </>
          )}
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        <button
          type="button"
          onClick={() => setGroupFilter('')}
          className={cn(
            'mg-sharp inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium transition-colors',
            groupFilter === ''
              ? 'border-accent bg-accent/12 text-ink'
              : 'bg-surface text-inkSecondary hover:border-hairlineHover hover:text-ink',
          )}
        >
          <Tag size={12} />
          <span>{t.clients.allGroups}</span>
        </button>
        {groups.map((g) => (
          <button
            key={g.id}
            type="button"
            onClick={() => setGroupFilter(String(g.id))}
            className={cn(
              'mg-sharp inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium transition-colors',
              groupFilter === String(g.id)
                ? 'border-accent bg-accent/12 text-ink'
                : 'bg-surface text-inkSecondary hover:border-hairlineHover hover:text-ink',
            )}
          >
            <span className="h-2 w-2 rounded-full" style={{ backgroundColor: g.color || '#10b981' }} />
            <span>{g.name}</span>
            <span className="rounded-[2px] bg-subtle px-1.5 font-mono text-[10px] text-inkMuted">
              {g.client_count}
            </span>
          </button>
        ))}
      </div>

      <Card className="p-3.5">
        <div className="grid gap-2.5 md:grid-cols-12">
          <div className="relative md:col-span-5">
            <MagnifyingGlass size={15} className="pointer-events-none absolute start-2.5 top-[10px] text-inkMuted" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t.clients.searchPlaceholder}
              className="ps-8"
            />
          </div>
          <div className="md:col-span-2">
            <Select
              value={nodeFilter}
              onChange={setNodeFilter}
              options={[
                { value: '', label: t.inbounds.allNodes },
                ...nodes.map((n) => ({ value: String(n.id), label: n.name })),
              ]}
            />
          </div>
          <div className="md:col-span-2">
            <Select
              value={inboundFilter}
              onChange={setInboundFilter}
              options={[
                { value: '', label: t.clients.allInbounds },
                ...inbounds.map((i) => ({ value: String(i.id), label: `${i.tag} (${i.protocol.toUpperCase()})` })),
              ]}
            />
          </div>
          <div className="md:col-span-2">
            <Select
              value={statusFilter}
              onChange={setStatusFilter}
              options={[
                { value: '', label: t.clients.allStatuses },
                { value: 'active', label: t.active },
                { value: 'disabled', label: t.disabled },
                { value: 'online', label: t.online },
                { value: 'on_hold', label: t.clients.onHold },
              ]}
            />
          </div>
          <div className="flex items-center justify-end md:col-span-1">
            {(canEdit || canDelete) && clients.length > 0 && (
              <Tooltip content={t.clients.selectAll} className="w-full">
                <Button
                  type="button"
                  size="sm"
                  variant={allVisibleSelected ? 'primary' : 'secondary'}
                  onClick={toggleSelectAllVisible}
                  className="w-full"
                >
                  {allVisibleSelected ? <CheckSquare size={14} /> : <Square size={14} />}
                  {t.all}
                </Button>
              </Tooltip>
            )}
          </div>
        </div>
      </Card>

      {bulkFeedback && (
        <div
          className={
            bulkFeedback.type === 'ok'
              ? 'mg-sharp flex items-center justify-between border-ok/30 bg-ok/10 px-3.5 py-2 text-xs text-ok'
              : 'mg-sharp flex items-center justify-between border-bad/30 bg-bad/10 px-3.5 py-2 text-xs text-bad'
          }
        >
          <span>{bulkFeedback.text}</span>
          <button type="button" onClick={() => setBulkFeedback(null)} className="p-0.5 hover:opacity-75">
            <X size={14} />
          </button>
        </div>
      )}

      {selectedIds.length > 0 && (canEdit || canDelete) && (
        <Card className="sticky top-14 z-20 flex flex-wrap items-center justify-between gap-2 border-accent/40 p-3">
          <div className="flex items-center gap-2">
            <Badge tone="emerald">
              {selectedIds.length} {t.clients.selectedCount}
            </Badge>
            <Button size="sm" variant="ghost" onClick={() => setSelectedIds([])}>
              {t.clients.clearAll}
            </Button>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            {canEdit && (
              <>
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => {
                    setBulkInboundIds([]);
                    setBulkModal('attach_inbounds');
                  }}
                >
                  <Stack size={14} className="text-ok" />
                  {t.clients.bulkAttachInbounds}
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => {
                    setBulkInboundIds([]);
                    setBulkModal('detach_inbounds');
                  }}
                >
                  {t.clients.bulkDetachInbounds}
                </Button>
                <Button size="sm" variant="secondary" onClick={() => setBulkModal('adjust_expiry')}>
                  <CalendarPlus size={14} className="text-accent" />
                  {t.clients.bulkAdjustDays}
                </Button>
                <Button size="sm" variant="secondary" onClick={() => setBulkModal('adjust_traffic')}>
                  <HardDrive size={14} className="text-warn" />
                  {t.clients.bulkAdjustTraffic}
                </Button>
                <Button size="sm" variant="secondary" onClick={() => setBulkModal('set_group')}>
                  <Tag size={14} />
                  {t.clients.bulkMoveGroup}
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={bulkMutation.isPending}
                  onClick={() => bulkMutation.mutate({ action: 'enable', client_ids: selectedIds })}
                >
                  {t.clients.bulkEnable}
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={bulkMutation.isPending}
                  onClick={() => bulkMutation.mutate({ action: 'disable', client_ids: selectedIds })}
                >
                  {t.clients.bulkDisable}
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={bulkMutation.isPending}
                  onClick={() => bulkMutation.mutate({ action: 'reset_traffic', client_ids: selectedIds })}
                >
                  {t.clients.bulkResetTraffic}
                </Button>
              </>
            )}
            {canDelete && (
              <Button
                size="sm"
                variant="danger"
                disabled={bulkMutation.isPending}
                onClick={async () => {
                  if (await confirm(`${t.confirmDelete} (${selectedIds.length})`)) {
                    bulkMutation.mutate({ action: 'delete', client_ids: selectedIds });
                  }
                }}
              >
                <Trash size={14} />
                {t.clients.bulkDelete}
              </Button>
            )}
          </div>
        </Card>
      )}

      <div className={cn('mg-sharp overflow-hidden', viewMode === 'table' ? 'hidden md:block' : 'hidden')}>
        <div className="overflow-x-auto">
          <table className="w-full text-start text-xs">
            <thead>
              <tr className="h-9 border-b border-[var(--border-sharp)] bg-inset text-[11px] font-medium uppercase tracking-wider text-inkMuted">
                {(canEdit || canDelete) && (
                  <th className="w-9 px-3">
                    <Checkbox checked={allVisibleSelected} onChange={() => toggleSelectAllVisible()} />
                  </th>
                )}
                <th className="px-3 text-start">{t.clients.emailOrName}</th>
                <th className="px-3 text-start">{t.clients.statusAndDevices}</th>
                <th className="px-3 text-start">{t.info.activeInbounds}</th>
                <th className="min-w-[170px] px-3 text-start">{t.clients.traffic}</th>
                <th className="px-3 text-start">{t.clients.expiry}</th>
                <th className="px-3 text-end">{t.actions}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-hairline">
              {clients.map((cl) => {
                const trafficPct =
                  cl.traffic_limit_bytes > 0
                    ? Math.min(100, Math.round((cl.traffic_used_bytes / cl.traffic_limit_bytes) * 100))
                    : 0;
                const isWaitingHold = cl.on_hold && !cl.first_connected_at;
                const isSelected = selectedIds.includes(cl.id);
                const attached = cl.attached_inbounds ?? [];
                const expired = cl.expiry_time ? new Date(cl.expiry_time).getTime() < Date.now() : false;
                const depleted = cl.traffic_limit_bytes > 0 && cl.traffic_used_bytes >= cl.traffic_limit_bytes;
                const devCount = cl.online_device_count ?? (cl.online_ips?.length ?? 0);
                const devLimit = cl.max_devices ?? 0;
                const devTone =
                  devLimit > 0 && devCount > devLimit
                    ? 'rose'
                    : devLimit > 0 && devCount === devLimit
                      ? 'amber'
                      : devCount > 0
                        ? 'emerald'
                        : 'neutral';

                return (
                  <tr
                    key={cl.id}
                    className={cn(
                      'h-12 transition-colors hover:bg-subtle/50',
                      isSelected && 'bg-accent/5',
                    )}
                  >
                    {(canEdit || canDelete) && (
                      <td className="px-3">
                        <Checkbox checked={isSelected} onChange={() => toggleSelectClient(cl.id)} />
                      </td>
                    )}
                    <td className="px-3">
                      <div className="flex items-center gap-2">
                        <span
                          className={`status-dot ${cl.online ? 'bg-ok' : !cl.enabled || expired || depleted ? 'bg-bad' : isWaitingHold ? 'bg-warn' : 'bg-inkMuted'}`}
                        />
                        <button
                          type="button"
                          onClick={() => setInfoClientId(cl.id)}
                          className="truncate text-start font-medium text-ink hover:text-accent"
                        >
                          {cl.email_or_name}
                        </button>
                        {cl.group_name && (
                          <span className="inline-flex items-center gap-1 rounded-md border border-hairline bg-subtle px-1.5 py-0.5 text-[10px] font-medium text-inkSecondary">
                            <span
                              className="h-1.5 w-1.5 rounded-full"
                              style={{ backgroundColor: cl.group_color || '#10b981' }}
                            />
                            {cl.group_name}
                          </span>
                        )}
                      </div>
                      {cl.note && (
                        <div className="max-w-[220px] truncate text-[10px] text-inkMuted">
                          {cl.note}
                        </div>
                      )}
                    </td>
                    <td className="px-3">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {!cl.enabled ? (
                          <Badge tone="neutral" dot>{t.disabled}</Badge>
                        ) : depleted ? (
                          <Badge tone="rose" dot>{t.depleted}</Badge>
                        ) : expired ? (
                          <Badge tone="rose" dot>{t.expired}</Badge>
                        ) : isWaitingHold ? (
                          <Badge tone="amber" dot>{t.clients.onHold}</Badge>
                        ) : cl.online ? (
                          <Badge tone="emerald" dot>{t.online}</Badge>
                        ) : (
                          <Badge tone="emerald" dot>{t.active}</Badge>
                        )}
                        <Badge tone={devTone} className="font-mono text-[10px]">
                          <span>
                            {t.clients.connectedShort}{' '}
                            <span dir="ltr">
                              {devCount}/{devLimit > 0 ? devLimit : '∞'}
                            </span>
                          </span>
                        </Badge>
                      </div>
                    </td>
                    <td className="px-3">
                      <div className="flex flex-wrap items-center gap-1">
                        {attached.slice(0, 2).map((ai) => (
                          <Badge key={ai.inbound_id} tone="neutral" className="font-mono text-[10px]">
                            {ai.inbound_tag}
                          </Badge>
                        ))}
                        {attached.length > 2 && (
                          <Badge tone="neutral" className="font-mono text-[10px]">
                            +{attached.length - 2}
                          </Badge>
                        )}
                        {attached.length === 0 && (
                          <span className="text-inkMuted">{cl.inbound_tag || '-'}</span>
                        )}
                      </div>
                    </td>
                    <td className="px-3">
                      <div className="space-y-1">
                        <div dir="ltr" className="font-mono text-[11px] text-ink">
                          {formatBytes(cl.traffic_used_bytes)}{' '}
                          <span className="text-inkMuted">
                            / {cl.traffic_limit_bytes === 0 ? '∞' : formatBytes(cl.traffic_limit_bytes)}
                          </span>
                        </div>
                        <div className="h-[3px] w-full overflow-hidden rounded-full bg-hairline">
                          <div
                            className={`h-full rounded-full ${trafficPct >= 90 ? 'bg-bad' : trafficPct >= 75 ? 'bg-warn' : 'bg-accent'}`}
                            style={{ width: `${cl.traffic_limit_bytes === 0 ? (cl.traffic_used_bytes > 0 ? 12 : 0) : trafficPct}%` }}
                          />
                        </div>
                      </div>
                    </td>
                    <td className="px-3">
                      <span dir="ltr" className="font-mono text-[11px] text-inkSecondary">
                        {isWaitingHold
                          ? `${Math.round(cl.on_hold_duration_sec / 86400)}d (${t.clients.onHold})`
                          : cl.expiry_time
                            ? cl.expiry_time.slice(0, 10)
                            : t.unlimited}
                      </span>
                    </td>
                    <td className="px-3">
                      <div className="flex items-center justify-end gap-0.5">
                        <Tooltip content={t.clients.clientInfo}>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 w-7 p-0"
                            aria-label={t.clients.clientInfo}
                            onClick={() => setInfoClientId(cl.id)}
                          >
                            <Info size={14} />
                          </Button>
                        </Tooltip>
                        <Tooltip content={t.clients.exportConfig}>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 w-7 p-0"
                            aria-label={t.clients.exportConfig}
                            onClick={() => openExport(cl)}
                          >
                            <QrCode size={14} />
                          </Button>
                        </Tooltip>
                        <Tooltip content={t.clients.copySubLink}>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 w-7 p-0"
                            aria-label={t.clients.copySubLink}
                            onClick={() => handleCopy(`row-sub-${cl.id}`, buildClientSubUrl(cl.sub_token))}
                          >
                            {copiedKey === `row-sub-${cl.id}` ? (
                              <Check size={14} className="text-accent" />
                            ) : (
                              <Link size={14} />
                            )}
                          </Button>
                        </Tooltip>
                        {canEdit && (
                          <>
                            <Tooltip content={t.clients.toggleEnable}>
                              <Button
                                size="sm"
                                variant="ghost"
                                className="h-7 w-7 p-0"
                                aria-label={t.clients.toggleEnable}
                                onClick={() => toggleMutation.mutate(cl.id)}
                              >
                                <Power size={14} />
                              </Button>
                            </Tooltip>
                            <Tooltip content={t.clients.resetTraffic}>
                              <Button
                                size="sm"
                                variant="ghost"
                                className="h-7 w-7 p-0"
                                aria-label={t.clients.resetTraffic}
                                onClick={() => resetMutation.mutate(cl.id)}
                              >
                                <ArrowCounterClockwise size={14} />
                              </Button>
                            </Tooltip>
                            <Tooltip content={t.edit}>
                              <Button
                                size="sm"
                                variant="ghost"
                                className="h-7 w-7 p-0"
                                aria-label={t.edit}
                                onClick={() => openEdit(cl)}
                              >
                                <PencilSimple size={14} />
                              </Button>
                            </Tooltip>
                          </>
                        )}
                        {canDelete && (
                          <Tooltip content={t.delete}>
                            <Button
                              size="sm"
                              variant="ghost"
                              className="h-7 w-7 p-0 hover:bg-bad/10 hover:text-bad"
                              aria-label={t.delete}
                              onClick={async () => {
                                if (await confirm(`${t.confirmDelete} (${cl.email_or_name})`)) {
                                  deleteMutation.mutate(cl.id);
                                }
                              }}
                            >
                              <Trash size={14} />
                            </Button>
                          </Tooltip>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
              {clients.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-4 py-10 text-center text-xs text-inkMuted">
                    {clientsQuery.isLoading ? t.loading : clientsQuery.isError ? t.loadFailed : t.clients.noClients}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className={cn('grid gap-3 md:grid-cols-2 xl:grid-cols-3', viewMode === 'table' && 'md:hidden')}>
        {clients.map((cl) => {
          const trafficPct =
            cl.traffic_limit_bytes > 0
              ? Math.min(100, Math.round((cl.traffic_used_bytes / cl.traffic_limit_bytes) * 100))
              : 0;
          const isWaitingHold = cl.on_hold && !cl.first_connected_at;
          const isSelected = selectedIds.includes(cl.id);
          const attached = cl.attached_inbounds ?? [];

          return (
            <Card
              key={cl.id}
              className={cn(
                'flex flex-col justify-between p-4 transition-colors',
                isSelected && 'border-emerald-500/50 ring-1 ring-emerald-500/30',
              )}
            >
              <div className="space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div className="flex min-w-0 items-start gap-2">
                    {(canEdit || canDelete) && (
                      <div className="mt-0.5 shrink-0">
                        <Checkbox checked={isSelected} onChange={() => toggleSelectClient(cl.id)} />
                      </div>
                    )}
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span
                          className={`h-2 w-2 shrink-0 rounded-full ${cl.online ? 'bg-emerald-500' : 'bg-zinc-500'}`}
                        />
                        <button
                          type="button"
                          onClick={() => setInfoClientId(cl.id)}
                          className="truncate text-start text-sm font-semibold text-ink hover:text-accent"
                        >
                          {cl.email_or_name}
                        </button>
                      </div>
                      <div className="mt-0.5 text-xs text-inkMuted">
                        {attached.length > 1
                          ? `${attached.length} ${t.info.activeInbounds}`
                          : `${cl.node_name} · ${cl.inbound_tag} (${cl.inbound_protocol?.toUpperCase()})`}
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Tooltip content={t.clients.clientInfo}>
                      <Button
                        size="sm"
                        variant="ghost"
                        className="h-7 w-7 p-0 text-accent hover:bg-accent/10"
                        aria-label={t.clients.clientInfo}
                        onClick={() => setInfoClientId(cl.id)}
                      >
                        <Info size={14} />
                      </Button>
                    </Tooltip>
                    <Badge tone={cl.enabled ? 'emerald' : 'rose'}>
                      {cl.enabled ? t.active : t.disabled}
                    </Badge>
                  </div>
                </div>

                <div className="flex flex-wrap gap-1.5">
                  {cl.group_name && (
                    <span className="mg-sharp inline-flex items-center gap-1 bg-subtle px-2 py-0.5 text-[10px] font-semibold text-ink">
                      <span
                        className="h-1.5 w-1.5 rounded-full"
                        style={{ backgroundColor: cl.group_color || '#10b981' }}
                      />
                      {cl.group_name}
                    </span>
                  )}
                  {attached.slice(0, 4).map((ai) => (
                    <Badge key={ai.inbound_id} tone="neutral">
                      {ai.inbound_tag} · {ai.inbound_protocol?.toUpperCase()}
                    </Badge>
                  ))}
                  {attached.length > 4 && <Badge tone="neutral">+{attached.length - 4}</Badge>}
                  <Badge tone="neutral">
                    <DeviceMobile size={12} />{' '}
                    <span>
                      {t.clients.connectedShort}{' '}
                      <span dir="ltr" className="font-mono">
                        {cl.online_device_count ?? (cl.online_ips?.length ?? 0)}/{cl.max_devices || '∞'}
                      </span>
                    </span>
                  </Badge>
                  {isWaitingHold && (
                    <Badge tone="amber">
                      <Clock size={12} /> {t.clients.onHold} ({Math.round(cl.on_hold_duration_sec / 86400)}d)
                    </Badge>
                  )}
                  {cl.flapping_count > 0 && (
                    <Badge tone="rose">
                      <Warning size={12} /> {t.clients.flappingWarning} ({cl.flapping_count})
                    </Badge>
                  )}
                </div>

                {cl.note && (
                  <div className="mg-sharp flex items-center gap-1.5 truncate bg-subtle/60 px-2 py-1 text-[11px] text-inkSecondary">
                    <Note size={12} className="shrink-0 text-inkMuted" />
                    <span className="truncate">{cl.note}</span>
                  </div>
                )}

                <div className="mg-sharp space-y-2 bg-inset p-2.5 text-xs">
                  <div>
                    <div className="mb-1 flex items-center justify-between">
                      <span className="text-inkMuted">{t.clients.traffic}</span>
                      <span dir="ltr" className="font-mono text-ink">
                        {formatBytes(cl.traffic_used_bytes)} /{' '}
                        {cl.traffic_limit_bytes === 0 ? t.unlimited : formatBytes(cl.traffic_limit_bytes)}
                      </span>
                    </div>
                    <div className="h-[3px] overflow-hidden rounded-full bg-hairline">
                      <div
                        className={`h-full rounded-full transition-all ${trafficPct >= 90 ? 'bg-bad' : trafficPct >= 75 ? 'bg-warn' : 'bg-accent'}`}
                        style={{ width: `${cl.traffic_limit_bytes === 0 ? 10 : trafficPct}%` }}
                      />
                    </div>
                  </div>

                  <div className="flex items-center justify-between pt-0.5">
                    <span className="text-inkMuted">{t.clients.expiry}</span>
                    <span dir="ltr" className="font-mono text-inkSecondary">
                      {isWaitingHold
                        ? t.clients.waitingFirstConn
                        : cl.expiry_time
                          ? cl.expiry_time.slice(0, 10)
                          : t.unlimited}
                    </span>
                  </div>
                </div>
              </div>

              <div className="mt-3.5 space-y-2 border-t border-hairline pt-3">
                <div className="grid grid-cols-3 gap-1.5">
                  <Button
                    size="sm"
                    variant="primary"
                    className="w-full justify-center whitespace-nowrap px-2"
                    onClick={() => openExport(cl)}
                  >
                    <QrCode size={14} className="shrink-0" />
                    <span className="truncate">{t.clients.exportConfig}</span>
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    className={cn(
                      'w-full justify-center whitespace-nowrap px-2',
                      copiedKey === `row-sub-${cl.id}` && 'border-ok/40 bg-ok/10 text-ok',
                    )}
                    onClick={() => handleCopy(`row-sub-${cl.id}`, buildClientSubUrl(cl.sub_token))}
                  >
                    {copiedKey === `row-sub-${cl.id}` ? (
                      <Check size={14} className="shrink-0 text-ok" />
                    ) : (
                      <Link size={14} className="shrink-0 text-accent" />
                    )}
                    <span className="truncate">
                      {copiedKey === `row-sub-${cl.id}` ? t.copied : t.clients.copySubLink}
                    </span>
                  </Button>
                  <a
                    href={`${buildClientSubUrl(cl.sub_token)}?format=html`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="mg-sharp inline-flex w-full items-center justify-center gap-1 whitespace-nowrap rounded-[4px] bg-subtle px-2 py-1.5 text-xs font-medium text-ink transition-colors hover:border-hairlineHover"
                  >
                    <ArrowSquareOut size={14} className="shrink-0 text-accent" />
                    <span className="truncate">{t.clients.openSubPage}</span>
                  </a>
                </div>

                {(canEdit || canDelete) && (
                  <div className="mg-sharp flex items-center justify-between gap-1.5 bg-subtle/60 px-2 py-1">
                    <span className="text-[10px] font-medium uppercase tracking-wide text-inkMuted">
                      {t.actions}
                    </span>
                    <div className="flex items-center gap-1">
                      {canEdit && (
                        <>
                          <Tooltip content={t.clients.toggleEnable}>
                            <Button
                              size="sm"
                              variant="ghost"
                              className="h-7 w-7 p-0"
                              aria-label={t.clients.toggleEnable}
                              onClick={() => toggleMutation.mutate(cl.id)}
                            >
                              <Power size={14} />
                            </Button>
                          </Tooltip>
                          <Tooltip content={t.clients.resetTraffic}>
                            <Button
                              size="sm"
                              variant="ghost"
                              className="h-7 w-7 p-0"
                              aria-label={t.clients.resetTraffic}
                              onClick={() => resetMutation.mutate(cl.id)}
                            >
                              <ArrowCounterClockwise size={14} />
                            </Button>
                          </Tooltip>
                          <Tooltip content={t.edit}>
                            <Button
                              size="sm"
                              variant="ghost"
                              className="h-7 w-7 p-0"
                              aria-label={t.edit}
                              onClick={() => openEdit(cl)}
                            >
                              <PencilSimple size={14} />
                            </Button>
                          </Tooltip>
                        </>
                      )}
                      {canDelete && (
                        <Tooltip content={t.delete}>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 w-7 p-0 text-bad hover:bg-bad/10 hover:text-bad"
                            aria-label={t.delete}
                            onClick={async () => {
                              if (await confirm(`${t.confirmDelete} (${cl.email_or_name})`)) {
                                deleteMutation.mutate(cl.id);
                              }
                            }}
                          >
                            <Trash size={14} />
                          </Button>
                        </Tooltip>
                      )}
                    </div>
                  </div>
                )}
              </div>
            </Card>
          );
        })}
        {clients.length === 0 && (
          <Card className="col-span-full p-8 text-center text-xs text-inkMuted">
            {clientsQuery.isLoading ? t.loading : clientsQuery.isError ? t.loadFailed : t.clients.noClients}
          </Card>
        )}
      </div>

      <Modal
        open={modalOpen}
        size="lg"
        title={editing ? `${t.clients.editClient}: ${editing.email_or_name}` : t.clients.addClient}
        onClose={() => setModalOpen(false)}
      >
        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="grid gap-3.5 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.clients.emailOrName}
              </label>
              <Input
                required
                value={emailOrName}
                onChange={(e) => setEmailOrName(e.target.value)}
                placeholder="user@example.com"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.clients.selectGroup}
              </label>
              <Select
                value={groupId}
                onChange={(val) => {
                  setGroupId(val);
                  if (!editing && val) {
                    const grp = groups.find((g) => String(g.id) === val);
                    if (grp && grp.default_inbound_ids.length > 0) {
                      setSelectedInboundIds(grp.default_inbound_ids);
                    }
                  }
                }}
                options={[
                  { value: '', label: t.clients.noGroup },
                  ...groups.map((g) => ({ value: String(g.id), label: g.name })),
                ]}
              />
            </div>
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">
              {t.clients.attachedInboundsLabel}
            </label>
            <InboundMultiPicker
              inbounds={inbounds}
              selectedIds={selectedInboundIds}
              onChange={setSelectedInboundIds}
              selectAllLabel={t.clients.selectAll}
              clearAllLabel={t.clients.clearAll}
              selectedLabel={t.clients.inboundsSelected}
            />
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">
              {t.clients.noteLabel}
            </label>
            <Input
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder={t.clients.notePlaceholder}
            />
          </div>

          <div className="grid gap-3.5 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.clients.trafficLimitGB}
              </label>
              <UnitInput
                unit="GB"
                type="number"
                min={0}
                step="0.5"
                value={trafficLimitGB}
                onChange={(e) => setTrafficLimitGB(e.target.value)}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.clients.maxDevices}
              </label>
              <Input
                type="number"
                min={1}
                max={10}
                className="font-mono"
                value={maxDevices}
                onChange={(e) => setMaxDevices(e.target.value)}
              />
            </div>
          </div>

          <Switch checked={onHold} onChange={setOnHold} label={t.clients.onHoldMode} />

          {onHold ? (
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.clients.onHoldDays}
              </label>
              <Input
                type="number"
                min={1}
                className="font-mono"
                value={onHoldDays}
                onChange={(e) => setOnHoldDays(e.target.value)}
              />
            </div>
          ) : (
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.clients.expiryDate}
              </label>
              <DateDurationPicker value={expiryDate} onChange={setExpiryDate} />
            </div>
          )}

          <Switch checked={enabled} onChange={setEnabled} label={t.enabled} />

          {formError && (
            <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-400">
              {formError}
            </div>
          )}

          <div className="flex justify-end gap-2">
            <Button type="button" variant="secondary" onClick={() => setModalOpen(false)}>
              {t.cancel}
            </Button>
            <Button type="submit" disabled={createMutation.isPending || updateMutation.isPending}>
              {editing ? t.saveChanges : t.create}
            </Button>
          </div>
        </form>
      </Modal>

      <Modal
        open={groupModalOpen}
        size="lg"
        title={t.clients.manageGroups}
        onClose={() => setGroupModalOpen(false)}
      >
        <div className="space-y-4">
          <div className="space-y-2">
            {groups.length === 0 ? (
              <div className="rounded-md border border-hairline bg-subtle p-4 text-center text-xs text-inkMuted">
                {t.clients.noGroups}
              </div>
            ) : (
              groups.map((g) => (
                <div
                  key={g.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-hairline bg-subtle px-3 py-2 text-xs"
                >
                  <div className="flex items-center gap-2">
                    <span className="h-3 w-3 rounded-full" style={{ backgroundColor: g.color || '#10b981' }} />
                    <span className="font-semibold text-ink">{g.name}</span>
                    <Badge tone="neutral">{g.client_count}</Badge>
                    {g.description && <span className="text-inkMuted">· {g.description}</span>}
                  </div>
                  <div className="flex items-center gap-1">
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => {
                        setEditingGroup(g);
                        setGrpName(g.name);
                        setGrpColor(g.color || GROUP_COLORS[0]);
                        setGrpDesc(g.description || '');
                        setGrpDefaultInbounds(g.default_inbound_ids ?? []);
                        setGrpError('');
                      }}
                    >
                      <PencilSimple size={14} />
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="text-bad"
                      onClick={async () => {
                        if (await confirm(`${t.confirmDelete} (${g.name})`)) {
                          deleteGroupMutation.mutate(g.id);
                        }
                      }}
                    >
                      <Trash size={14} />
                    </Button>
                  </div>
                </div>
              ))
            )}
          </div>

          <div className="space-y-3 border-t border-hairline pt-4">
            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.clients.groupName}
                </label>
                <Input value={grpName} onChange={(e) => setGrpName(e.target.value)} placeholder="VIP" />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.clients.groupColor}
                </label>
                <div className="flex flex-wrap items-center gap-1.5 pt-1">
                  {GROUP_COLORS.map((c) => (
                    <button
                      key={c}
                      type="button"
                      onClick={() => setGrpColor(c)}
                      className={cn(
                        'h-6 w-6 rounded-full border-2 transition-transform',
                        grpColor === c ? 'scale-110 border-white ring-2 ring-emerald-500' : 'border-transparent',
                      )}
                      style={{ backgroundColor: c }}
                    />
                  ))}
                </div>
              </div>
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.clients.groupDesc}
              </label>
              <Input value={grpDesc} onChange={(e) => setGrpDesc(e.target.value)} />
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.clients.groupDefaultInbounds}
              </label>
              <InboundMultiPicker
                inbounds={inbounds}
                selectedIds={grpDefaultInbounds}
                onChange={setGrpDefaultInbounds}
                selectAllLabel={t.clients.selectAll}
                clearAllLabel={t.clients.clearAll}
                selectedLabel={t.clients.inboundsSelected}
              />
            </div>

            {grpError && (
              <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-400">
                {grpError}
              </div>
            )}

            <div className="flex justify-end gap-2">
              {editingGroup && (
                <Button
                  type="button"
                  variant="secondary"
                  onClick={() => {
                    setEditingGroup(null);
                    setGrpName('');
                    setGrpDesc('');
                    setGrpDefaultInbounds([]);
                  }}
                >
                  {t.cancel}
                </Button>
              )}
              <Button
                type="button"
                disabled={!grpName.trim() || saveGroupMutation.isPending}
                onClick={() => saveGroupMutation.mutate()}
              >
                {editingGroup ? t.saveChanges : t.create}
              </Button>
            </div>
          </div>
        </div>
      </Modal>

      <Modal
        open={bulkModal !== ''}
        title={
          bulkModal === 'attach_inbounds'
            ? t.clients.bulkAttachInbounds
            : bulkModal === 'detach_inbounds'
              ? t.clients.bulkDetachInbounds
              : bulkModal === 'adjust_expiry'
                ? t.clients.bulkAdjustDays
                : bulkModal === 'adjust_traffic'
                  ? t.clients.bulkAdjustTraffic
                  : t.clients.bulkMoveGroup
        }
        onClose={() => setBulkModal('')}
      >
        <div className="space-y-4">
          {(bulkModal === 'attach_inbounds' || bulkModal === 'detach_inbounds') && (
            <InboundMultiPicker
              inbounds={inbounds}
              selectedIds={bulkInboundIds}
              onChange={setBulkInboundIds}
              selectAllLabel={t.clients.selectAll}
              clearAllLabel={t.clients.clearAll}
              selectedLabel={t.clients.inboundsSelected}
            />
          )}
          {bulkModal === 'adjust_expiry' && (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <SegmentedControl
                  value={bulkTimeOp}
                  onChange={(v) => setBulkTimeOp(v as 'add' | 'sub')}
                  options={[
                    { value: 'add', label: `+ ${t.clients.bulkOpAdd}` },
                    { value: 'sub', label: `− ${t.clients.bulkOpSubtract}` },
                  ]}
                />
                <SegmentedControl
                  value={bulkTimeUnit}
                  onChange={(v) => setBulkTimeUnit(v as 'days' | 'hours')}
                  options={[
                    { value: 'days', label: t.clients.unitDays },
                    { value: 'hours', label: t.clients.unitHours },
                  ]}
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {bulkTimeUnit === 'days' ? t.clients.bulkDaysLabel : t.clients.bulkHoursLabel}
                </label>
                <UnitInput
                  unit={bulkTimeUnit === 'days' ? t.clients.unitDays : t.clients.unitHours}
                  type="number"
                  min={1}
                  value={bulkDays}
                  onChange={(e) => setBulkDays(e.target.value)}
                />
              </div>
            </div>
          )}
          {bulkModal === 'adjust_traffic' && (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <SegmentedControl
                  value={bulkTrafficOp}
                  onChange={(v) => setBulkTrafficOp(v as 'add' | 'sub')}
                  options={[
                    { value: 'add', label: `+ ${t.clients.bulkOpAdd}` },
                    { value: 'sub', label: `− ${t.clients.bulkOpSubtract}` },
                  ]}
                />
                <SegmentedControl
                  value={bulkTrafficUnit}
                  onChange={(v) => setBulkTrafficUnit(v as 'gb' | 'mb')}
                  options={[
                    { value: 'gb', label: 'GB' },
                    { value: 'mb', label: 'MB' },
                  ]}
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.clients.bulkTrafficLabel}
                </label>
                <UnitInput
                  unit={bulkTrafficUnit.toUpperCase()}
                  type="number"
                  min={0.1}
                  step={bulkTrafficUnit === 'gb' ? '0.5' : '50'}
                  value={bulkTrafficGB}
                  onChange={(e) => setBulkTrafficGB(e.target.value)}
                />
              </div>
            </div>
          )}
          {bulkModal === 'set_group' && (
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.clients.selectGroup}
              </label>
              <Select
                value={bulkTargetGroup}
                onChange={setBulkTargetGroup}
                options={[
                  { value: '', label: t.clients.noGroup },
                  ...groups.map((g) => ({ value: String(g.id), label: g.name })),
                ]}
              />
            </div>
          )}
          <div className="flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setBulkModal('')}>
              {t.cancel}
            </Button>
            <Button
              disabled={bulkMutation.isPending}
              onClick={() => {
                if (bulkModal === 'attach_inbounds' || bulkModal === 'detach_inbounds') {
                  bulkMutation.mutate({
                    action: bulkModal,
                    client_ids: selectedIds,
                    inbound_ids: bulkInboundIds,
                  });
                } else if (bulkModal === 'adjust_expiry') {
                  const mag = Math.abs(Math.trunc(Number(bulkDays) || 0));
                  const signed = bulkTimeOp === 'sub' ? -mag : mag;
                  bulkMutation.mutate({
                    action: 'adjust_expiry',
                    client_ids: selectedIds,
                    ...(bulkTimeUnit === 'days' ? { days: signed } : { hours: signed }),
                  });
                } else if (bulkModal === 'adjust_traffic') {
                  const mag = Math.abs(Number(bulkTrafficGB) || 0);
                  const signed = bulkTrafficOp === 'sub' ? -mag : mag;
                  bulkMutation.mutate({
                    action: 'adjust_traffic',
                    client_ids: selectedIds,
                    ...(bulkTrafficUnit === 'gb' ? { traffic_gb: signed } : { traffic_mb: signed }),
                  });
                } else if (bulkModal === 'set_group') {
                  bulkMutation.mutate({
                    action: 'set_group',
                    client_ids: selectedIds,
                    target_group_id: bulkTargetGroup ? Number(bulkTargetGroup) : 0,
                  });
                }
              }}
            >
              {t.clients.bulkApply} ({selectedIds.length})
            </Button>
          </div>
        </div>
      </Modal>

      <Modal
        open={bulkCreateOpen}
        size="lg"
        title={t.clients.bulkCreateTitle}
        onClose={() => setBulkCreateOpen(false)}
      >
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            setBcError('');
            const countNum = Math.trunc(Number(bcCount) || 0);
            if (countNum < 1 || countNum > 200) {
              setBcError(t.clients.bulkCountError);
              return;
            }
            if (bcInboundIds.length === 0) {
              setBcError(t.clients.selectInboundRequired);
              return;
            }
            const bcTrafficGb = Number(bcTrafficGB);
            if (!bcUnlimited && bcTrafficGB.trim() !== '' && (!Number.isFinite(bcTrafficGb) || bcTrafficGb < 0)) {
              setBcError(t.invalidValue);
              return;
            }
            bulkCreateMutation.mutate({
              prefix: bcPrefix.trim(),
              count: countNum,
              start_number: Math.max(1, Math.trunc(Number(bcStartNum) || 1)),
              zero_pad: Math.min(6, Math.max(0, Math.trunc(Number(bcZeroPad) || 0))),
              random_suffix: bcRandomSuffix,
              inbound_ids: bcInboundIds,
              group_id: bcGroupId ? Number(bcGroupId) : null,
              note: bcNote.trim(),
              traffic_limit_bytes: bcUnlimited ? 0 : gbToBytes(Number(bcTrafficGB) || 0),
              expiry_mode: bcExpiryMode,
              expiry_days: bcExpiryMode === 'never' ? 0 : Math.max(1, Math.trunc(Number(bcExpiryDays) || 30)),
              max_devices: Math.min(10, Math.max(1, Math.trunc(Number(bcMaxDevices) || 1))),
              enabled: bcEnabled,
            });
          }}
        >
          {bcError && (
            <div className="mg-sharp border-bad/30 bg-bad/10 px-3 py-2 text-xs text-bad">{bcError}</div>
          )}
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.clients.bulkPrefix}</label>
              <Input
                dir="ltr"
                value={bcPrefix}
                onChange={(e) => setBcPrefix(e.target.value)}
                placeholder="vip-"
                required={!bcRandomSuffix}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.clients.bulkCount}</label>
              <Input
                dir="ltr"
                type="number"
                min={1}
                max={200}
                value={bcCount}
                onChange={(e) => setBcCount(e.target.value)}
                required
              />
            </div>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-hairline bg-subtle/50 px-3 py-2">
            <div className="flex items-center gap-2">
              <Switch checked={bcRandomSuffix} onChange={setBcRandomSuffix} />
              <span className="text-xs text-ink">{t.clients.bulkRandomSuffix}</span>
            </div>
            {!bcRandomSuffix && (
              <div className="flex items-center gap-2 text-xs">
                <span className="text-inkMuted">{t.clients.bulkStartNum}:</span>
                <Input
                  dir="ltr"
                  type="number"
                  min={1}
                  className="h-7 w-16 font-mono text-xs"
                  value={bcStartNum}
                  onChange={(e) => setBcStartNum(e.target.value)}
                />
                <span className="text-inkMuted">{t.clients.bulkZeroPad}:</span>
                <Input
                  dir="ltr"
                  type="number"
                  min={0}
                  max={6}
                  className="h-7 w-14 font-mono text-xs"
                  value={bcZeroPad}
                  onChange={(e) => setBcZeroPad(e.target.value)}
                />
              </div>
            )}
          </div>
          <div className="text-[11px] text-inkMuted" dir="ltr">
            {t.clients.bulkPreview}:{' '}
            <span className="font-mono text-ink">
              {bcRandomSuffix
                ? `${bcPrefix || 'user-'}a1b2c3, ${bcPrefix || 'user-'}d4e5f6...`
                : `${bcPrefix}${String(Math.max(1, Math.trunc(Number(bcStartNum) || 1))).padStart(Math.max(0, Math.trunc(Number(bcZeroPad) || 0)), '0')}, ${bcPrefix}${String(Math.max(1, Math.trunc(Number(bcStartNum) || 1)) + 1).padStart(Math.max(0, Math.trunc(Number(bcZeroPad) || 0)), '0')}...`}
            </span>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <div className="mb-1 flex items-center justify-between">
                <label className="text-xs font-medium text-inkSecondary">{t.clients.trafficLimitGB}</label>
                <label className="flex items-center gap-1.5 text-[11px] text-inkMuted">
                  <Switch checked={bcUnlimited} onChange={setBcUnlimited} />
                  <span>{t.unlimited}</span>
                </label>
              </div>
              {!bcUnlimited && (
                <UnitInput
                  unit="GB"
                  type="number"
                  min={0}
                  step="0.5"
                  value={bcTrafficGB}
                  onChange={(e) => setBcTrafficGB(e.target.value)}
                />
              )}
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.clients.maxDevices}</label>
              <Input
                dir="ltr"
                type="number"
                min={1}
                max={10}
                value={bcMaxDevices}
                onChange={(e) => setBcMaxDevices(e.target.value)}
              />
            </div>
          </div>

          <div className="space-y-2">
            <label className="block text-xs font-medium text-inkSecondary">{t.clients.expiry}</label>
            <div className="flex flex-wrap items-center gap-2">
              <SegmentedControl
                value={bcExpiryMode}
                onChange={(v) => setBcExpiryMode(v as 'days' | 'on_hold' | 'never')}
                options={[
                  { value: 'days', label: t.clients.bulkExpiryDays },
                  { value: 'on_hold', label: t.clients.onHold },
                  { value: 'never', label: t.clients.bulkNever },
                ]}
              />
              {bcExpiryMode !== 'never' && (
                <div className="w-32">
                  <UnitInput
                    unit={t.clients.unitDays}
                    type="number"
                    min={1}
                    value={bcExpiryDays}
                    onChange={(e) => setBcExpiryDays(e.target.value)}
                  />
                </div>
              )}
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.clients.selectGroup}</label>
              <Select
                value={bcGroupId}
                onChange={setBcGroupId}
                options={[
                  { value: '', label: t.clients.noGroup },
                  ...groups.map((g) => ({ value: String(g.id), label: g.name })),
                ]}
              />
            </div>
            <div className="flex items-end pb-1">
              <label className="flex items-center gap-2 text-xs text-ink">
                <Switch checked={bcEnabled} onChange={setBcEnabled} />
                <span>{t.enabled}</span>
              </label>
            </div>
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.clients.selectInbounds}</label>
            <InboundMultiPicker
              inbounds={inbounds}
              selectedIds={bcInboundIds}
              onChange={setBcInboundIds}
              selectAllLabel={t.clients.selectAll}
              clearAllLabel={t.clients.clearAll}
              selectedLabel={t.clients.inboundsSelected}
            />
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.clients.noteLabel}</label>
            <Input value={bcNote} onChange={(e) => setBcNote(e.target.value)} placeholder={t.clients.notePlaceholder} />
          </div>

          <div className="flex justify-end gap-2">
            <Button type="button" variant="secondary" onClick={() => setBulkCreateOpen(false)}>
              {t.cancel}
            </Button>
            <Button type="submit" disabled={bulkCreateMutation.isPending}>
              {bulkCreateMutation.isPending ? t.loading : t.clients.bulkCreateSubmit}
            </Button>
          </div>
        </form>
      </Modal>

      <Modal
        open={bcResult !== null}
        size="lg"
        title={t.clients.bulkResultTitle.replace('{count}', String(bcResult?.count ?? 0))}
        onClose={() => setBcResult(null)}
      >
        {bcResult && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="sm"
                onClick={async () => {
                  await copyToClipboard(bcResult.txt);
                  setBcCopiedAll(true);
                  setTimeout(() => setBcCopiedAll(false), 2000);
                }}
              >
                {bcCopiedAll ? <Check size={14} /> : <Copy size={14} />}
                {bcCopiedAll ? t.copied : t.clients.copyAllSubLinks}
              </Button>
              <Button
                size="sm"
                variant="secondary"
                onClick={() => {
                  const blob = new Blob([bcResult.txt], { type: 'text/plain;charset=utf-8' });
                  const url = URL.createObjectURL(blob);
                  const a = document.createElement('a');
                  a.href = url;
                  a.download = `mixgate-clients-${bcResult.count}.txt`;
                  a.click();
                  URL.revokeObjectURL(url);
                }}
              >
                <DownloadSimple size={14} />
                {t.clients.downloadTxt}
              </Button>
              <Button
                size="sm"
                variant="secondary"
                onClick={() => {
                  const blob = new Blob([bcResult.csv], { type: 'text/csv;charset=utf-8' });
                  const url = URL.createObjectURL(blob);
                  const a = document.createElement('a');
                  a.href = url;
                  a.download = `mixgate-clients-${bcResult.count}.csv`;
                  a.click();
                  URL.revokeObjectURL(url);
                }}
              >
                <DownloadSimple size={14} />
                {t.clients.downloadCsv}
              </Button>
            </div>
            <div className="max-h-80 overflow-y-auto rounded-lg border border-hairline">
              <table className="w-full text-start text-xs">
                <thead>
                  <tr className="h-8 border-b border-hairline bg-inset text-[11px] uppercase text-inkMuted">
                    <th className="px-3 text-start">{t.clients.bulkUsername}</th>
                    <th className="px-3 text-start">{t.clients.subLink}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-hairline">
                  {bcResult.clients.map((item) => (
                    <tr key={item.id} className="h-9">
                      <td className="px-3 font-medium text-ink">{item.email_or_name}</td>
                      <td dir="ltr" className="px-3 font-mono text-[11px] text-inkSecondary">
                        <span className="block max-w-md truncate">{item.sub_url}</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="flex justify-end">
              <Button variant="secondary" onClick={() => setBcResult(null)}>
                {t.close}
              </Button>
            </div>
          </div>
        )}
      </Modal>

      <Modal open={exportModalOpen} size="lg" title={t.clients.exportTitle} onClose={() => setExportModalOpen(false)}>
        {exportData && (
          <div className="space-y-4">
            {exportData.configs.length > 1 && (
              <div className="flex flex-wrap gap-1.5 border-b border-hairline pb-3">
                {exportData.configs.map((cfg, idx) => (
                  <button
                    key={`${cfg.inbound_id ?? ''}-${cfg.host_id ?? idx}-${cfg.label}`}
                    type="button"
                    onClick={() => setExportIndex(idx)}
                    className={cn(
                      'inline-flex items-center gap-1.5 rounded-[4px] border px-2.5 py-1.5 text-xs font-medium transition-colors',
                      exportIndex === idx
                        ? 'border-accent bg-accent text-accentFg'
                        : 'border-[var(--border-sharp)] bg-subtle text-inkSecondary hover:border-hairlineHover hover:text-ink',
                    )}
                  >
                    <span>{cfg.label}</span>
                    {cfg.is_remote && (
                      <span
                        className={cn(
                          'rounded-[2px] px-1 py-0.5 text-[10px] font-semibold',
                          exportIndex === idx
                            ? 'bg-accentFg/15 text-accentFg'
                            : 'bg-accent/15 text-accent',
                        )}
                      >
                        {cfg.remote_panel_type === '3xui' ? '3x-ui' : 'MixGate'}
                      </span>
                    )}
                    {cfg.address && (
                      <span
                        dir="ltr"
                        className={cn(
                          'font-mono text-[10px]',
                          exportIndex === idx ? 'text-accentFg/80' : 'text-inkMuted',
                        )}
                      >
                        {cfg.address}
                        {cfg.port ? `:${cfg.port}` : ''}
                      </span>
                    )}
                  </button>
                ))}
              </div>
            )}

            {(exportData.remote_bindings ?? []).length > 0 && (
              <div className="rounded-md border border-teal-500/25 bg-teal-500/5 px-3 py-2 text-xs">
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="font-semibold text-teal-700 dark:text-teal-300">
                    {t.nodes.linkedRemoteConfigs}
                  </span>
                  <Badge tone="emerald">{exportData.remote_bindings?.length}</Badge>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {(exportData.remote_bindings ?? []).map((b) => (
                    <Badge key={b.id} tone="neutral">
                      {b.node_panel_name} · {b.remote_email}
                    </Badge>
                  ))}
                </div>
              </div>
            )}

            {activeConfig && (() => {
              const proto =
                (activeConfig.is_remote ? activeConfig.remote_protocol : activeConfig.protocol) ||
                exportData.protocol;
              const isWG = !activeConfig.is_remote && (proto === 'wireguard' || proto === 'amneziawg');
              const isOvpn = !activeConfig.is_remote && proto === 'openvpn';
              const isMobileConfig =
                !activeConfig.is_remote && activeConfig.filename.toLowerCase().endsWith('.mobileconfig');
              const canDownloadFile = isWG || isOvpn || isMobileConfig;
              const downloadLabel = isOvpn ? t.clients.downloadOvpn : isWG ? t.clients.downloadConf : t.download;

              let securityLabel = (exportData.security || '').toUpperCase();
              let networkLabel = (exportData.network || '').toUpperCase();
              let missingRealityKey = false;
              if (activeConfig.share_uri && activeConfig.share_uri.includes('?')) {
                try {
                  const parsed = new URL(activeConfig.share_uri);
                  const secQ = parsed.searchParams.get('security');
                  const typeQ = parsed.searchParams.get('type');
                  if (secQ) securityLabel = secQ.toUpperCase();
                  if (typeQ) networkLabel = typeQ.toUpperCase();
                  if (secQ === 'reality' && (!parsed.searchParams.get('pbk') || !parsed.searchParams.get('sni'))) {
                    missingRealityKey = true;
                  }
                } catch {
                }
              }
              const warnings = [...(exportData.warnings ?? [])];
              if (missingRealityKey && warnings.length === 0) {
                warnings.push(t.clients.missingRealityKeysWarn);
              }

              return (
                <div className="space-y-3">
                  <div className="mg-sharp flex flex-wrap items-center justify-between gap-2 bg-inset px-3 py-2 text-xs">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge tone="emerald">{String(proto).toUpperCase()}</Badge>
                      {securityLabel && securityLabel !== 'NONE' && (
                        <Badge tone={securityLabel === 'REALITY' ? 'amber' : 'neutral'}>{securityLabel}</Badge>
                      )}
                      {securityLabel === 'NONE' && <Badge tone="neutral">NONE</Badge>}
                      {networkLabel && <Badge tone="neutral">{networkLabel}</Badge>}
                      {activeConfig.label && (
                        <span className="ms-1 font-medium text-ink">{activeConfig.label}</span>
                      )}
                    </div>
                    {activeConfig.address && (
                      <span dir="ltr" className="font-mono text-ok">
                        {activeConfig.address}
                        {activeConfig.port ? `:${activeConfig.port}` : ''}
                      </span>
                    )}
                  </div>

                  {warnings.length > 0 && (
                    <div className="mg-sharp flex items-start gap-2 border-warn/35 bg-warn/10 px-3 py-2 text-xs text-warn">
                      <Warning size={15} className="mt-0.5 shrink-0" />
                      <div className="space-y-0.5">
                        {warnings.map((w, idx) => (
                          <div key={idx}>{w}</div>
                        ))}
                      </div>
                    </div>
                  )}

                  {qrUrl && (
                    <div className="mg-sharp flex justify-center bg-subtle p-4">
                      <img src={qrUrl} alt="Client QR" className="h-52 w-52 rounded-md bg-white p-2" />
                    </div>
                  )}

                  <div className="space-y-2">
                    <pre
                      dir="ltr"
                      className="mg-sharp max-h-40 overflow-auto bg-inset p-3 font-mono text-[11px] leading-relaxed text-ink whitespace-pre-wrap break-all"
                    >
                      {activeConfig.content}
                    </pre>
                    <div className="flex flex-wrap justify-end gap-2">
                      <Button
                        size="sm"
                        variant={copiedKey === 'cfg' ? 'primary' : 'secondary'}
                        onClick={() => handleCopy('cfg', activeConfig.content)}
                      >
                        {copiedKey === 'cfg' ? <Check size={14} /> : <Copy size={14} />}
                        {copiedKey === 'cfg' ? t.copied : t.copy}
                      </Button>
                      {canDownloadFile && (
                        <Button
                          size="sm"
                          variant="primary"
                          onClick={() => handleDownload(activeConfig.filename, activeConfig.content, isWG)}
                        >
                          <DownloadSimple size={14} />
                          {downloadLabel}
                        </Button>
                      )}
                    </div>
                  </div>
                </div>
              );
            })()}

            <div className="border-t border-hairline pt-3">
              <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.clients.subLink}</label>
              <div className="flex flex-wrap gap-2">
                <Input
                  dir="ltr"
                  readOnly
                  value={exportData.sub_url}
                  className="min-w-[220px] flex-1 font-mono text-xs"
                />
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => handleCopy('sub', exportData.sub_url)}
                >
                  {copiedKey === 'sub' ? (
                    <Check size={14} className="text-accent" />
                  ) : (
                    <Copy size={14} />
                  )}
                  {copiedKey === 'sub' ? t.copied : t.clients.copySubLink}
                </Button>
                <a
                  href={exportData.sub_page_url || `${exportData.sub_url}?format=html`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex h-8 items-center justify-center gap-1.5 rounded-[4px] border border-transparent bg-accent px-3 text-xs font-medium text-accentFg transition-colors hover:bg-accentHover"
                >
                  <ArrowSquareOut size={14} />
                  {t.clients.openSubPage}
                </a>
              </div>
            </div>
          </div>
        )}
      </Modal>

      <ClientInfoDrawer
        client={infoClient}
        onClose={() => setInfoClientId(null)}
        onEdit={(cl) => {
          setInfoClientId(null);
          openEdit(cl);
        }}
        onToggle={(cl) => toggleMutation.mutate(cl.id)}
        onResetTraffic={(cl) => resetMutation.mutate(cl.id)}
        onAddDays={(cl, days) =>
          bulkMutation.mutate({
            action: 'adjust_expiry',
            client_ids: [cl.id],
            days,
          })
        }
        canEdit={canEdit}
      />
    </div>
  );
}
