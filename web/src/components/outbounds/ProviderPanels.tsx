import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  CheckCircle,
  CloudArrowDown,
  DownloadSimple,
  Globe,
  Key,
  MagnifyingGlass,
  ShieldCheck,
  Trash,
  WarningCircle,
} from '../icons';
import { api, localizedErrorMessage } from '../../lib/api';
import { useI18n } from '../../i18n/I18nContext';
import { cn } from '../../lib/utils';
import type { OutboundImportPreviewItem, VPNProviderServer } from '../../types';
import { Badge, Button, Input } from '../ui/Primitives';
import { Select, type SelectOption } from '../ui/Select';
import { Checkbox, Switch } from '../ui/Controls';
import { FileDropButton } from '../ui/FileDropButton';
import { useConfirm } from '../ui/ConfirmModal';
import {
  AUTO_PROVIDER_IDS,
  IMPORT_PRESET_IDS,
  flagEmoji,
  providerDisplayName,
} from './providerMeta';
import { TorCountrySelect } from './TorCountrySelect';
import { TOR_COUNTRIES } from './torCountries';

interface ProviderPanelsProps {
  nodeOptions: SelectOption[];
  defaultNodeId: string;
}

function errorText(err: unknown, fallback: string): string {
  return localizedErrorMessage(err, fallback);
}

function SectionHeader({ title, desc }: { title: string; desc: string }) {
  return (
    <div>
      <div className="flex items-center gap-1.5 text-sm font-semibold text-ink">
        <ShieldCheck size={16} className="text-accent" />
        <span>{title}</span>
      </div>
      <p className="mt-1 text-xs leading-relaxed text-inkMuted">{desc}</p>
    </div>
  );
}

function ResultBlock({
  createdCount,
  errors,
}: {
  createdCount: number | null;
  errors: string[];
}) {
  const { t } = useI18n();
  if (createdCount === null && errors.length === 0) return null;
  return (
    <div className="space-y-2">
      {createdCount !== null && createdCount > 0 && (
        <div className="mg-sharp flex items-center gap-1.5 border-ok/35 bg-ok/10 px-3 py-2 text-xs font-medium text-ok">
          <CheckCircle size={14} />
          <span>{t.outbounds.batchCreated.replace('{count}', String(createdCount))}</span>
        </div>
      )}
      {errors.length > 0 && (
        <div className="mg-sharp border-bad/35 bg-bad/10 px-3 py-2 text-xs text-bad">
          <div className="mb-1 flex items-center gap-1.5 font-medium">
            <WarningCircle size={14} />
            <span>{t.outbounds.batchErrors.replace('{count}', String(errors.length))}</span>
          </div>
          <ul className="max-h-32 space-y-0.5 overflow-y-auto" dir="ltr">
            {errors.map((line, idx) => (
              <li key={idx} className="break-words font-mono text-[11px]">
                {line}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

export function CommercialVpnPanel({ nodeOptions, defaultNodeId }: ProviderPanelsProps) {
  const { t } = useI18n();
  const confirm = useConfirm();
  const queryClient = useQueryClient();

  const [provider, setProvider] = useState<string>('nordvpn');
  const [nodeId, setNodeId] = useState(defaultNodeId);
  const [accountId, setAccountId] = useState('');
  const [secret, setSecret] = useState('');
  const [saveAccount, setSaveAccount] = useState(false);
  const [accountName, setAccountName] = useState('');
  const [servers, setServers] = useState<VPNProviderServer[]>([]);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [search, setSearch] = useState('');
  const [autoError, setAutoError] = useState('');
  const [autoResult, setAutoResult] = useState<{ created: number; errors: string[] } | null>(null);
  const [accountNotice, setAccountNotice] = useState('');

  const [preset, setPreset] = useState<string>('airvpn');
  const [importNodeId, setImportNodeId] = useState(defaultNodeId);
  const [importFile, setImportFile] = useState<File | null>(null);
  const [pasteText, setPasteText] = useState('');
  const [previewItems, setPreviewItems] = useState<OutboundImportPreviewItem[]>([]);
  const [selectedIndexes, setSelectedIndexes] = useState<number[]>([]);
  const [importError, setImportError] = useState('');
  const [importResult, setImportResult] = useState<{ created: number; errors: string[] } | null>(
    null,
  );

  const providersQuery = useQuery({
    queryKey: ['vpn-providers'],
    queryFn: api.listVPNProviders,
  });
  const accounts = useMemo(
    () => (providersQuery.data?.accounts ?? []).filter((a) => a.provider === provider),
    [providersQuery.data, provider],
  );

  const secretLabel =
    provider === 'nordvpn'
      ? t.outbounds.secretNordvpn
      : provider === 'surfshark'
        ? t.outbounds.secretSurfshark
        : t.outbounds.secretMullvad;
  const secretHint =
    provider === 'nordvpn'
      ? t.outbounds.secretNordvpnHint
      : provider === 'surfshark'
        ? t.outbounds.secretSurfsharkHint
        : t.outbounds.secretMullvadHint;

  const presetHints: Record<string, string> = {
    airvpn: t.outbounds.hintAirvpn,
    hideme: t.outbounds.hintHideme,
    cryptostorm: t.outbounds.hintCryptostorm,
    trustzone: t.outbounds.hintTrustzone,
    xeovo: t.outbounds.hintXeovo,
    k1vpn: t.outbounds.hintK1vpn,
    protonvpn: t.outbounds.hintProtonvpn,
    windscribe: t.outbounds.hintWindscribe,
    generic: t.outbounds.hintGeneric,
  };

  const filteredServers = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return servers;
    return servers.filter((srv) =>
      [srv.country_name, srv.country_code, srv.city, srv.hostname, srv.tag, srv.endpoint]
        .join(' ')
        .toLowerCase()
        .includes(q),
    );
  }, [servers, search]);

  const credentialPayload = () =>
    accountId
      ? { account_id: Number(accountId) }
      : {
          secret: secret.trim(),
          ...(saveAccount
            ? { save_account: true, account_name: accountName.trim() || providerDisplayName(provider) }
            : {}),
        };

  const catalogMutation = useMutation({
    mutationFn: () => api.fetchVPNProviderCatalog(provider, credentialPayload()),
    onSuccess: (res) => {
      setServers(res.servers ?? []);
      setSelectedIds([]);
      setSearch('');
      setAutoError('');
      setAutoResult(null);
      if (res.account) {
        queryClient.invalidateQueries({ queryKey: ['vpn-providers'] });
        setAccountId(String(res.account.id));
        setSecret('');
        setSaveAccount(false);
      }
    },
    onError: (err) => setAutoError(errorText(err, t.outbounds.secretRequired)),
  });

  const createMutation = useMutation({
    mutationFn: () =>
      api.createVPNProviderOutbounds(provider, {
        node_id: Number(nodeId),
        ...credentialPayload(),
        server_ids: selectedIds,
      }),
    onSuccess: (res) => {
      setAutoResult({
        created: res.count ?? res.created?.length ?? 0,
        errors: (res.errors ?? []).map((e) => `${e.server_id}: ${e.error}`),
      });
      setAutoError('');
      setSelectedIds([]);
      setSecret('');
      setSaveAccount(false);
      queryClient.invalidateQueries({ queryKey: ['outbounds'] });
      queryClient.invalidateQueries({ queryKey: ['vpn-providers'] });
    },
    onError: (err) => setAutoError(errorText(err, t.outbounds.secretRequired)),
  });

  const deleteAccountMutation = useMutation({
    mutationFn: (id: number) => api.deleteVPNProviderAccount(id),
    onSuccess: () => {
      setAccountId('');
      setAccountNotice(t.outbounds.accountDeleted);
      queryClient.invalidateQueries({ queryKey: ['vpn-providers'] });
    },
    onError: (err) => setAutoError(errorText(err, t.outbounds.secretRequired)),
  });

  const previewMutation = useMutation({
    mutationFn: () =>
      api.previewOutboundImport(
        importFile
          ? { provider: preset, file: importFile }
          : { provider: preset, filename: 'pasted.conf', content: pasteText },
      ),
    onSuccess: (res) => {
      const items = res.items ?? [];
      setPreviewItems(items);
      setSelectedIndexes(items.filter((item) => item.valid).map((item) => item.index));
      setImportError('');
      setImportResult(null);
    },
    onError: (err) => setImportError(errorText(err, t.outbounds.importFileRequired)),
  });

  const importMutation = useMutation({
    mutationFn: () =>
      api.importOutbounds({
        provider: preset,
        node_id: Number(importNodeId),
        selected_indexes: selectedIndexes,
        ...(importFile
          ? { file: importFile }
          : { filename: 'pasted.conf', content: pasteText }),
      }),
    onSuccess: (res) => {
      setImportResult({
        created: res.count ?? res.created?.length ?? 0,
        errors: (res.errors ?? []).map(
          (e) => `${e.filename || e.tag || e.index || ''}: ${e.error}`,
        ),
      });
      setImportError('');
      setSelectedIndexes([]);
      setPasteText('');
      setImportFile(null);
      setPreviewItems([]);
      queryClient.invalidateQueries({ queryKey: ['outbounds'] });
    },
    onError: (err) => setImportError(errorText(err, t.outbounds.importFileRequired)),
  });

  const handleProviderChange = (next: string) => {
    setProvider(next);
    setAccountId('');
    setSecret('');
    setSaveAccount(false);
    setAccountName('');
    setServers([]);
    setSelectedIds([]);
    setSearch('');
    setAutoError('');
    setAutoResult(null);
    setAccountNotice('');
  };

  const handlePresetChange = (next: string) => {
    setPreset(next);
    setPreviewItems([]);
    setSelectedIndexes([]);
    setImportError('');
    setImportResult(null);
  };

  const toggleServer = (id: string) =>
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));

  const togglePreviewItem = (item: OutboundImportPreviewItem) => {
    if (!item.valid) return;
    setSelectedIndexes((prev) =>
      prev.includes(item.index) ? prev.filter((x) => x !== item.index) : [...prev, item.index],
    );
  };

  const credentialsReady = Boolean(accountId) || secret.trim().length > 0;

  return (
    <div className="space-y-5">
      <div>
        <h4 className="text-sm font-semibold text-ink">{t.outbounds.commercialTitle}</h4>
        <p className="mt-1 text-xs leading-relaxed text-inkMuted">{t.outbounds.commercialDesc}</p>
      </div>

      <div className="mg-sharp space-y-3.5 bg-inset p-3.5">
        <SectionHeader title={t.outbounds.autoApiTitle} desc={t.outbounds.autoApiDesc} />

        <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
          {AUTO_PROVIDER_IDS.map((id) => (
            <button
              key={id}
              type="button"
              onClick={() => handleProviderChange(id)}
              className={cn(
                'mg-sharp flex items-center justify-between gap-2 px-3 py-2.5 text-start transition-colors',
                provider === id
                  ? 'border-accent bg-accent/10 text-ink'
                  : 'bg-subtle text-inkSecondary hover:border-hairlineHover hover:text-ink',
              )}
            >
              <span className="text-xs font-semibold">{providerDisplayName(id)}</span>
              <CloudArrowDown size={15} className={provider === id ? 'text-accent' : 'text-inkMuted'} />
            </button>
          ))}
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.node}</label>
            <Select value={nodeId} onChange={setNodeId} options={nodeOptions} />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">
              {t.outbounds.savedAccount}
            </label>
            <div className="flex items-center gap-1.5">
              <Select
                className="min-w-0 flex-1"
                value={accountId}
                onChange={(v) => {
                  setAccountId(v);
                  setAutoError('');
                }}
                options={[
                  { value: '', label: t.outbounds.useNewSecret },
                  ...accounts.map((a) => ({ value: String(a.id), label: a.name })),
                ]}
                placeholder={t.outbounds.noSavedAccounts}
              />
              {accountId && (
                <Button
                  variant="danger"
                  size="sm"
                  title={t.outbounds.deleteAccount}
                  disabled={deleteAccountMutation.isPending}
                  onClick={async () => {
                    if (await confirm(t.outbounds.deleteAccountConfirm)) {
                      deleteAccountMutation.mutate(Number(accountId));
                    }
                  }}
                >
                  <Trash size={14} />
                </Button>
              )}
            </div>
            {accounts.length === 0 && (
              <p className="mt-1 text-[11px] text-inkMuted">{t.outbounds.noSavedAccounts}</p>
            )}
            {accountNotice && <p className="mt-1 text-[11px] font-medium text-ok">{accountNotice}</p>}
          </div>
        </div>

        {!accountId && (
          <div className="space-y-3">
            <div>
              <label className="mb-1 flex items-center gap-1.5 text-xs font-medium text-inkSecondary">
                <Key size={13} />
                {secretLabel}
              </label>
              <Input
                dir="ltr"
                type="password"
                className="font-mono text-xs"
                value={secret}
                onChange={(e) => setSecret(e.target.value)}
                autoComplete="off"
              />
              <p className="mt-1 text-[11px] leading-relaxed text-inkMuted">{secretHint}</p>
            </div>
            <div className="flex flex-wrap items-end gap-3">
              <Switch
                checked={saveAccount}
                onChange={setSaveAccount}
                label={t.outbounds.saveAccount}
              />
              {saveAccount && (
                <div className="min-w-48 flex-1">
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.outbounds.accountName}
                  </label>
                  <Input
                    value={accountName}
                    onChange={(e) => setAccountName(e.target.value)}
                    placeholder={t.outbounds.accountNamePlaceholder}
                  />
                </div>
              )}
            </div>
          </div>
        )}

        {autoError && (
          <div className="mg-sharp border-bad/35 bg-bad/10 px-3 py-2 text-xs text-bad">{autoError}</div>
        )}

        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            disabled={!credentialsReady || catalogMutation.isPending}
            onClick={() => {
              if (!credentialsReady) {
                setAutoError(t.outbounds.secretRequired);
                return;
              }
              catalogMutation.mutate();
            }}
          >
            <CloudArrowDown size={14} className={cn(catalogMutation.isPending && 'animate-pulse')} />
            {catalogMutation.isPending ? t.outbounds.fetchingServers : t.outbounds.fetchServers}
          </Button>
          {servers.length > 0 && (
            <span className="text-xs text-inkMuted">
              {t.outbounds.serversFound.replace('{count}', String(servers.length))}
            </span>
          )}
        </div>

        {servers.length > 0 && (
          <div className="space-y-2.5">
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
              <div className="relative min-w-0 flex-1">
                <MagnifyingGlass
                  size={14}
                  className="pointer-events-none absolute start-2.5 top-1/2 -translate-y-1/2 text-inkMuted"
                />
                <Input
                  className="ps-8 text-xs"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder={t.outbounds.searchServers}
                />
              </div>
              <div className="flex shrink-0 items-center gap-1.5">
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() =>
                    setSelectedIds((prev) =>
                      [...new Set([...prev, ...filteredServers.map((srv) => srv.id)])].slice(0, 200),
                    )
                  }
                >
                  {t.outbounds.selectAll}
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() =>
                    setSelectedIds((prev) =>
                      prev.filter((id) => !filteredServers.some((srv) => srv.id === id)),
                    )
                  }
                >
                  {t.outbounds.selectNone}
                </Button>
              </div>
            </div>

            <div className="mg-sharp max-h-80 space-y-1 overflow-y-auto bg-subtle/50 p-1.5">
              {filteredServers.length === 0 ? (
                <p className="px-2 py-4 text-center text-xs text-inkMuted">
                  {t.outbounds.noServersMatch}
                </p>
              ) : (
                filteredServers.slice(0, 400).map((srv) => {
                  const checked = selectedIds.includes(srv.id);
                  return (
                    <div
                      key={srv.id}
                      onClick={() => toggleServer(srv.id)}
                      className={cn(
                        'flex cursor-pointer items-center gap-2.5 rounded-[4px] px-2.5 py-2 transition-colors',
                        checked ? 'bg-accent/10' : 'hover:bg-subtle',
                      )}
                    >
                      <Checkbox checked={checked} onChange={() => toggleServer(srv.id)} />
                      <span className="shrink-0 text-base leading-none">
                        {flagEmoji(srv.country_code) || '🌐'}
                      </span>
                      <span className="min-w-0 flex-1">
                        <span className="block truncate text-xs font-medium text-ink">
                          {srv.country_name || srv.country_code}
                          {srv.city ? ` · ${srv.city}` : ''}
                        </span>
                        <span dir="ltr" className="block truncate text-start font-mono text-[11px] text-inkMuted">
                          {srv.hostname || srv.endpoint || srv.tag}
                        </span>
                      </span>
                      {srv.load !== null && srv.load !== undefined && (
                        <Badge tone={srv.load >= 80 ? 'rose' : srv.load >= 50 ? 'amber' : 'emerald'}>
                          {t.outbounds.loadLabel.replace('{count}', String(Math.round(srv.load)))}
                        </Badge>
                      )}
                    </div>
                  );
                })
              )}
            </div>
            {filteredServers.length > 400 && (
              <p className="text-[11px] text-inkMuted">
                {t.outbounds.showingFirst.replace('{count}', '400')}
              </p>
            )}

            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs text-inkMuted">
                {t.outbounds.selectedCount.replace('{count}', String(selectedIds.length))}
              </span>
              <Button
                size="sm"
                disabled={selectedIds.length === 0 || !nodeId || createMutation.isPending}
                onClick={() => {
                  if (!nodeId) {
                    setAutoError(t.outbounds.nodeRequired);
                    return;
                  }
                  createMutation.mutate();
                }}
              >
                <DownloadSimple size={14} />
                {createMutation.isPending
                  ? t.outbounds.creatingOutbounds
                  : t.outbounds.createSelected.replace('{count}', String(selectedIds.length))}
              </Button>
            </div>
          </div>
        )}

        {autoResult && <ResultBlock createdCount={autoResult.created} errors={autoResult.errors} />}
      </div>

      <div className="mg-sharp space-y-3.5 bg-inset p-3.5">
        <SectionHeader title={t.outbounds.importTitle} desc={t.outbounds.importDesc} />

        <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
          {IMPORT_PRESET_IDS.map((id) => (
            <button
              key={id}
              type="button"
              onClick={() => handlePresetChange(id)}
              className={cn(
                'mg-sharp px-3 py-2.5 text-start transition-colors',
                preset === id
                  ? 'border-accent bg-accent/10'
                  : 'bg-subtle hover:border-hairlineHover',
              )}
            >
              <span className="block text-xs font-semibold text-ink">
                {id === 'generic' ? t.outbounds.customWireguard : providerDisplayName(id)}
              </span>
              <span className="mt-1 block text-[11px] leading-snug text-inkMuted">
                {presetHints[id]}
              </span>
            </button>
          ))}
        </div>

        <div>
          <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.node}</label>
          <Select value={importNodeId} onChange={setImportNodeId} options={nodeOptions} />
        </div>

        <FileDropButton
          variant="dropzone"
          accept=".conf,.zip,text/plain,application/zip"
          label={t.outbounds.dropConfigLabel}
          hint={t.outbounds.dropConfigHint}
          selectedName={importFile?.name}
          onFileSelect={(file) => {
            setImportFile(file);
            if (file) setPasteText('');
            setPreviewItems([]);
            setSelectedIndexes([]);
            setImportResult(null);
            setImportError('');
          }}
        />

        <div>
          <label className="mb-1 block text-xs font-medium text-inkSecondary">
            {t.outbounds.pasteConfigLabel}
          </label>
          <textarea
            dir="ltr"
            rows={4}
            value={pasteText}
            onChange={(e) => {
              setPasteText(e.target.value);
              if (e.target.value) setImportFile(null);
              setPreviewItems([]);
              setSelectedIndexes([]);
              setImportResult(null);
            }}
            placeholder={t.outbounds.pasteConfigPlaceholder}
            className="mg-sharp w-full bg-subtle px-3 py-2 font-mono text-xs text-ink placeholder:text-inkMuted focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent"
          />
        </div>

        {importError && (
          <div className="mg-sharp border-bad/35 bg-bad/10 px-3 py-2 text-xs text-bad">
            {importError}
          </div>
        )}

        <Button
          variant="secondary"
          size="sm"
          disabled={(!importFile && !pasteText.trim()) || previewMutation.isPending}
          onClick={() => {
            if (!importFile && !pasteText.trim()) {
              setImportError(t.outbounds.importFileRequired);
              return;
            }
            previewMutation.mutate();
          }}
        >
          <Globe size={14} className={cn(previewMutation.isPending && 'animate-pulse')} />
          {previewMutation.isPending ? t.outbounds.previewingImport : t.outbounds.previewImport}
        </Button>

        {previewItems.length > 0 && (
          <div className="space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs text-inkMuted">
                {t.outbounds.previewItems.replace('{count}', String(previewItems.length))}
              </span>
              <div className="flex items-center gap-1.5">
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() =>
                    setSelectedIndexes(previewItems.filter((i) => i.valid).map((i) => i.index))
                  }
                >
                  {t.outbounds.selectAll}
                </Button>
                <Button variant="secondary" size="sm" onClick={() => setSelectedIndexes([])}>
                  {t.outbounds.selectNone}
                </Button>
              </div>
            </div>
            <div className="mg-sharp max-h-80 space-y-1 overflow-y-auto bg-subtle/50 p-1.5">
              {previewItems.map((item) => {
                const checked = selectedIndexes.includes(item.index);
                return (
                  <div
                    key={item.index}
                    onClick={() => togglePreviewItem(item)}
                    className={cn(
                      'flex items-center gap-2.5 rounded-[4px] px-2.5 py-2 transition-colors',
                      item.valid ? 'cursor-pointer' : 'opacity-70',
                      checked ? 'bg-accent/10' : item.valid && 'hover:bg-subtle',
                    )}
                  >
                    <Checkbox
                      checked={checked}
                      disabled={!item.valid}
                      onChange={() => togglePreviewItem(item)}
                    />
                    <span className="shrink-0 text-base leading-none">
                      {flagEmoji(item.country_code) || '🌐'}
                    </span>
                    <span className="min-w-0 flex-1">
                      <span dir="ltr" className="block truncate text-start font-mono text-xs font-medium text-ink">
                        {item.tag || item.filename}
                      </span>
                      <span className="block truncate text-[11px] text-inkMuted">
                        {[item.country_name, item.city, item.endpoint].filter(Boolean).join(' · ')}
                      </span>
                      {!item.valid && item.error && (
                        <span className="block break-words text-[11px] text-bad">{item.error}</span>
                      )}
                    </span>
                    {item.has_preshared_key && (
                      <Badge tone="neutral">{t.outbounds.presharedKeyBadge}</Badge>
                    )}
                    {!item.valid && <Badge tone="rose">{t.outbounds.invalidConfig}</Badge>}
                  </div>
                );
              })}
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs text-inkMuted">
                {t.outbounds.selectedCount.replace('{count}', String(selectedIndexes.length))}
              </span>
              <Button
                size="sm"
                disabled={selectedIndexes.length === 0 || !importNodeId || importMutation.isPending}
                onClick={() => {
                  if (!importNodeId) {
                    setImportError(t.outbounds.nodeRequired);
                    return;
                  }
                  importMutation.mutate();
                }}
              >
                <DownloadSimple size={14} />
                {importMutation.isPending
                  ? t.outbounds.importingSelected
                  : t.outbounds.importSelected.replace('{count}', String(selectedIndexes.length))}
              </Button>
            </div>
          </div>
        )}

        {importResult && (
          <ResultBlock createdCount={importResult.created} errors={importResult.errors} />
        )}
      </div>
    </div>
  );
}

export function TorOutboundPanel({ nodeOptions, defaultNodeId }: ProviderPanelsProps) {
  const { t, lang } = useI18n();
  const confirm = useConfirm();
  const queryClient = useQueryClient();
  const [nodeId, setNodeId] = useState(defaultNodeId);
  const [tag, setTag] = useState('tor');
  const [exitCountry, setExitCountry] = useState('');
  const [error, setError] = useState('');
  const [created, setCreated] = useState(false);
  const [selectedCountries, setSelectedCountries] = useState<string[]>([]);
  const [bulkSearch, setBulkSearch] = useState('');
  const [bulkError, setBulkError] = useState('');
  const [bulkResult, setBulkResult] = useState<{
    created: number;
    skipped: string[];
    errors: string[];
    capacity: number | null;
  } | null>(null);

  const sortedCountries = useMemo(
    () =>
      [...TOR_COUNTRIES].sort((a, b) =>
        (lang === 'fa' ? a.fa : a.en).localeCompare(lang === 'fa' ? b.fa : b.en, lang),
      ),
    [lang],
  );
  const filteredCountries = useMemo(() => {
    const q = bulkSearch.trim().toLowerCase();
    if (!q) return sortedCountries;
    return sortedCountries.filter((country) =>
      [country.code, country.en, country.fa].join(' ').toLowerCase().includes(q),
    );
  }, [bulkSearch, sortedCountries]);

  const createMutation = useMutation({
    mutationFn: () =>
      api.createOutbound({
        node_id: Number(nodeId),
        tag: tag.trim() || 'tor',
        protocol: 'tor',
        settings: { socksPort: 0, provider: 'tor', ...(exitCountry ? { exitCountry } : {}) },
        enabled: true,
      }),
    onSuccess: () => {
      setCreated(true);
      setError('');
      queryClient.invalidateQueries({ queryKey: ['outbounds'] });
    },
    onError: (err) => {
      setCreated(false);
      setError(errorText(err, t.outbounds.nodeRequired));
    },
  });

  const bulkMutation = useMutation({
    mutationFn: (all: boolean) =>
      api.createTorOutboundsBulk({
        node_id: Number(nodeId),
        tag_prefix: tag.trim() || 'tor',
        ...(all ? { all: true } : { exit_countries: selectedCountries }),
        enabled: true,
      }),
    onSuccess: (res) => {
      setBulkResult({
        created: res.created_count ?? res.count ?? res.created?.length ?? 0,
        skipped: (res.skipped ?? []).map(
          (item) =>
            `${item.exit_country || 'ANY'}: ${
              item.error === 'duplicate_in_request'
                ? t.outbounds.torBulkSkippedDuplicate
                : t.outbounds.torBulkSkippedExisting
            }${item.tag ? ` (${item.tag})` : ''}`,
        ),
        errors: (res.errors ?? []).map(
          (item) => `${item.exit_country || 'ANY'}: ${item.error || 'failed'}`,
        ),
        capacity: res.tor_capacity?.max_running_instances ?? null,
      });
      setBulkError('');
      setSelectedCountries([]);
      queryClient.invalidateQueries({ queryKey: ['outbounds'] });
    },
    onError: (err) => {
      setBulkResult(null);
      setBulkError(errorText(err, t.outbounds.nodeRequired));
    },
  });

  const toggleCountry = (code: string) =>
    setSelectedCountries((prev) =>
      prev.includes(code) ? prev.filter((x) => x !== code) : [...prev, code],
    );

  return (
    <div className="space-y-4">
      <div className="mg-sharp space-y-3 border-warn/30 bg-warn/5 p-3.5">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-sm font-semibold text-ink">Tor</span>
          <Badge tone="amber">{t.outbounds.torTcpOnly}</Badge>
        </div>
        <p className="text-xs leading-relaxed text-inkMuted">{t.outbounds.torNote}</p>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.node}</label>
            <Select value={nodeId} onChange={setNodeId} options={nodeOptions} />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">
              {t.outbounds.tag}
            </label>
            <Input
              dir="ltr"
              value={tag}
              onChange={(e) => setTag(e.target.value)}
              placeholder="tor"
            />
          </div>
        </div>
        <TorCountrySelect value={exitCountry} onChange={setExitCountry} />
        {error && (
          <div className="mg-sharp border-bad/35 bg-bad/10 px-3 py-2 text-xs text-bad">{error}</div>
        )}
        {created && (
          <div className="mg-sharp flex items-center gap-1.5 border-ok/35 bg-ok/10 px-3 py-2 text-xs font-medium text-ok">
            <CheckCircle size={14} />
            <span>{t.outbounds.torCreated}</span>
          </div>
        )}
        <Button
          size="sm"
          disabled={!nodeId || !tag.trim() || createMutation.isPending}
          onClick={() => createMutation.mutate()}
        >
          <Globe size={14} className={cn(createMutation.isPending && 'animate-pulse')} />
          {createMutation.isPending ? t.outbounds.torCreating : t.outbounds.torCreate}
        </Button>
      </div>

      <div className="mg-sharp space-y-3 bg-inset p-3.5">
        <SectionHeader title={t.outbounds.torBulkTitle} desc={t.outbounds.torBulkDesc} />
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
          <div className="relative min-w-0 flex-1">
            <MagnifyingGlass
              size={14}
              className="pointer-events-none absolute start-2.5 top-1/2 -translate-y-1/2 text-inkMuted"
            />
            <Input
              className="ps-8 text-xs"
              value={bulkSearch}
              onChange={(e) => setBulkSearch(e.target.value)}
              placeholder={t.outbounds.torBulkSearch}
            />
          </div>
          <div className="flex shrink-0 items-center gap-1.5">
            <Button
              variant="secondary"
              size="sm"
              onClick={() =>
                setSelectedCountries((prev) => [
                  ...new Set([...prev, ...filteredCountries.map((country) => country.code)]),
                ])
              }
            >
              {t.outbounds.torBulkSelectAll}
            </Button>
            <Button variant="secondary" size="sm" onClick={() => setSelectedCountries([])}>
              {t.outbounds.torBulkClear}
            </Button>
          </div>
        </div>
        <div className="mg-sharp max-h-64 space-y-1 overflow-y-auto bg-subtle/50 p-1.5">
          {filteredCountries.length === 0 ? (
            <p className="px-2 py-4 text-center text-xs text-inkMuted">
              {t.outbounds.torBulkNoMatch}
            </p>
          ) : (
            filteredCountries.map((country) => {
              const checked = selectedCountries.includes(country.code);
              return (
                <div
                  key={country.code}
                  onClick={() => toggleCountry(country.code)}
                  className={cn(
                    'flex cursor-pointer items-center gap-2.5 rounded-[4px] px-2.5 py-2 transition-colors',
                    checked ? 'bg-accent/10' : 'hover:bg-subtle',
                  )}
                >
                  <Checkbox checked={checked} onChange={() => toggleCountry(country.code)} />
                  <span className="shrink-0 text-base leading-none">{flagEmoji(country.code)}</span>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-xs font-medium text-ink">
                      {lang === 'fa' ? country.fa : country.en}
                    </span>
                    <span dir="ltr" className="block truncate text-start font-mono text-[11px] text-inkMuted">
                      {country.code} · {lang === 'fa' ? country.en : country.fa}
                    </span>
                  </span>
                </div>
              );
            })
          )}
        </div>
        {bulkMutation.isPending && (
          <div className="mg-sharp space-y-2 bg-subtle/50 px-3 py-2.5">
            <div className="h-1.5 overflow-hidden rounded-full bg-inset">
              <div className="h-full w-1/2 animate-pulse rounded-full bg-accent" />
            </div>
            <p className="text-[11px] leading-relaxed text-inkMuted">{t.outbounds.torBulkProgressNote}</p>
          </div>
        )}
        {bulkError && (
          <div className="mg-sharp border-bad/35 bg-bad/10 px-3 py-2 text-xs text-bad">
            {bulkError}
          </div>
        )}
        {bulkResult && (
          <div className="space-y-2">
            <div className="mg-sharp flex items-center gap-1.5 border-ok/35 bg-ok/10 px-3 py-2 text-xs font-medium text-ok">
              <CheckCircle size={14} />
              <span>
                {t.outbounds.torBulkResultSummary
                  .replace('{created}', String(bulkResult.created))
                  .replace('{skipped}', String(bulkResult.skipped.length))
                  .replace('{failed}', String(bulkResult.errors.length))}
              </span>
            </div>
            {bulkResult.skipped.length > 0 && (
              <div className="mg-sharp border-warn/35 bg-warn/10 px-3 py-2 text-xs text-warn">
                <ul className="max-h-32 space-y-0.5 overflow-y-auto" dir="ltr">
                  {bulkResult.skipped.map((line, idx) => (
                    <li key={idx} className="break-words font-mono text-[11px]">
                      {line}
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {bulkResult.capacity !== null && (
              <p className="text-[11px] leading-relaxed text-inkMuted">
                {t.outbounds.torBulkCapacityNote.replace('{count}', String(bulkResult.capacity))}
              </p>
            )}
            {bulkResult.errors.length > 0 && (
              <div className="mg-sharp border-bad/35 bg-bad/10 px-3 py-2 text-xs text-bad">
                <div className="mb-1 flex items-center gap-1.5 font-medium">
                  <WarningCircle size={14} />
                  <span>
                    {t.outbounds.batchErrors.replace('{count}', String(bulkResult.errors.length))}
                  </span>
                </div>
                <ul className="max-h-32 space-y-0.5 overflow-y-auto" dir="ltr">
                  {bulkResult.errors.map((line, idx) => (
                    <li key={idx} className="break-words font-mono text-[11px]">
                      {line}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs text-inkMuted">
            {t.outbounds.torBulkSelected.replace('{count}', String(selectedCountries.length))}
          </span>
          <div className="flex flex-wrap items-center gap-1.5">
            <Button
              size="sm"
              disabled={
                selectedCountries.length === 0 || !nodeId || bulkMutation.isPending
              }
              onClick={() => bulkMutation.mutate(false)}
            >
              <DownloadSimple size={14} />
              {bulkMutation.isPending
                ? t.outbounds.torBulkCreating
                : t.outbounds.torAddSelectedLocations.replace(
                    '{count}',
                    String(selectedCountries.length),
                  )}
            </Button>
            <Button
              variant="secondary"
              size="sm"
              disabled={!nodeId || bulkMutation.isPending}
              onClick={async () => {
                if (
                  await confirm(
                    t.outbounds.torBulkConfirmAll.replace(
                      '{count}',
                      String(TOR_COUNTRIES.length),
                    ),
                  )
                ) {
                  bulkMutation.mutate(true);
                }
              }}
            >
              <Globe size={14} className={cn(bulkMutation.isPending && 'animate-pulse')} />
              {bulkMutation.isPending
                ? t.outbounds.torBulkCreating
                : t.outbounds.torAddAllLocations.replace(
                    '{count}',
                    String(TOR_COUNTRIES.length),
                  )}
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}
