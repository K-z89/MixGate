import { useCallback, useEffect, useRef, useState } from 'react';
import {
  ArrowCircleUp,
  ArrowsClockwise,
  Check,
  Copy,
  FloppyDisk,
  GearSix,
  Key,
  Play,
  Robot,
  Stop,
  TerminalWindow,
  Trash,
  Warning,
  WarningCircle,
} from '../components/icons';
import { api, localizedErrorMessage } from '../lib/api';
import type { StepUpCreds } from '../lib/api';
import { StepUpModal } from '../components/StepUpModal';
import { copyToClipboard, emitErrorToast } from '../lib/clipboard';
import { useI18n } from '../i18n/I18nContext';
import type { Admin, BotLauncherStatus } from '../types';
import { Badge, Button, Card, Input, Modal, StatusDot } from '../components/ui/Primitives';
import { Select } from '../components/ui/Select';
import { cn } from '../lib/utils';

function formatUptime(
  sec: number,
  tpl: { daysHoursUptime: string; hoursMinsUptime: string; minsUptime: string },
): string {
  if (!sec || sec <= 0) return '--';
  const days = Math.floor(sec / 86400);
  const hours = Math.floor((sec % 86400) / 3600);
  const mins = Math.floor((sec % 3600) / 60);
  if (days > 0) {
    return tpl.daysHoursUptime.replace('{days}', String(days)).replace('{hours}', String(hours));
  }
  if (hours > 0) {
    return tpl.hoursMinsUptime.replace('{hours}', String(hours)).replace('{mins}', String(mins));
  }
  return tpl.minsUptime.replace('{mins}', String(Math.max(1, mins)));
}

interface BotPageProps {
  currentAdmin: Admin;
}

export function BotPage({ currentAdmin }: BotPageProps) {
  const { t } = useI18n();

  const [status, setStatus] = useState<BotLauncherStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const [botToken, setBotToken] = useState('');
  const [adminIds, setAdminIds] = useState('');
  const [botLang, setBotLang] = useState<'fa' | 'en'>('fa');
  const [logChannelId, setLogChannelId] = useState('');
  const [geminiApiKey, setGeminiApiKey] = useState('');

  const [submitting, setSubmitting] = useState(false);
  const [busyAction, setBusyAction] = useState('');
  const [activeTab, setActiveTab] = useState<'config' | 'logs'>('config');

  const [logLines, setLogLines] = useState<string[]>([]);
  const [logCount, setLogCount] = useState('100');
  const [logsLoading, setLogsLoading] = useState(false);
  const [copiedLogs, setCopiedLogs] = useState(false);

  const [stepUpAction, setStepUpAction] = useState<((creds: StepUpCreds) => void) | null>(null);
  const requestStepUp = (action: (creds: StepUpCreds) => void) => setStepUpAction(() => action);

  const [uninstallOpen, setUninstallOpen] = useState(false);
  const [keepData, setKeepData] = useState(true);
  const [retryInstallMode, setRetryInstallMode] = useState(false);

  const hydratedRef = useRef(false);
  const statusSeqRef = useRef(0);
  const logsSeqRef = useRef(0);

  const fetchStatus = useCallback(async (silent = false) => {
    const seq = ++statusSeqRef.current;
    if (!silent) setLoading(true);
    try {
      const data = await api.getBotStatus();
      if (seq !== statusSeqRef.current) return;
      setStatus(data);
      if (!hydratedRef.current && (data.installed || data.config.admin_ids)) {
        setAdminIds(data.config.admin_ids || '');
        setLogChannelId(data.config.log_channel_id || '');
        setBotLang(data.config.bot_lang === 'en' ? 'en' : 'fa');
        hydratedRef.current = true;
      }
      if (data.installed && data.state === 'active') {
        setRetryInstallMode(false);
      }
      setError('');
    } catch (err) {
      if (seq !== statusSeqRef.current) return;
      const msg = localizedErrorMessage(err, t.bot.loadError);
      setError(msg);
    } finally {
      if (!silent && seq === statusSeqRef.current) setLoading(false);
    }
  }, [t.bot.loadError]);

  const fetchLogs = useCallback(async (silent = false) => {
    const seq = ++logsSeqRef.current;
    if (!silent) setLogsLoading(true);
    try {
      const parsed = Number(logCount);
      const lines = Number.isFinite(parsed) ? Math.min(500, Math.max(20, Math.trunc(parsed))) : 100;
      const res = await api.getBotLogs(lines);
      if (seq !== logsSeqRef.current) return;
      setLogLines(res.lines || []);
    } catch (err) {
      if (seq !== logsSeqRef.current) return;
      if (!silent) {
        emitErrorToast(localizedErrorMessage(err, t.operationFailed));
      }
    } finally {
      if (!silent && seq === logsSeqRef.current) setLogsLoading(false);
    }
  }, [logCount, t.operationFailed]);

  useEffect(() => {
    void fetchStatus(false);
  }, [fetchStatus]);

  useEffect(() => {
    if (!status?.job_running) return;
    const id = window.setInterval(() => {
      void fetchStatus(true);
    }, 2000);
    return () => window.clearInterval(id);
  }, [status?.job_running, fetchStatus]);

  useEffect(() => {
    if (!status?.installed || activeTab !== 'logs') return;
    void fetchLogs(false);
    const id = window.setInterval(() => {
      void fetchLogs(true);
    }, 5000);
    return () => window.clearInterval(id);
  }, [status?.installed, activeTab, fetchLogs]);

  const handleInstall = (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting || busyAction) return;
    setError('');
    setNotice('');
    requestStepUp(async (creds) => {
      setSubmitting(true);
      try {
        const res = await api.installBot(
          {
            bot_token: botToken.trim(),
            admin_ids: adminIds.trim(),
            gemini_api_key: geminiApiKey.trim() || undefined,
            log_channel_id: logChannelId.trim() || undefined,
            bot_lang: botLang,
          },
          creds,
        );
        setStatus(res.bot);
        setBotToken('');
        setGeminiApiKey('');
        hydratedRef.current = true;
        setNotice(t.bot.installStarted);
      } catch (err) {
        setError(localizedErrorMessage(err, t.bot.installFailed));
      } finally {
        setSubmitting(false);
      }
    });
  };

  const handleSaveConfig = (rotateKey = false) => {
    if (submitting || busyAction) return;
    setError('');
    setNotice('');
    requestStepUp(async (creds) => {
      setBusyAction(rotateKey ? 'rotate' : 'save');
      try {
        const res = await api.updateBotConfig(
          {
            bot_token: botToken.trim() || undefined,
            admin_ids: adminIds.trim() || undefined,
            gemini_api_key: geminiApiKey.trim() || undefined,
            log_channel_id: logChannelId.trim(),
            bot_lang: botLang,
            rotate_api_key: rotateKey,
          },
          creds,
        );
        setStatus(res.bot);
        setBotToken('');
        setGeminiApiKey('');
        setNotice(rotateKey ? t.bot.keyRotatedOk : t.bot.configSavedOk);
      } catch (err) {
        setError(localizedErrorMessage(err, t.bot.saveConfigFailed));
      } finally {
        setBusyAction('');
      }
    });
  };

  const handleServiceAction = async (action: 'start' | 'stop' | 'restart' | 'update' | 'uninstall') => {
    if (submitting || busyAction) return;
    setError('');
    setNotice('');
    setBusyAction(action);
    try {
      const res = await api.botAction({ action, keep_data: action === 'uninstall' ? keepData : undefined });
      setStatus(res.bot);
      if (action === 'uninstall') {
        setUninstallOpen(false);
        hydratedRef.current = false;
        setNotice(t.bot.uninstalledOk);
      } else if (action === 'update') {
        setNotice(t.bot.updateStartedOk);
      } else {
        setNotice(t.bot.serviceActionOk);
      }
    } catch (err) {
      setError(localizedErrorMessage(err, t.bot.actionFailed));
    } finally {
      setBusyAction('');
    }
  };

  const handleCopyLogs = async () => {
    const ok = await copyToClipboard(logLines.join('\n'));
    setCopiedLogs(ok);
    if (ok) {
      window.setTimeout(() => setCopiedLogs(false), 1800);
    }
  };

  const stateBadge = () => {
    const st = status?.state || 'not_installed';
    if (st === 'active') {
      return (
        <Badge tone="emerald" dot>
          {t.bot.stateRunning}
        </Badge>
      );
    }
    if (st === 'installing') {
      return (
        <Badge tone="amber" dot>
          {t.bot.stateInstalling}
        </Badge>
      );
    }
    if (st === 'incomplete') {
      return (
        <Badge tone="amber" dot>
          {t.bot.stateIncomplete}
        </Badge>
      );
    }
    if (st === 'failed') {
      return (
        <Badge tone="rose" dot>
          {t.bot.stateFailed}
        </Badge>
      );
    }
    if (st === 'not_installed') {
      return (
        <Badge tone="neutral" dot>
          {t.bot.stateNotInstalled}
        </Badge>
      );
    }
    return (
      <Badge tone="neutral" dot>
        {t.bot.stateStopped}
      </Badge>
    );
  };

  if (loading && !status) {
    return (
      <div className="flex min-h-[45vh] items-center justify-center text-[13px] text-inkMuted">
        {t.bot.loadingStatus}
      </div>
    );
  }

  const isInstalled = Boolean(status?.installed) && !status?.needs_install;
  const isInstalling = Boolean(status?.job_running);
  const unitMissing = status?.unit_installed === false || Boolean(status?.needs_install);
  const isFailedOrIncomplete =
    status?.state === 'failed' ||
    status?.state === 'incomplete' ||
    Boolean(status?.job_error) ||
    unitMissing;
  const showInstallCard = !isInstalled || retryInstallMode;

  return (
    <div className="mx-auto max-w-4xl space-y-5 py-2">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="mg-sharp flex h-10 w-10 items-center justify-center bg-subtle text-ink">
            <Robot size={22} />
          </div>
          <div>
            <h1 className="text-base font-semibold text-ink">
              {t.bot.title}
            </h1>
            <p className="text-xs text-inkMuted">
              {t.bot.subtitle}
            </p>
          </div>
        </div>
        <Button variant="secondary" size="sm" onClick={() => void fetchStatus(false)} disabled={loading}>
          <ArrowsClockwise size={14} className={cn(loading && 'animate-spin')} />
          {t.refresh}
        </Button>
      </div>

      {status && !status.systemd_available && (
        <div className="mg-sharp border-warn/35 bg-warn/10 p-3.5 text-xs text-inkSecondary">
          <div className="flex items-start gap-2.5">
            <Warning size={16} className="mt-0.5 shrink-0 text-warn" />
            <div>
              <div className="font-medium text-ink">
                {t.bot.systemdUnavailable}
              </div>
              <p className="mt-0.5 text-inkMuted">
                {status.systemd_notice || t.bot.systemdFallbackDesc}
              </p>
            </div>
          </div>
        </div>
      )}

      {error && (
        <div className="mg-sharp flex items-start gap-2 border-bad/35 bg-bad/10 px-3.5 py-2.5 text-xs text-bad">
          <WarningCircle size={15} className="mt-0.5 shrink-0" />
          <span className="min-w-0 flex-1 break-words">{error}</span>
        </div>
      )}

      {notice && (
        <div className="mg-sharp border-ok/35 bg-ok/10 px-3.5 py-2.5 text-xs text-ok">
          {notice}
        </div>
      )}

      {showInstallCard ? (
        <Card className="p-5 sm:p-6">
          <div className="flex flex-wrap items-start justify-between gap-3 border-b border-hairline pb-4">
            <div>
              <h2 className="text-sm font-semibold text-ink">
                {isFailedOrIncomplete ? t.bot.retryInstallTitle : t.bot.installTitle}
              </h2>
              <p className="mt-1 text-xs text-inkMuted">
                {t.bot.installDesc}
              </p>
            </div>
            {status && status.state !== 'not_installed' && (
              <div className="flex flex-wrap items-center gap-2">
                {stateBadge()}
              </div>
            )}
          </div>

          <form onSubmit={handleInstall} className="mt-5 space-y-4">
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-ink">
                  {t.bot.botTokenLabel}
                </label>
                <Input
                  dir="ltr"
                  type="password"
                  required
                  value={botToken}
                  onChange={(e) => setBotToken(e.target.value)}
                  placeholder="123456789:AAH..."
                  disabled={submitting || isInstalling}
                />
              </div>

              <div className="space-y-1.5">
                <label className="text-xs font-medium text-ink">
                  {t.bot.adminIdsLabel}
                </label>
                <Input
                  dir="ltr"
                  required
                  value={adminIds}
                  onChange={(e) => setAdminIds(e.target.value)}
                  placeholder="123456789, 987654321"
                  disabled={submitting || isInstalling}
                />
              </div>
            </div>

            <div className="grid gap-4 sm:grid-cols-3">
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-ink">
                  {t.bot.botLangLabel}
                </label>
                <div className="mg-sharp grid grid-cols-2 gap-1 bg-inset p-1">
                  <button
                    type="button"
                    onClick={() => setBotLang('fa')}
                    className={cn(
                      'h-7 rounded-[2px] text-xs font-medium transition-colors',
                      botLang === 'fa' ? 'bg-accent text-accentFg' : 'text-inkSecondary hover:text-ink',
                    )}
                  >
                    {t.bot.langFaOption}
                  </button>
                  <button
                    type="button"
                    onClick={() => setBotLang('en')}
                    className={cn(
                      'h-7 rounded-[2px] text-xs font-medium transition-colors',
                      botLang === 'en' ? 'bg-accent text-accentFg' : 'text-inkSecondary hover:text-ink',
                    )}
                  >
                    {t.bot.langEnOption}
                  </button>
                </div>
              </div>

              <div className="space-y-1.5">
                <label className="text-xs font-medium text-ink">
                  {t.bot.logChannelLabel}
                </label>
                <Input
                  dir="ltr"
                  value={logChannelId}
                  onChange={(e) => setLogChannelId(e.target.value)}
                  placeholder="-1001234567890"
                  disabled={submitting || isInstalling}
                />
              </div>

              <div className="space-y-1.5">
                <label className="text-xs font-medium text-ink">
                  {t.bot.geminiKeyLabel}
                </label>
                <Input
                  dir="ltr"
                  type="password"
                  value={geminiApiKey}
                  onChange={(e) => setGeminiApiKey(e.target.value)}
                  placeholder="AIza..."
                  disabled={submitting || isInstalling}
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
              <span className="text-[11px] text-inkMuted">
                {t.bot.bundledBuild}{' '}
                <code dir="ltr" className="font-mono text-inkSecondary">
                  {status?.latest_bundle_hash || '--'}
                </code>
              </span>
              <div className="flex flex-wrap items-center gap-2">
                {retryInstallMode && isInstalled && (
                  <Button
                    type="button"
                    variant="secondary"
                    onClick={() => setRetryInstallMode(false)}
                    disabled={submitting || isInstalling}
                  >
                    {t.back}
                  </Button>
                )}
                <Button type="submit" disabled={submitting || isInstalling}>
                  {isFailedOrIncomplete ? (
                    <ArrowsClockwise size={14} />
                  ) : (
                    <Play size={14} />
                  )}
                  {isInstalling
                    ? t.bot.installingBtn
                    : isFailedOrIncomplete
                      ? t.bot.retryInstallBtn
                      : t.bot.installLaunchBtn}
                </Button>
              </div>
            </div>
          </form>

          {(isInstalling || Boolean(status?.job_error) || (status?.install_logs && status.install_logs.length > 0)) && (
            <div className="mt-5 grid grid-cols-1 gap-2.5 border-t border-hairline pt-4">
              <div className="flex w-full flex-wrap items-center justify-between gap-2 text-xs">
                <span dir="ltr" className="inline-flex items-center gap-2 font-mono font-semibold text-ink">
                  <span className="uppercase tracking-wider text-inkMuted">
                    {status?.job_action || t.bot.installJob}:
                  </span>
                  <Badge tone={status?.job_error ? 'rose' : 'amber'}>
                    {status?.job_step || '--'}
                  </Badge>
                </span>
              </div>
              {status?.job_error && (
                <div
                  dir="ltr"
                  className="mg-sharp flex w-full items-start gap-2.5 border-bad/35 bg-bad/10 px-3.5 py-2.5 text-xs leading-relaxed text-bad"
                >
                  <WarningCircle size={16} className="mt-0.5 shrink-0" />
                  <div className="min-w-0 flex-1 break-words whitespace-pre-wrap font-mono">
                    {status.job_error}
                  </div>
                </div>
              )}
              {status?.install_logs && status.install_logs.length > 0 && (
                <pre
                  dir="ltr"
                  className="mg-sharp max-h-56 w-full overflow-y-auto bg-inset p-3 font-mono text-[11px] leading-5 text-inkSecondary"
                >
                  {status.install_logs.join('\n')}
                </pre>
              )}
            </div>
          )}
        </Card>
      ) : (
        <>
          <Card className="p-5">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div className="space-y-2">
                <div className="flex flex-wrap items-center gap-2">
                  {stateBadge()}
                  {status?.bot_username && (
                    <Badge tone="neutral">
                      <span dir="ltr">@{status.bot_username}</span>
                    </Badge>
                  )}
                  <Badge tone={status?.mixgate_connected ? 'emerald' : 'amber'}>
                    <StatusDot tone={status?.mixgate_connected ? 'ok' : 'warn'} />
                    {status?.mixgate_connected ? t.bot.apiConnected : t.bot.apiPending}
                  </Badge>
                  <Badge tone={status?.update_available ? 'amber' : 'neutral'}>
                    <span dir="ltr">
                      {status?.installed_bundle_hash || '--'}
                      {status?.update_available ? ` -> ${status.latest_bundle_hash}` : ''}
                    </span>
                  </Badge>
                  {status?.update_available && (
                    <Badge tone="amber" dot>
                      {t.bot.updateAvailable}
                    </Badge>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-x-5 gap-y-1 text-xs text-inkMuted">
                  <span>
                    {t.bot.uptimeLabel}{' '}
                    <strong className="font-medium text-ink">
                      {formatUptime(status?.uptime_sec || 0, t.bot)}
                    </strong>
                  </span>
                  {status?.pid ? (
                    <span dir="ltr">
                      PID: <strong className="font-medium text-ink">{status.pid}</strong>
                    </span>
                  ) : null}
                  {status?.python_version ? (
                    <span dir="ltr">
                      <strong className="font-medium text-ink">{status.python_version}</strong>
                    </span>
                  ) : null}
                  {status?.config.api_key_prefix ? (
                    <span dir="ltr">
                      Key: <code className="font-mono text-ink">{status.config.api_key_prefix}</code>
                    </span>
                  ) : null}
                </div>

                {status?.last_error && (
                  <p className="text-xs text-bad">
                    {status.last_error}
                  </p>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {status?.state === 'active' ? (
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => void handleServiceAction('stop')}
                    disabled={Boolean(busyAction) || isInstalling}
                  >
                    <Stop size={14} />
                    {t.stop}
                  </Button>
                ) : isFailedOrIncomplete ? (
                  <Button
                    variant="primary"
                    size="sm"
                    onClick={() => setRetryInstallMode(true)}
                    disabled={Boolean(busyAction) || isInstalling}
                  >
                    <ArrowsClockwise size={14} />
                    {t.bot.retryInstallBtn}
                  </Button>
                ) : (
                  <Button
                    variant="primary"
                    size="sm"
                    onClick={() => void handleServiceAction('start')}
                    disabled={Boolean(busyAction) || isInstalling || unitMissing}
                  >
                    <Play size={14} />
                    {t.start}
                  </Button>
                )}

                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => void handleServiceAction('restart')}
                  disabled={Boolean(busyAction) || isInstalling || unitMissing}
                >
                  <ArrowsClockwise size={14} />
                  {t.restart}
                </Button>

                <Button
                  variant={status?.update_available ? 'primary' : 'secondary'}
                  size="sm"
                  onClick={() => void handleServiceAction('update')}
                  disabled={Boolean(busyAction) || isInstalling}
                >
                  <ArrowCircleUp size={15} />
                  {t.bot.updateBundledBtn}
                </Button>

                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => void handleSaveConfig(true)}
                  disabled={Boolean(busyAction) || isInstalling}
                >
                  <Key size={14} />
                  {t.bot.rotateKeyBtn}
                </Button>

                <Button
                  variant="danger"
                  size="sm"
                  onClick={() => setUninstallOpen(true)}
                  disabled={Boolean(busyAction) || isInstalling}
                >
                  <Trash size={14} />
                  {t.bot.uninstallBtn}
                </Button>
              </div>
            </div>

            {(isInstalling || Boolean(status?.job_error) || (status?.install_logs && status.install_logs.length > 0)) && (
              <div className="mt-4 grid grid-cols-1 gap-2.5 border-t border-hairline pt-3.5">
                <div className="flex w-full flex-wrap items-center justify-between gap-2 text-xs">
                  <span dir="ltr" className="inline-flex items-center gap-2 font-mono font-semibold text-ink">
                    <span className="uppercase tracking-wider text-inkMuted">
                      {status?.job_action || t.bot.installJob}:
                    </span>
                    <Badge tone={status?.job_error ? 'rose' : 'amber'}>
                      {status?.job_step || '--'}
                    </Badge>
                  </span>
                </div>
                {status?.job_error && (
                  <div
                    dir="ltr"
                    className="mg-sharp flex w-full items-start gap-2.5 border-bad/35 bg-bad/10 px-3.5 py-2.5 text-xs leading-relaxed text-bad"
                  >
                    <WarningCircle size={16} className="mt-0.5 shrink-0" />
                    <div className="min-w-0 flex-1 break-words whitespace-pre-wrap font-mono">
                      {status.job_error}
                    </div>
                  </div>
                )}
                {status?.install_logs && status.install_logs.length > 0 && (
                  <pre
                    dir="ltr"
                    className="mg-sharp max-h-40 w-full overflow-y-auto bg-inset p-3 font-mono text-[11px] leading-5 text-inkSecondary"
                  >
                    {status.install_logs.join('\n')}
                  </pre>
                )}
              </div>
            )}
          </Card>

          <div className="border-b border-hairline">
            <div className="flex gap-5">
              <button
                type="button"
                onClick={() => setActiveTab('config')}
                className={cn(
                  'inline-flex items-center gap-1.5 border-b-2 pb-2.5 text-[13px] font-medium transition-colors',
                  activeTab === 'config'
                    ? 'border-accent text-ink'
                    : 'border-transparent text-inkMuted hover:text-ink',
                )}
              >
                <GearSix size={15} />
                {t.bot.tabConfig}
              </button>
              <button
                type="button"
                onClick={() => setActiveTab('logs')}
                className={cn(
                  'inline-flex items-center gap-1.5 border-b-2 pb-2.5 text-[13px] font-medium transition-colors',
                  activeTab === 'logs'
                    ? 'border-accent text-ink'
                    : 'border-transparent text-inkMuted hover:text-ink',
                )}
              >
                <TerminalWindow size={15} />
                {t.bot.tabLogs}
              </button>
            </div>
          </div>

          {activeTab === 'config' ? (
            <Card className="p-5">
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-ink">
                    {t.bot.newBotTokenLabel}
                  </label>
                  <Input
                    dir="ltr"
                    type="password"
                    value={botToken}
                    onChange={(e) => setBotToken(e.target.value)}
                    placeholder={status?.config.bot_token_set ? '••••••••••••' : '123456789:AAH...'}
                  />
                </div>

                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-ink">
                    {t.bot.adminIdsLabel}
                  </label>
                  <Input
                    dir="ltr"
                    value={adminIds}
                    onChange={(e) => setAdminIds(e.target.value)}
                    placeholder="123456789, 987654321"
                  />
                </div>

                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-ink">
                    {t.bot.botLangLabel}
                  </label>
                  <div className="mg-sharp grid grid-cols-2 gap-1 bg-inset p-1">
                    <button
                      type="button"
                      onClick={() => setBotLang('fa')}
                      className={cn(
                        'h-7 rounded-[2px] text-xs font-medium transition-colors',
                        botLang === 'fa' ? 'bg-accent text-accentFg' : 'text-inkSecondary hover:text-ink',
                      )}
                    >
                      {t.bot.langFaOption}
                    </button>
                    <button
                      type="button"
                      onClick={() => setBotLang('en')}
                      className={cn(
                        'h-7 rounded-[2px] text-xs font-medium transition-colors',
                        botLang === 'en' ? 'bg-accent text-accentFg' : 'text-inkSecondary hover:text-ink',
                      )}
                    >
                      {t.bot.langEnOption}
                    </button>
                  </div>
                </div>

                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-ink">
                    {t.bot.logChannelLabel}
                  </label>
                  <Input
                    dir="ltr"
                    value={logChannelId}
                    onChange={(e) => setLogChannelId(e.target.value)}
                    placeholder="-1001234567890"
                  />
                </div>

                <div className="space-y-1.5 sm:col-span-2">
                  <label className="text-xs font-medium text-ink">
                    {t.bot.newGeminiKeyLabel}
                  </label>
                  <Input
                    dir="ltr"
                    type="password"
                    value={geminiApiKey}
                    onChange={(e) => setGeminiApiKey(e.target.value)}
                    placeholder={status?.config.gemini_configured ? '••••••••••••' : 'AIza...'}
                  />
                </div>
              </div>

              <div className="mt-5 flex flex-wrap items-center justify-between gap-3 border-t border-hairline pt-4">
                <p className="text-xs text-inkMuted">
                  {t.bot.inBotMenuHint}
                </p>
                <Button
                  size="sm"
                  onClick={() => void handleSaveConfig(false)}
                  disabled={Boolean(busyAction) || isInstalling}
                >
                  <FloppyDisk size={14} />
                  {t.bot.saveRestartBtn}
                </Button>
              </div>
            </Card>
          ) : (
            <Card className="p-4">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="text-xs font-medium text-inkSecondary">
                    {t.bot.linesLabel}
                  </span>
                  <div className="w-28">
                    <Select
                      value={logCount}
                      onChange={setLogCount}
                      options={[
                        { value: '50', label: '50' },
                        { value: '100', label: '100' },
                        { value: '250', label: '250' },
                        { value: '500', label: '500' },
                      ]}
                    />
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <Button variant="secondary" size="sm" onClick={() => void fetchLogs(false)} disabled={logsLoading}>
                    <ArrowsClockwise size={14} className={cn(logsLoading && 'animate-spin')} />
                    {t.refresh}
                  </Button>
                  <Button variant="secondary" size="sm" onClick={() => void handleCopyLogs()} disabled={logLines.length === 0}>
                    {copiedLogs ? <Check size={14} /> : <Copy size={14} />}
                    {copiedLogs ? t.copied : t.copy}
                  </Button>
                </div>
              </div>
              <pre
                dir="ltr"
                className="mg-sharp h-[420px] overflow-auto bg-inset p-3 font-mono text-[11px] leading-5 text-inkSecondary"
              >
                {logLines.length > 0 ? logLines.join('\n') : t.bot.noLogs}
              </pre>
            </Card>
          )}
        </>
      )}

      <Modal
        open={uninstallOpen}
        title={t.bot.uninstallTitle}
        onClose={() => setUninstallOpen(false)}
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="secondary" size="sm" onClick={() => setUninstallOpen(false)}>
              {t.cancel}
            </Button>
            <Button
              variant="danger"
              size="sm"
              onClick={() => void handleServiceAction('uninstall')}
              disabled={busyAction === 'uninstall'}
            >
              <Trash size={14} />
              {t.bot.confirmUninstall}
            </Button>
          </div>
        }
      >
        <div className="space-y-4 text-xs text-inkSecondary">
          <p>{t.bot.uninstallDesc}</p>
          <button
            type="button"
            onClick={() => setKeepData((prev) => !prev)}
            className="mg-sharp flex w-full items-center gap-2.5 bg-inset px-3 py-2.5 text-start transition-colors hover:border-hairlineHover"
          >
            <span
              className={cn(
                'mg-sharp flex h-4 w-4 shrink-0 items-center justify-center transition-colors',
                keepData
                  ? 'border-accent bg-accent text-accentFg'
                  : 'bg-subtle',
              )}
            >
              {keepData && <Check size={11} />}
            </span>
            <span className="text-ink">{t.bot.keepDataLabel}</span>
          </button>
        </div>
      </Modal>

      <StepUpModal
        open={stepUpAction !== null}
        totpEnabled={currentAdmin.totp_enabled}
        busy={submitting || busyAction !== ''}
        onCancel={() => setStepUpAction(null)}
        onConfirm={(creds) => {
          const action = stepUpAction;
          setStepUpAction(null);
          action?.(creds);
        }}
      />
    </div>
  );
}
