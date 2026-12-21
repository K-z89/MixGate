import { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpCircle,
  Bot,
  Check,
  Copy,
  KeyRound,
  Play,
  RefreshCw,
  RotateCw,
  Save,
  Settings,
  Square,
  Terminal,
  Trash2,
} from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { useI18n } from '../i18n/I18nContext';
import type { BotLauncherStatus } from '../types';
import { Badge, Button, Card, Input, Modal, StatusDot } from '../components/ui/Primitives';
import { Select } from '../components/ui/Select';
import { cn } from '../lib/utils';

function formatUptime(sec: number, isFA: boolean): string {
  if (!sec || sec <= 0) return '--';
  const days = Math.floor(sec / 86400);
  const hours = Math.floor((sec % 86400) / 3600);
  const mins = Math.floor((sec % 3600) / 60);
  if (isFA) {
    if (days > 0) return `${days} روز ${hours} ساعت`;
    if (hours > 0) return `${hours} ساعت ${mins} دقیقه`;
    return `${Math.max(1, mins)} دقیقه`;
  }
  if (days > 0) return `${days}d ${hours}h`;
  if (hours > 0) return `${hours}h ${mins}m`;
  return `${Math.max(1, mins)}m`;
}

export function BotPage() {
  const { lang } = useI18n();
  const isFA = lang === 'fa';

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

  const [uninstallOpen, setUninstallOpen] = useState(false);
  const [keepData, setKeepData] = useState(true);

  const hydratedRef = useRef(false);

  const fetchStatus = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const data = await api.getBotStatus();
      setStatus(data);
      if (!hydratedRef.current && data.installed) {
        setAdminIds(data.config.admin_ids || '');
        setLogChannelId(data.config.log_channel_id || '');
        setBotLang(data.config.bot_lang === 'en' ? 'en' : 'fa');
        hydratedRef.current = true;
      }
      setError('');
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : isFA ? 'خطا در دریافت وضعیت ربات' : 'Failed to load bot status';
      setError(msg);
    } finally {
      if (!silent) setLoading(false);
    }
  }, [isFA]);

  const fetchLogs = useCallback(async (silent = false) => {
    if (!silent) setLogsLoading(true);
    try {
      const res = await api.getBotLogs(Number(logCount) || 100);
      setLogLines(res.lines || []);
    } catch {
      setLogLines([]);
    } finally {
      if (!silent) setLogsLoading(false);
    }
  }, [logCount]);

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

  const handleInstall = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setNotice('');
    setSubmitting(true);
    try {
      const res = await api.installBot({
        bot_token: botToken.trim(),
        admin_ids: adminIds.trim(),
        gemini_api_key: geminiApiKey.trim() || undefined,
        log_channel_id: logChannelId.trim() || undefined,
        bot_lang: botLang,
      });
      setStatus(res.bot);
      setBotToken('');
      setGeminiApiKey('');
      hydratedRef.current = true;
      setNotice(isFA ? 'نصب ربات آغاز شد.' : 'Bot installation started.');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : isFA ? 'نصب ناموفق بود' : 'Installation failed');
    } finally {
      setSubmitting(false);
    }
  };

  const handleSaveConfig = async (rotateKey = false) => {
    setError('');
    setNotice('');
    setBusyAction(rotateKey ? 'rotate' : 'save');
    try {
      const res = await api.updateBotConfig({
        bot_token: botToken.trim() || undefined,
        admin_ids: adminIds.trim() || undefined,
        gemini_api_key: geminiApiKey.trim() || undefined,
        log_channel_id: logChannelId.trim(),
        bot_lang: botLang,
        rotate_api_key: rotateKey,
      });
      setStatus(res.bot);
      setBotToken('');
      setGeminiApiKey('');
      setNotice(
        rotateKey
          ? isFA
            ? 'کلید API جدید ساخته شد و سرویس ربات ری‌استارت شد.'
            : 'API key rotated and bot service restarted.'
          : isFA
            ? 'تنظیمات ذخیره شد و سرویس ربات ری‌استارت شد.'
            : 'Configuration saved and bot service restarted.',
      );
    } catch (err) {
      setError(err instanceof ApiError ? err.message : isFA ? 'ذخیره تنظیمات ناموفق بود' : 'Failed to save configuration');
    } finally {
      setBusyAction('');
    }
  };

  const handleServiceAction = async (action: 'start' | 'stop' | 'restart' | 'update' | 'uninstall') => {
    setError('');
    setNotice('');
    setBusyAction(action);
    try {
      const res = await api.botAction({ action, keep_data: action === 'uninstall' ? keepData : undefined });
      setStatus(res.bot);
      if (action === 'uninstall') {
        setUninstallOpen(false);
        hydratedRef.current = false;
        setNotice(isFA ? 'ربات با موفقیت حذف شد.' : 'Bot uninstalled successfully.');
      } else if (action === 'update') {
        setNotice(isFA ? 'بروزرسانی نسخه داخلی ربات آغاز شد.' : 'Bundled bot update started.');
      } else {
        setNotice(isFA ? 'دستور سرویس با موفقیت اجرا شد.' : `Service ${action} completed.`);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : isFA ? 'عملیات ناموفق بود' : 'Action failed');
    } finally {
      setBusyAction('');
    }
  };

  const handleCopyLogs = async () => {
    try {
      await navigator.clipboard.writeText(logLines.join('\n'));
      setCopiedLogs(true);
      window.setTimeout(() => setCopiedLogs(false), 1800);
    } catch {
      setCopiedLogs(false);
    }
  };

  const stateBadge = () => {
    const st = status?.state || 'not_installed';
    if (st === 'active') {
      return (
        <Badge tone="emerald" dot>
          {isFA ? 'در حال اجرا' : 'Running'}
        </Badge>
      );
    }
    if (st === 'installing') {
      return (
        <Badge tone="amber" dot>
          {isFA ? 'در حال نصب / بروزرسانی' : 'Installing'}
        </Badge>
      );
    }
    if (st === 'failed') {
      return (
        <Badge tone="rose" dot>
          {isFA ? 'خطا' : 'Failed'}
        </Badge>
      );
    }
    return (
      <Badge tone="neutral" dot>
        {isFA ? 'متوقف' : 'Stopped'}
      </Badge>
    );
  };

  if (loading && !status) {
    return (
      <div className="flex min-h-[45vh] items-center justify-center text-[13px] text-inkMuted">
        {isFA ? 'در حال بارگذاری وضعیت ربات...' : 'Loading bot status...'}
      </div>
    );
  }

  const isInstalled = Boolean(status?.installed);
  const isInstalling = Boolean(status?.job_running);

  return (
    <div className="mx-auto max-w-4xl space-y-5 py-2">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-hairline bg-subtle text-ink">
            <Bot className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-base font-semibold text-ink">
              {isFA ? 'ربات فروش تلگرام MixGate' : 'MixGate Telegram Sales Bot'}
            </h1>
            <p className="text-xs text-inkMuted">
              {isFA
                ? 'بسته داخلی داخل MixGate — اجرا به صورت سرویس مستقل mixgate-bot.service'
                : 'Shipped bundled inside MixGate — runs decoupled as mixgate-bot.service'}
            </p>
          </div>
        </div>
        <Button variant="secondary" size="sm" onClick={() => void fetchStatus(false)} disabled={loading}>
          <RefreshCw className={cn('h-3.5 w-3.5', loading && 'animate-spin')} />
          {isFA ? 'بروزرسانی' : 'Refresh'}
        </Button>
      </div>

      {status && !status.systemd_available && (
        <Card className="border-warn/30 bg-warn/5 p-3.5 text-xs text-inkSecondary">
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warn" />
            <div>
              <div className="font-medium text-ink">
                {isFA ? 'سرویس systemd در دسترس نیست' : 'systemd is not available'}
              </div>
              <p className="mt-0.5 text-inkMuted">
                {status.systemd_notice ||
                  (isFA
                    ? 'محیط فعلی (مثلاً داکر) از systemd پشتیبانی نمی‌کند.'
                    : 'Current environment does not support systemd.')}
              </p>
            </div>
          </div>
        </Card>
      )}

      {error && (
        <div className="rounded-lg border border-bad/30 bg-bad/10 px-3.5 py-2.5 text-xs text-[#b91c1c] dark:text-[#f87171]">
          {error}
        </div>
      )}

      {notice && (
        <div className="rounded-lg border border-ok/30 bg-ok/10 px-3.5 py-2.5 text-xs text-[#15803d] dark:text-[#4ade80]">
          {notice}
        </div>
      )}

      {!isInstalled ? (
        <Card className="p-5 sm:p-6">
          <div className="flex flex-wrap items-start justify-between gap-3 border-b border-hairline pb-4">
            <div>
              <h2 className="text-sm font-semibold text-ink">
                {isFA ? 'نصب و راه‌اندازی سریع ربات فروش' : 'Install & Launch Sales Bot'}
              </h2>
              <p className="mt-1 text-xs text-inkMuted">
                {isFA
                  ? 'ربات فروش به صورت داخلی همراه MixGate ارائه می‌شود و بدون نیاز به مخزن خارجی، به‌صورت سرویس مستقل mixgate-bot.service نصب و به API محلی MixGate متصل می‌گردد.'
                  : 'The sales bot ships bundled directly inside MixGate with no external repository dependency. It installs into /opt/mixgate-bot as a standalone mixgate-bot.service and auto-provisions a scoped MixGate Bot API key.'}
              </p>
            </div>
            <Badge tone="neutral">
              {isFA ? 'بر پایه VeloraBot' : 'Powered by VeloraBot'}
            </Badge>
          </div>

          <form onSubmit={handleInstall} className="mt-5 space-y-4">
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-ink">
                  {isFA ? 'توکن ربات تلگرام (BotFather)' : 'Telegram Bot Token'}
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
                  {isFA ? 'آیدی عددی ادمین(ها)' : 'Admin Telegram ID(s)'}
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
                  {isFA ? 'زبان پیش‌فرض ربات' : 'Bot Language'}
                </label>
                <div className="grid grid-cols-2 gap-1.5 rounded-lg border border-hairline bg-inset p-1">
                  <button
                    type="button"
                    onClick={() => setBotLang('fa')}
                    className={cn(
                      'h-7 rounded-md text-xs font-medium transition-colors',
                      botLang === 'fa' ? 'bg-accent text-accentFg' : 'text-inkSecondary hover:text-ink',
                    )}
                  >
                    فارسی (FA)
                  </button>
                  <button
                    type="button"
                    onClick={() => setBotLang('en')}
                    className={cn(
                      'h-7 rounded-md text-xs font-medium transition-colors',
                      botLang === 'en' ? 'bg-accent text-accentFg' : 'text-inkSecondary hover:text-ink',
                    )}
                  >
                    English (EN)
                  </button>
                </div>
              </div>

              <div className="space-y-1.5">
                <label className="text-xs font-medium text-ink">
                  {isFA ? 'آیدی کانال لاگ (اختیاری)' : 'Log Channel ID (Optional)'}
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
                  {isFA ? 'کلید Gemini AI (اختیاری)' : 'Gemini API Key (Optional)'}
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
                {isFA
                  ? `نسخه داخلی آماده نصب: ${status?.latest_bundle_hash || '--'}`
                  : `Bundled build: ${status?.latest_bundle_hash || '--'}`}
              </span>
              <Button type="submit" disabled={submitting || isInstalling}>
                <Play className="h-3.5 w-3.5" />
                {isInstalling
                  ? isFA
                    ? 'در حال نصب...'
                    : 'Installing...'
                  : isFA
                    ? 'نصب و اجرای ربات'
                    : 'Install & Launch Bot'}
              </Button>
            </div>
          </form>

          {(isInstalling || (status?.install_logs && status.install_logs.length > 0)) && (
            <div className="mt-5 space-y-2 border-t border-hairline pt-4">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-ink">
                  {isFA ? 'پیشرفت نصب:' : 'Installation Progress:'}{' '}
                  <span className="text-inkSecondary">{status?.job_step || '--'}</span>
                </span>
                {status?.job_error && <Badge tone="rose">{status.job_error}</Badge>}
              </div>
              <pre
                dir="ltr"
                className="max-h-56 overflow-y-auto rounded-lg border border-hairline bg-inset p-3 font-mono text-[11px] leading-5 text-inkSecondary"
              >
                {(status?.install_logs || []).join('\n')}
              </pre>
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
                    {status?.mixgate_connected
                      ? isFA
                        ? 'متصل به MixGate API'
                        : 'MixGate API Connected'
                      : isFA
                        ? 'در انتظار اتصال API'
                        : 'API Pending'}
                  </Badge>
                  <Badge tone={status?.update_available ? 'amber' : 'neutral'}>
                    <span dir="ltr">
                      {status?.installed_bundle_hash || '--'}
                      {status?.update_available ? ` -> ${status.latest_bundle_hash}` : ''}
                    </span>
                  </Badge>
                  {status?.update_available && (
                    <Badge tone="amber" dot>
                      {isFA ? 'بروزرسانی موجود است' : 'Update Available'}
                    </Badge>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-x-5 gap-y-1 text-xs text-inkMuted">
                  <span>
                    {isFA ? 'آپتایم:' : 'Uptime:'}{' '}
                    <strong className="font-medium text-ink">
                      {formatUptime(status?.uptime_sec || 0, isFA)}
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
                  <p className="text-xs text-[#b91c1c] dark:text-[#f87171]">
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
                    <Square className="h-3.5 w-3.5" />
                    {isFA ? 'توقف' : 'Stop'}
                  </Button>
                ) : (
                  <Button
                    variant="primary"
                    size="sm"
                    onClick={() => void handleServiceAction('start')}
                    disabled={Boolean(busyAction) || isInstalling}
                  >
                    <Play className="h-3.5 w-3.5" />
                    {isFA ? 'شروع' : 'Start'}
                  </Button>
                )}

                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => void handleServiceAction('restart')}
                  disabled={Boolean(busyAction) || isInstalling}
                >
                  <RotateCw className="h-3.5 w-3.5" />
                  {isFA ? 'ری‌استارت' : 'Restart'}
                </Button>

                <Button
                  variant={status?.update_available ? 'primary' : 'secondary'}
                  size="sm"
                  onClick={() => void handleServiceAction('update')}
                  disabled={Boolean(busyAction) || isInstalling}
                >
                  <ArrowUpCircle className="h-3.5 w-3.5" />
                  {isFA ? 'بروزرسانی ربات (داخلی)' : 'Update Bot (Bundled)'}
                </Button>

                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => void handleSaveConfig(true)}
                  disabled={Boolean(busyAction) || isInstalling}
                >
                  <KeyRound className="h-3.5 w-3.5" />
                  {isFA ? 'چرخش کلید API' : 'Rotate API Key'}
                </Button>

                <Button
                  variant="danger"
                  size="sm"
                  onClick={() => setUninstallOpen(true)}
                  disabled={Boolean(busyAction) || isInstalling}
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  {isFA ? 'حذف' : 'Uninstall'}
                </Button>
              </div>
            </div>

            {(isInstalling || (status?.install_logs && status.install_logs.length > 0)) && (
              <div className="mt-4 space-y-2 border-t border-hairline pt-3">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-ink">
                    {status?.job_action || 'job'}: <span className="text-inkSecondary">{status?.job_step}</span>
                  </span>
                  {status?.job_error && <Badge tone="rose">{status.job_error}</Badge>}
                </div>
                <pre
                  dir="ltr"
                  className="max-h-40 overflow-y-auto rounded-lg border border-hairline bg-inset p-3 font-mono text-[11px] leading-5 text-inkSecondary"
                >
                  {(status?.install_logs || []).join('\n')}
                </pre>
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
                <Settings className="h-3.5 w-3.5" />
                {isFA ? 'تنظیمات' : 'Configuration'}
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
                <Terminal className="h-3.5 w-3.5" />
                {isFA ? 'لاگ زنده' : 'Live Logs'}
              </button>
            </div>
          </div>

          {activeTab === 'config' ? (
            <Card className="p-5">
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-ink">
                    {isFA ? 'توکن جدید ربات (در صورت خالی ماندن تغییر نمی‌کند)' : 'New Bot Token (leave blank to keep existing)'}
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
                    {isFA ? 'آیدی عددی ادمین(ها)' : 'Admin Telegram ID(s)'}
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
                    {isFA ? 'زبان پیش‌فرض ربات' : 'Bot Language'}
                  </label>
                  <div className="grid grid-cols-2 gap-1.5 rounded-lg border border-hairline bg-inset p-1">
                    <button
                      type="button"
                      onClick={() => setBotLang('fa')}
                      className={cn(
                        'h-7 rounded-md text-xs font-medium transition-colors',
                        botLang === 'fa' ? 'bg-accent text-accentFg' : 'text-inkSecondary hover:text-ink',
                      )}
                    >
                      فارسی (FA)
                    </button>
                    <button
                      type="button"
                      onClick={() => setBotLang('en')}
                      className={cn(
                        'h-7 rounded-md text-xs font-medium transition-colors',
                        botLang === 'en' ? 'bg-accent text-accentFg' : 'text-inkSecondary hover:text-ink',
                      )}
                    >
                      English (EN)
                    </button>
                  </div>
                </div>

                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-ink">
                    {isFA ? 'آیدی کانال لاگ (اختیاری)' : 'Log Channel ID (Optional)'}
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
                    {isFA ? 'کلید جدید Gemini AI (در صورت خالی ماندن تغییر نمی‌کند)' : 'New Gemini API Key (leave blank to keep existing)'}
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
                  {isFA
                    ? 'برای تنظیم پلن‌ها، کارت بانکی، کد تخفیف، رفرال و تیکت‌ها از منوی مدیریت داخل خود ربات تلگرام استفاده کنید.'
                    : 'Configure plans, bank cards, referrals, coupons, and support tickets directly inside the Telegram bot admin menu.'}
                </p>
                <Button
                  size="sm"
                  onClick={() => void handleSaveConfig(false)}
                  disabled={Boolean(busyAction) || isInstalling}
                >
                  <Save className="h-3.5 w-3.5" />
                  {isFA ? 'ذخیره و ری‌استارت' : 'Save & Restart'}
                </Button>
              </div>
            </Card>
          ) : (
            <Card className="p-4">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="text-xs font-medium text-inkSecondary">
                    {isFA ? 'تعداد خطوط:' : 'Lines:'}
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
                    <RefreshCw className={cn('h-3.5 w-3.5', logsLoading && 'animate-spin')} />
                    {isFA ? 'بروزرسانی' : 'Refresh'}
                  </Button>
                  <Button variant="secondary" size="sm" onClick={() => void handleCopyLogs()} disabled={logLines.length === 0}>
                    {copiedLogs ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedLogs ? (isFA ? 'کپی شد' : 'Copied') : isFA ? 'کپی' : 'Copy'}
                  </Button>
                </div>
              </div>
              <pre
                dir="ltr"
                className="h-[420px] overflow-auto rounded-lg border border-hairline bg-inset p-3 font-mono text-[11px] leading-5 text-inkSecondary"
              >
                {logLines.length > 0
                  ? logLines.join('\n')
                  : isFA
                    ? 'لاگی ثبت نشده است.'
                    : 'No journalctl logs available.'}
              </pre>
            </Card>
          )}
        </>
      )}

      <Modal
        open={uninstallOpen}
        title={isFA ? 'حذف ربات فروش MixGate' : 'Uninstall MixGate Sales Bot'}
        onClose={() => setUninstallOpen(false)}
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="secondary" size="sm" onClick={() => setUninstallOpen(false)}>
              {isFA ? 'انصراف' : 'Cancel'}
            </Button>
            <Button
              variant="danger"
              size="sm"
              onClick={() => void handleServiceAction('uninstall')}
              disabled={busyAction === 'uninstall'}
            >
              <Trash2 className="h-3.5 w-3.5" />
              {isFA ? 'تأیید حذف' : 'Confirm Uninstall'}
            </Button>
          </div>
        }
      >
        <div className="space-y-4 text-xs text-inkSecondary">
          <p>
            {isFA
              ? 'سرویس mixgate-bot.service متوقف و حذف شده و فایل‌های ربات از /opt/mixgate-bot پاک می‌شوند.'
              : 'This stops and removes mixgate-bot.service and deletes the bot runtime files from /opt/mixgate-bot.'}
          </p>
          <button
            type="button"
            onClick={() => setKeepData((prev) => !prev)}
            className="flex w-full items-center gap-2.5 rounded-lg border border-hairline bg-inset px-3 py-2.5 text-start transition-colors hover:border-hairlineHover"
          >
            <span
              className={cn(
                'flex h-4 w-4 shrink-0 items-center justify-center rounded border transition-colors',
                keepData
                  ? 'border-accent bg-accent text-accentFg'
                  : 'border-hairline bg-surface',
              )}
            >
              {keepData && <Check className="h-3 w-3" />}
            </span>
            <span className="text-ink">
              {isFA ? 'حفظ دیتابیس ربات و اطلاعات کاربران (/opt/mixgate-bot/data)' : 'Keep bot database & user data (/opt/mixgate-bot/data)'}
            </span>
          </button>
        </div>
      </Modal>
    </div>
  );
}
