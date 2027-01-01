import { useEffect, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowsClockwise, Check, Eye, EyeSlash, Lightning, PaperPlaneTilt } from './icons';
import { api, localizedErrorMessage } from '../lib/api';
import { useI18n } from '../i18n/I18nContext';
import type { NotifySettingsConfig } from '../types';
import { Badge, Button, Card, Input } from './ui/Primitives';
import { Switch } from './ui/Controls';
import { Select } from './ui/Select';

const EMPTY_CONFIG: NotifySettingsConfig = {
  smtp: {
    enabled: false,
    host: '',
    port: 587,
    username: '',
    password: '',
    has_password: false,
    from_address: '',
    from_name: 'MixGate',
    recipients: '',
    encryption: 'starttls',
  },
  discord: {
    enabled: false,
    webhook_url: '',
    has_webhook_url: false,
    webhook_url_masked: '',
  },
  events: {
    on_admin_login: false,
    on_node_offline: true,
    on_backup_result: true,
    on_client_expiry: true,
    on_traffic_spike: true,
  },
  traffic_spike: {
    enabled: false,
    threshold_gb: 10,
    window_minutes: 60,
    cooldown_minutes: 60,
  },
};

export function NotificationsSettingsPanel({
  onNotice,
  onError,
}: {
  onNotice: (msg: string) => void;
  onError: (err: unknown, fallback: string) => void;
}) {
  const { t } = useI18n();
  const queryClient = useQueryClient();

  const [form, setForm] = useState<NotifySettingsConfig>(EMPTY_CONFIG);
  const [showSmtpPass, setShowSmtpPass] = useState(false);
  const [showDiscordUrl, setShowDiscordUrl] = useState(false);
  const [geoSource, setGeoSource] = useState<'loyalsoldier' | 'iran'>('loyalsoldier');
  const hydratedRef = useRef(false);

  const cfgQuery = useQuery({
    queryKey: ['settings-notify-config'],
    queryFn: api.getNotifyConfig,
  });

  useEffect(() => {
    if (cfgQuery.data?.config && !hydratedRef.current) {
      hydratedRef.current = true;
      setForm({
        ...cfgQuery.data.config,
        smtp: { ...cfgQuery.data.config.smtp, password: '' },
        discord: { ...cfgQuery.data.config.discord, webhook_url: '' },
      });
    }
  }, [cfgQuery.data]);

  const saveMutation = useMutation({
    mutationFn: api.updateNotifyConfig,
    onSuccess: () => {
      hydratedRef.current = false;
      queryClient.invalidateQueries({ queryKey: ['settings-notify-config'] });
      onNotice(t.settings.notifySaved);
    },
    onError: (err) => onError(err, t.operationFailed),
  });

  const testEmailMutation = useMutation({
    mutationFn: () => api.testEmailNotification(form.smtp),
    onSuccess: () => onNotice(t.settings.smtpTestOk),
    onError: (err) => onError(err, t.operationFailed),
  });

  const testDiscordMutation = useMutation({
    mutationFn: () => api.testDiscordNotification(form.discord.webhook_url || undefined),
    onSuccess: () => onNotice(t.settings.discordTestOk),
    onError: (err) => onError(err, t.operationFailed),
  });

  const geoMutation = useMutation({
    mutationFn: () => api.updateGeoFiles(geoSource),
    onSuccess: (res) => {
      const msg = t.settings.geoUpdateOk.replace('{nodes}', String(res.reloaded_nodes));
      onNotice(res.local_warning ? `${msg} (${res.local_warning})` : msg);
    },
    onError: (err) => onError(err, localizedErrorMessage(err, t.operationFailed)),
  });

  const configReady = Boolean(cfgQuery.data?.config) && !cfgQuery.isError;

  return (
    <div className="space-y-4">
      {cfgQuery.isLoading && (
        <Card className="p-4 text-center text-xs text-inkMuted">{t.loading}</Card>
      )}
      {cfgQuery.isError && (
        <Card className="p-4 text-center text-xs text-bad">{t.loadFailed}</Card>
      )}
      <Card className="space-y-5 p-5">
        <div>
          <h3 className="text-sm font-semibold text-ink">{t.settings.notifyTitle}</h3>
          <p className="mt-0.5 text-xs text-inkMuted">{t.settings.notifyHint}</p>
        </div>

        <div className="space-y-3 rounded-lg border border-hairline bg-panel p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="text-xs font-semibold text-ink">{t.settings.smtpTitle}</span>
              {form.smtp.has_password && <Badge tone="emerald">{t.enabled}</Badge>}
            </div>
            <Switch
              checked={form.smtp.enabled}
              onChange={(checked) => setForm((prev) => ({ ...prev, smtp: { ...prev.smtp, enabled: checked } }))}
            />
          </div>

          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.settings.smtpHost}</label>
              <Input
                dir="ltr"
                value={form.smtp.host}
                onChange={(e) => setForm((prev) => ({ ...prev, smtp: { ...prev.smtp, host: e.target.value } }))}
                placeholder="smtp.example.com"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.settings.smtpPort}</label>
              <Input
                dir="ltr"
                type="number"
                value={form.smtp.port ? String(form.smtp.port) : ''}
                onChange={(e) =>
                  setForm((prev) => ({ ...prev, smtp: { ...prev.smtp, port: Math.min(65535, Math.max(0, Math.trunc(Number(e.target.value) || 0))) } }))
                }
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.settings.smtpEncryption}</label>
              <Select
                value={form.smtp.encryption}
                onChange={(v) =>
                  setForm((prev) => ({
                    ...prev,
                    smtp: { ...prev.smtp, encryption: v as 'starttls' | 'tls' | 'none' },
                  }))
                }
                options={[
                  { value: 'starttls', label: t.settings.smtpEncStartTLS },
                  { value: 'tls', label: t.settings.smtpEncTLS },
                  { value: 'none', label: t.settings.smtpEncNone },
                ]}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.settings.smtpUsername}</label>
              <Input
                dir="ltr"
                value={form.smtp.username}
                onChange={(e) => setForm((prev) => ({ ...prev, smtp: { ...prev.smtp, username: e.target.value } }))}
                placeholder="alerts@example.com"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.settings.smtpPassword}</label>
              <div className="relative">
                <Input
                  dir="ltr"
                  type={showSmtpPass ? 'text' : 'password'}
                  value={form.smtp.password ?? ''}
                  onChange={(e) => setForm((prev) => ({ ...prev, smtp: { ...prev.smtp, password: e.target.value } }))}
                  placeholder={form.smtp.has_password ? t.settings.smtpPasswordSaved : '••••••••'}
                  className="pe-9"
                />
                <button
                  type="button"
                  onClick={() => setShowSmtpPass((v) => !v)}
                  className="absolute end-2 top-2 text-inkMuted hover:text-ink"
                >
                  {showSmtpPass ? <EyeSlash size={15} /> : <Eye size={15} />}
                </button>
              </div>
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.settings.smtpFromAddress}</label>
              <Input
                dir="ltr"
                value={form.smtp.from_address}
                onChange={(e) => setForm((prev) => ({ ...prev, smtp: { ...prev.smtp, from_address: e.target.value } }))}
                placeholder="alerts@example.com"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.settings.smtpFromName}</label>
              <Input
                value={form.smtp.from_name}
                onChange={(e) => setForm((prev) => ({ ...prev, smtp: { ...prev.smtp, from_name: e.target.value } }))}
                placeholder="MixGate"
              />
            </div>
            <div className="sm:col-span-2">
              <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.settings.smtpRecipients}</label>
              <Input
                dir="ltr"
                value={form.smtp.recipients}
                onChange={(e) => setForm((prev) => ({ ...prev, smtp: { ...prev.smtp, recipients: e.target.value } }))}
                placeholder="admin@example.com, ops@example.com"
              />
            </div>
          </div>

          <div className="flex justify-end">
            <Button
              type="button"
              size="sm"
              variant="secondary"
              disabled={!configReady || testEmailMutation.isPending}
              onClick={() => testEmailMutation.mutate()}
            >
              <PaperPlaneTilt size={14} />
              {t.settings.smtpTestBtn}
            </Button>
          </div>
        </div>

        <div className="space-y-3 rounded-lg border border-hairline bg-panel p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="text-xs font-semibold text-ink">{t.settings.discordTitle}</span>
              {form.discord.has_webhook_url && (
                <Badge tone="emerald">{form.discord.webhook_url_masked || t.enabled}</Badge>
              )}
            </div>
            <Switch
              checked={form.discord.enabled}
              onChange={(checked) => setForm((prev) => ({ ...prev, discord: { ...prev.discord, enabled: checked } }))}
            />
          </div>

          <div className="relative">
            <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.settings.discordWebhookUrl}</label>
            <div className="relative">
              <Input
                dir="ltr"
                type={showDiscordUrl ? 'text' : 'password'}
                value={form.discord.webhook_url ?? ''}
                onChange={(e) =>
                  setForm((prev) => ({ ...prev, discord: { ...prev.discord, webhook_url: e.target.value } }))
                }
                placeholder={
                  form.discord.has_webhook_url
                    ? t.settings.discordWebhookSaved
                    : 'https://discord.com/api/webhooks/...'
                }
                className="pe-9 font-mono text-xs"
              />
              <button
                type="button"
                onClick={() => setShowDiscordUrl((v) => !v)}
                className="absolute end-2 top-2 text-inkMuted hover:text-ink"
              >
                {showDiscordUrl ? <EyeSlash size={15} /> : <Eye size={15} />}
              </button>
            </div>
          </div>

          <div className="flex justify-end">
            <Button
              type="button"
              size="sm"
              variant="secondary"
              disabled={!configReady || testDiscordMutation.isPending}
              onClick={() => testDiscordMutation.mutate()}
            >
              <Lightning size={14} />
              {t.settings.discordTestBtn}
            </Button>
          </div>
        </div>

        <div className="grid gap-4 lg:grid-cols-2">
          <div className="space-y-2.5 rounded-lg border border-hairline bg-panel p-4">
            <span className="block text-xs font-semibold text-ink">{t.settings.eventsTitle}</span>
            {(
              [
                ['on_admin_login', t.settings.eventAdminLogin],
                ['on_node_offline', t.settings.eventNodeOffline],
                ['on_backup_result', t.settings.eventBackupResult],
                ['on_client_expiry', t.settings.eventClientExpiry],
                ['on_traffic_spike', t.settings.eventTrafficSpike],
              ] as const
            ).map(([key, label]) => (
              <div key={key} className="flex items-center justify-between text-xs text-inkSecondary">
                <span>{label}</span>
                <Switch
                  checked={form.events[key]}
                  onChange={(checked) =>
                    setForm((prev) => ({ ...prev, events: { ...prev.events, [key]: checked } }))
                  }
                />
              </div>
            ))}
          </div>

          <div className="space-y-3 rounded-lg border border-hairline bg-panel p-4">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-ink">{t.settings.spikeTitle}</span>
              <Switch
                checked={form.traffic_spike.enabled}
                onChange={(checked) =>
                  setForm((prev) => ({
                    ...prev,
                    traffic_spike: { ...prev.traffic_spike, enabled: checked },
                  }))
                }
              />
            </div>
            <p className="text-[11px] text-inkMuted">{t.settings.spikeHint}</p>
            <div className="grid gap-2.5 sm:grid-cols-3">
              <div>
                <label className="mb-1 block text-[11px] font-medium text-inkSecondary">
                  {t.settings.spikeThresholdGB}
                </label>
                <Input
                  dir="ltr"
                  type="number"
                  step="0.5"
                  min={0.5}
                  value={form.traffic_spike.threshold_gb ? String(form.traffic_spike.threshold_gb) : ''}
                  onChange={(e) =>
                    setForm((prev) => ({
                      ...prev,
                      traffic_spike: { ...prev.traffic_spike, threshold_gb: Math.max(0, Number(e.target.value) || 0) },
                    }))
                  }
                />
              </div>
              <div>
                <label className="mb-1 block text-[11px] font-medium text-inkSecondary">
                  {t.settings.spikeWindowMin}
                </label>
                <Input
                  dir="ltr"
                  type="number"
                  min={5}
                  max={1440}
                  value={form.traffic_spike.window_minutes ? String(form.traffic_spike.window_minutes) : ''}
                  onChange={(e) =>
                    setForm((prev) => ({
                      ...prev,
                      traffic_spike: { ...prev.traffic_spike, window_minutes: Math.max(0, Math.trunc(Number(e.target.value) || 0)) },
                    }))
                  }
                />
              </div>
              <div>
                <label className="mb-1 block text-[11px] font-medium text-inkSecondary">
                  {t.settings.spikeCooldownMin}
                </label>
                <Input
                  dir="ltr"
                  type="number"
                  min={5}
                  max={1440}
                  value={form.traffic_spike.cooldown_minutes ? String(form.traffic_spike.cooldown_minutes) : ''}
                  onChange={(e) =>
                    setForm((prev) => ({
                      ...prev,
                      traffic_spike: { ...prev.traffic_spike, cooldown_minutes: Math.max(0, Math.trunc(Number(e.target.value) || 0)) },
                    }))
                  }
                />
              </div>
            </div>
          </div>
        </div>

        <div className="flex justify-end">
          <Button
            type="button"
            disabled={!configReady || saveMutation.isPending}
            onClick={() => saveMutation.mutate(form)}
          >
            <Check size={14} />
            {t.saveChanges}
          </Button>
        </div>
      </Card>

      <Card className="space-y-3 p-5">
        <div>
          <h3 className="text-sm font-semibold text-ink">{t.settings.geoTitle}</h3>
          <p className="mt-0.5 text-xs text-inkMuted">{t.settings.geoHint}</p>
        </div>
        <div className="flex flex-wrap items-end gap-3">
          <div className="w-64">
            <label className="mb-1 block text-xs font-medium text-inkSecondary">{t.settings.geoSource}</label>
            <Select
              value={geoSource}
              onChange={(v) => setGeoSource(v as 'loyalsoldier' | 'iran')}
              options={[
                { value: 'loyalsoldier', label: t.settings.geoSourceLoyalsoldier },
                { value: 'iran', label: t.settings.geoSourceIran },
              ]}
            />
          </div>
          <Button type="button" variant="secondary" disabled={geoMutation.isPending} onClick={() => geoMutation.mutate()}>
            <ArrowsClockwise size={14} className={geoMutation.isPending ? 'animate-spin' : ''} />
            {t.settings.geoUpdateBtn}
          </Button>
        </div>
      </Card>
    </div>
  );
}
