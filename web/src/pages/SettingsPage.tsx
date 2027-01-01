import React, { useEffect, useState } from 'react';
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import QRCode from 'qrcode';
import {
  Archive,
  ArrowCounterClockwise,
  ArrowSquareOut,
  Check,
  CheckCircle,
  Code,
  Copy,
  Database,
  Desktop,
  DeviceMobile,
  DownloadSimple,
  Eye,
  FileCode,
  Globe,
  Link,
  Lock,
  LockOpen,
  PaperPlaneTilt,
  Plus,
  Robot,
  ShieldCheck,
  Sparkle,
  Swatches,
  Trash,
  UploadSimple,
  Warning,
  WebhooksLogo,
  X,
} from '../components/icons';
import { api, localizedErrorMessage } from '../lib/api';
import type { DatabaseResetResponse, StepUpCreds } from '../lib/api';
import { StepUpModal } from '../components/StepUpModal';
import { copyToClipboard } from '../lib/clipboard';
import { useI18n } from '../i18n/I18nContext';
import { ACCENT_PRESETS, THEME_PRESETS, type ThemeId, useTheme } from '../theme/ThemeContext';
import { cn, formatDateTime } from '../lib/utils';
import { SubTemplateThumb } from '../components/SubTemplateThumb';
import { NotificationsSettingsPanel } from '../components/NotificationsSettingsPanel';
import type { Admin, SSLMode, SubTheme, TelegramSettings } from '../types';
import { Badge, Button, Card, Input, Modal } from '../components/ui/Primitives';
import { Switch, Tabs } from '../components/ui/Controls';
import { useConfirm } from '../components/ui/ConfirmModal';
import { FileDropButton } from '../components/ui/FileDropButton';
import { DateDurationPicker } from '../components/ui/DateDurationPicker';
import { Select } from '../components/ui/Select';
import { MultiSelect, TagChips } from '../components/ui/MultiSelect';

interface SettingsPageProps {
  currentAdmin: Admin;
  onAdminUpdated: () => void;
}

type SettingsTab =
  | 'general'
  | 'sub'
  | 'ssl'
  | 'api'
  | 'telegram'
  | 'notifications'
  | 'backup'
  | 'security';

const TIMEZONE_OPTIONS = [
  { value: 'UTC', label: 'UTC (+00:00)' },
  { value: '+03:30', label: 'Asia/Tehran (+03:30)' },
  { value: '+01:00', label: 'CET (+01:00)' },
  { value: '+02:00', label: 'EET (+02:00)' },
  { value: '+03:00', label: 'UTC+03:00 (+03:00)' },
  { value: '+04:00', label: 'Gulf (+04:00)' },
  { value: '+05:30', label: 'IST (+05:30)' },
  { value: '+08:00', label: 'UTC+08:00 (+08:00)' },
  { value: '-05:00', label: 'EST (-05:00)' },
  { value: '-08:00', label: 'PST (-08:00)' },
];

const BACKUP_TIMEZONE_OPTIONS = [
  { value: 'Asia/Tehran', label: 'Asia/Tehran (UTC+03:30)' },
  { value: 'UTC', label: 'UTC (+00:00)' },
  { value: 'Europe/Berlin', label: 'Europe/Berlin (UTC+01:00)' },
  { value: 'Europe/Istanbul', label: 'Europe/Istanbul (UTC+03:00)' },
  { value: 'Asia/Dubai', label: 'Asia/Dubai (UTC+04:00)' },
  { value: 'Europe/London', label: 'Europe/London (UTC+00:00)' },
  { value: 'America/New_York', label: 'America/New_York (UTC-05:00)' },
  { value: 'America/Los_Angeles', label: 'America/Los_Angeles (UTC-08:00)' },
  { value: 'Asia/Singapore', label: 'Asia/Singapore (UTC+08:00)' },
];

function SettingsSection({
  title,
  hint,
  action,
  children,
}: {
  title: React.ReactNode;
  hint?: React.ReactNode;
  action?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <div className="grid gap-3 border-b border-hairline pb-6 last:border-b-0 last:pb-0 lg:grid-cols-[240px_minmax(0,1fr)] lg:gap-8">
      <div className="space-y-1.5">
        <h2 className="text-[15px] font-semibold text-ink">{title}</h2>
        {hint && <p className="text-xs leading-relaxed text-inkMuted">{hint}</p>}
        {action && <div className="pt-1">{action}</div>}
      </div>
      <div className="min-w-0">{children}</div>
    </div>
  );
}

export function SettingsPage({ currentAdmin, onAdminUpdated }: SettingsPageProps) {
  const { lang, t } = useI18n();
  const { theme, themeId, setThemeId, accent, setAccent } = useTheme();
  const queryClient = useQueryClient();
  const confirm = useConfirm();
  const isSuper = currentAdmin.role === 'super_admin';
  const activeThemePreset = THEME_PRESETS.find((p) => p.id === themeId) ?? THEME_PRESETS[0];
  const themeDescKey = (id: ThemeId) => `${id}Desc` as `${ThemeId}Desc`;

  const [activeTab, setActiveTab] = useState<SettingsTab>(isSuper ? 'general' : 'security');
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const [copiedId, setCopiedId] = useState('');

  const [panelDomain, setPanelDomain] = useState('');
  const [subDomain, setSubDomain] = useState('');
  const [strictDomainLock, setStrictDomainLock] = useState(false);
  const [nginxBusy, setNginxBusy] = useState(false);
  const [nginxDisableBusy, setNginxDisableBusy] = useState(false);
  const [nginxPreview, setNginxPreview] = useState<{
    message: string;
    config: string;
    panelDNS?: string;
    subDNS?: string;
  } | null>(null);
  const [panelPathDraft, setPanelPathDraft] = useState('');
  const [panelPathBusy, setPanelPathBusy] = useState(false);
  const [panelPort, setPanelPort] = useState('2053');
  const [subPort, setSubPort] = useState('2096');
  const [globalDns, setGlobalDns] = useState('1.1.1.1, 8.8.8.8');
  const [panelEnabled, setPanelEnabled] = useState(true);
  const [autoProfile, setAutoProfile] = useState('hybrid_wg_reality');
  const [autoUpdateAgents, setAutoUpdateAgents] = useState(true);
  const [engineStealthAlias, setEngineStealthAlias] = useState('mg-engine');
  const [antiBanPrivate, setAntiBanPrivate] = useState(true);
  const [antiBanTorrent, setAntiBanTorrent] = useState(true);
  const [antiBanPorts, setAntiBanPorts] = useState(true);
  const [remarkModel, setRemarkModel] = useState('-ie');
  const [remarkPreset, setRemarkPreset] = useState('-ie');

  const [subTheme, setSubTheme] = useState<SubTheme>('bento');
  const [subBrandTitle, setSubBrandTitle] = useState('MixGate');
  const [subSupportUrl, setSubSupportUrl] = useState('');
  const [subAnnouncement, setSubAnnouncement] = useState('');
  const [subCustomMode, setSubCustomMode] = useState(false);
  const [customHtmlDraft, setCustomHtmlDraft] = useState('');
  const [hasCustomSaved, setHasCustomSaved] = useState(false);
  const [subTemplateBusy, setSubTemplateBusy] = useState(false);
  const [subPreviewOpen, setSubPreviewOpen] = useState(false);
  const [subPreviewTheme, setSubPreviewTheme] = useState<string>('bento');
  const [subPreviewLang, setSubPreviewLang] = useState<'en' | 'fa'>('en');
  const [subPreviewViewport, setSubPreviewViewport] = useState<'desktop' | 'mobile'>('desktop');
  const [subPreviewSrcDoc, setSubPreviewSrcDoc] = useState<string | null>(null);
  const [subPreviewNonce, setSubPreviewNonce] = useState(0);

  const [sslMode, setSslMode] = useState<SSLMode>('none');
  const [certPath, setCertPath] = useState('');
  const [keyPath, setKeyPath] = useState('');
  const [subCertPath, setSubCertPath] = useState('');
  const [subKeyPath, setSubKeyPath] = useState('');
  const [acmeEmail, setAcmeEmail] = useState('');
  const [uploadTarget, setUploadTarget] = useState<'panel' | 'sub'>('panel');
  const [uploadCertPem, setUploadCertPem] = useState('');
  const [uploadKeyPem, setUploadKeyPem] = useState('');

  const [keyModalOpen, setKeyModalOpen] = useState(false);
  const [newKeyName, setNewKeyName] = useState('');
  const [newKeyAdminId, setNewKeyAdminId] = useState('');
  const [newKeyRpm, setNewKeyRpm] = useState('120');
  const [newKeyScopes, setNewKeyScopes] = useState<string[]>(['info:read', 'clients:read', 'clients:write']);
  const [newKeyExpiry, setNewKeyExpiry] = useState('');
  const [revealedApiKey, setRevealedApiKey] = useState('');

  const [whModalOpen, setWhModalOpen] = useState(false);
  const [whName, setWhName] = useState('');
  const [whUrl, setWhUrl] = useState('');
  const [whSecret, setWhSecret] = useState('');
  const [whEvents, setWhEvents] = useState<string[]>(['client.created', 'client.expired', 'node.offline']);
  const [revealedWhSecret, setRevealedWhSecret] = useState('');

  const [tgForm, setTgForm] = useState<TelegramSettings>({
    tg_enabled: false,
    has_bot_token: false,
    tg_bot_token: '',
    tg_chat_ids: [],
    tg_api_base_url: 'https://api.telegram.org',
    tg_daily_report_enabled: false,
    tg_daily_report_time: '09:00',
    tg_daily_report_timezone: 'UTC',
    tg_backup_enabled: false,
    tg_backup_interval_hours: 24,
    tg_auto_backup_enabled: true,
    tg_backup_time: '01:00',
    tg_backup_timezone: 'Asia/Tehran',
    tg_alerts_node_status: true,
    tg_alerts_tunnel_status: true,
    tg_alerts_security_ban: true,
    tg_alerts_client_limits: true,
  });

  const [backupPassphraseDraft, setBackupPassphraseDraft] = useState('');
  const [restoreFile, setRestoreFile] = useState<File | null>(null);
  const [restorePassphrase, setRestorePassphrase] = useState('');
  const [restoreConfirmOpen, setRestoreConfirmOpen] = useState(false);
  const [backupBusy, setBackupBusy] = useState(false);
  const [dbResetConfirm, setDbResetConfirm] = useState('');
  const [dbResetBusy, setDbResetBusy] = useState(false);
  const [dbResetResult, setDbResetResult] = useState<DatabaseResetResponse | null>(null);
  const [stepUpAction, setStepUpAction] = useState<((creds: StepUpCreds) => void) | null>(null);
  const requestStepUp = (action: (creds: StepUpCreds) => void) => setStepUpAction(() => action);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [totpSecret, setTotpSecret] = useState('');
  const [totpQrDataUrl, setTotpQrDataUrl] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [totpBusy, setTotpBusy] = useState(false);
  const [auditSearch, setAuditSearch] = useState('');

  const settingsQuery = useQuery({
    queryKey: ['settings'],
    queryFn: api.getSettings,
  });

  const sslQuery = useQuery({
    queryKey: ['settings-ssl'],
    queryFn: api.getSSLSettings,
    enabled: isSuper && (activeTab === 'ssl' || activeTab === 'general'),
  });

  const apiKeysQuery = useQuery({
    queryKey: ['api-keys'],
    queryFn: api.listAPIKeys,
    enabled: isSuper && activeTab === 'api',
  });

  const webhooksQuery = useQuery({
    queryKey: ['webhooks'],
    queryFn: api.listWebhooks,
    enabled: isSuper && activeTab === 'api',
  });

  const adminsQuery = useQuery({
    queryKey: ['admins'],
    queryFn: api.listAdmins,
    enabled: isSuper && activeTab === 'api',
  });

  const tgQuery = useQuery({
    queryKey: ['settings-telegram'],
    queryFn: api.getTelegramSettings,
    enabled: isSuper && activeTab === 'telegram',
  });

  const backupInfoQuery = useQuery({
    queryKey: ['settings-backup'],
    queryFn: api.getBackupInfo,
    enabled: isSuper && activeTab === 'backup',
  });

  const previewClientsQuery = useQuery({
    queryKey: ['clients-preview-sample'],
    queryFn: () => api.listClients(),
    enabled: isSuper && activeTab === 'sub',
  });

  const subTemplateQuery = useQuery({
    queryKey: ['settings-sub-template'],
    queryFn: api.getSubTemplate,
    enabled: isSuper && activeTab === 'sub',
  });

  const auditQuery = useInfiniteQuery({
    queryKey: ['audit-logs', auditSearch],
    queryFn: ({ pageParam }) => api.listAuditLogs(60, pageParam, auditSearch),
    initialPageParam: 0,
    getNextPageParam: (lastPage, allPages) => {
      const loaded = allPages.reduce((sum, page) => sum + page.logs.length, 0);
      return loaded < lastPage.total ? loaded : undefined;
    },
    enabled: isSuper && activeTab === 'security',
  });
  const auditLogs = auditQuery.data?.pages.flatMap((page) => page.logs) ?? [];

  useEffect(() => {
    const s = settingsQuery.data?.settings;
    if (!s) return;
    setPanelDomain(s.panel_domain);
    setSubDomain(s.sub_domain);
    setStrictDomainLock(Boolean(s.strict_domain_lock));
    setPanelPathDraft((s.panel_path || currentAdmin.custom_path || '').replace(/^\/+/, ''));
    setPanelPort(String(s.panel_port));
    setSubPort(String(s.sub_port));
    setGlobalDns(s.global_dns);
    setPanelEnabled(s.panel_enabled);
    const rawTheme = (s.sub_theme || '').toLowerCase();
    const themeMap: Record<string, SubTheme> = {
      bento: 'bento',
      glass: 'glass',
      minimal: 'minimal',
      mobile_app: 'mobile_app',
      'linear-dark': 'bento',
      'slate-emerald': 'bento',
      'terminal-mono': 'bento',
      'obsidian-warm': 'bento',
      'cyber-grid': 'bento',
      'obsidian-gold': 'bento',
      carbon_dark: 'bento',
      'carbon-dark': 'bento',
      'liquid-glass': 'glass',
      'aurora-neon': 'glass',
      emerald_glass: 'glass',
      'emerald-glass': 'glass',
      'swiss-light': 'minimal',
      'minimal-pearl': 'minimal',
      minimal_light: 'minimal',
      'minimal-light': 'minimal',
      'ios-card': 'mobile_app',
      'sunset-wave': 'mobile_app',
    };
    const normalizedTheme: SubTheme = themeMap[rawTheme] ?? 'bento';
    setSubTheme(normalizedTheme);
    setSubBrandTitle(s.sub_brand_title || 'MixGate');
    setSubSupportUrl(s.sub_support_url || '');
    setSubAnnouncement(s.sub_announcement || '');
    setSubCustomMode(Boolean(s.sub_custom_template_enabled));
    setHasCustomSaved(Boolean(s.has_custom_sub_template));
    setAutoProfile(s.autoconfig_default_profile || 'hybrid_wg_reality');
    setAutoUpdateAgents(s.auto_update_agents ?? true);
    setEngineStealthAlias(s.engine_stealth_alias || 'mg-engine');
    setAntiBanPrivate(s.antiban_block_private ?? true);
    setAntiBanTorrent(s.antiban_block_bittorrent ?? true);
    setAntiBanPorts(s.antiban_block_abuse_ports ?? true);
    setRemarkModel(s.remark_model || '-ie');
    setRemarkPreset(s.remark_preset || s.remark_model || '-ie');
  }, [settingsQuery.data]);

  useEffect(() => {
    const tpl = subTemplateQuery.data;
    if (!tpl) return;
    setCustomHtmlDraft(tpl.html || '');
    setHasCustomSaved(tpl.has_template);
    setSubCustomMode(tpl.enabled);
  }, [subTemplateQuery.data]);

  useEffect(() => {
    const ssl = sslQuery.data?.ssl;
    if (!ssl) return;
    setSslMode(ssl.mode);
    setCertPath(ssl.cert_path);
    setKeyPath(ssl.key_path);
    setSubCertPath(ssl.sub_cert_path);
    setSubKeyPath(ssl.sub_key_path);
    setAcmeEmail(ssl.acme_email);
  }, [sslQuery.data]);

  useEffect(() => {
    const tg = tgQuery.data?.telegram;
    if (!tg) return;
    setTgForm({
      ...tg,
      tg_auto_backup_enabled: tg.tg_auto_backup_enabled ?? true,
      tg_backup_time: tg.tg_backup_time || '01:00',
      tg_backup_timezone: tg.tg_backup_timezone || 'Asia/Tehran',
      tg_bot_token: '',
    });
  }, [tgQuery.data]);

  const handleCopy = async (id: string, val: string) => {
    const ok = await copyToClipboard(val);
    if (ok) {
      setCopiedId(id);
      window.setTimeout(() => setCopiedId(''), 2000);
    }
  };

  const showError = (err: unknown, fallback: string = t.operationFailed) => {
    setFeedback({
      type: 'err',
      text: localizedErrorMessage(err, fallback),
    });
  };

  const saveSettingsMutation = useMutation({
    mutationFn: api.updateSettings,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      setFeedback({ type: 'ok', text: t.settings.savedOk });
    },
    onError: (err) => showError(err, t.operationFailed),
  });

  const submitCoreSettings = (e: React.FormEvent) => {
    e.preventDefault();
    if (!settingsQuery.data?.settings || saveSettingsMutation.isPending) return;
    const panelPortNum = Number(panelPort);
    const subPortNum = Number(subPort);
    if (
      !Number.isInteger(panelPortNum) ||
      panelPortNum < 1 ||
      panelPortNum > 65535 ||
      !Number.isInteger(subPortNum) ||
      subPortNum < 1 ||
      subPortNum > 65535
    ) {
      setFeedback({ type: 'err', text: t.invalidPort });
      return;
    }
    setFeedback(null);
    saveSettingsMutation.mutate({
      panel_domain: panelDomain,
      sub_domain: subDomain,
      strict_domain_lock: strictDomainLock,
      panel_port: panelPortNum,
      sub_port: subPortNum,
      global_dns: globalDns,
      panel_enabled: panelEnabled,
      sub_theme: subTheme,
      sub_brand_title: subBrandTitle,
      sub_support_url: subSupportUrl,
      sub_announcement: subAnnouncement,
      sub_custom_template_enabled: subCustomMode && hasCustomSaved,
      autoconfig_default_profile: autoProfile,
      auto_update_agents: autoUpdateAgents,
      engine_stealth_alias: engineStealthAlias.trim() || 'mg-engine',
      antiban_block_private: antiBanPrivate,
      antiban_block_bittorrent: antiBanTorrent,
      antiban_block_abuse_ports: antiBanPorts,
      remark_model: remarkModel,
      remark_preset: remarkPreset,
    });
  };

  const handleApplyNginx = async (dryRun: boolean) => {
    setFeedback(null);
    setNginxBusy(true);
    try {
      const resp = await api.applyNginxSettings({
        panel_domain: panelDomain.trim(),
        sub_domain: subDomain.trim(),
        strict_domain_lock: strictDomainLock,
        dry_run: dryRun,
      });
      const r = resp.result;
      setNginxPreview({
        message: r.message,
        config: r.config_preview,
        panelDNS: r.panel_dns
          ? `${r.panel_dns.domain}: ${r.panel_dns.error || (r.panel_dns.resolved_ips || []).join(', ') || 'none'}`
          : undefined,
        subDNS: r.sub_dns
          ? `${r.sub_dns.domain}: ${r.sub_dns.error || (r.sub_dns.resolved_ips || []).join(', ') || 'none'}`
          : undefined,
      });
      setFeedback({ type: 'ok', text: r.message });
      if (!dryRun) {
        queryClient.invalidateQueries({ queryKey: ['settings'] });
      }
    } catch (err) {
      setFeedback({ type: 'err', text: localizedErrorMessage(err, t.operationFailed) });
    } finally {
      setNginxBusy(false);
    }
  };

  const handleDisableNginx = async () => {
    const ok = await confirm({
      title: t.settings.disableNginxConfirmTitle,
      message: t.settings.disableNginxConfirm,
      confirmLabel: t.settings.disableNginxUnlock,
      danger: true,
    });
    if (!ok) return;
    setFeedback(null);
    setNginxDisableBusy(true);
    try {
      const resp = await api.disableNginxSettings();
      setStrictDomainLock(false);
      setSslMode('none');
      setNginxPreview(null);
      setFeedback({ type: 'ok', text: resp.result?.message || t.settings.savedOk });
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      queryClient.invalidateQueries({ queryKey: ['settings-ssl'] });
    } catch (err) {
      setFeedback({ type: 'err', text: localizedErrorMessage(err, t.operationFailed) });
    } finally {
      setNginxDisableBusy(false);
    }
  };

  const handleStrictDomainLockToggle = async (next: boolean) => {
    if (next) {
      setStrictDomainLock(true);
      return;
    }
    const serverLocked = Boolean(
      settingsQuery.data?.settings?.strict_domain_lock || settingsQuery.data?.settings?.nginx_active,
    );
    const ok = await confirm({
      title: t.settings.disableNginxConfirmTitle,
      message: serverLocked ? t.settings.disableNginxConfirm : t.settings.unlockDomainConfirm,
      confirmLabel: t.confirmAction,
      danger: serverLocked,
    });
    if (!ok) return;
    if (serverLocked) {
      setFeedback(null);
      setNginxDisableBusy(true);
      try {
        const resp = await api.disableNginxSettings();
        setStrictDomainLock(false);
        setSslMode('none');
        setNginxPreview(null);
        setFeedback({ type: 'ok', text: resp.result?.message || t.settings.savedOk });
        queryClient.invalidateQueries({ queryKey: ['settings'] });
        queryClient.invalidateQueries({ queryKey: ['settings-ssl'] });
      } catch (err) {
        setFeedback({ type: 'err', text: localizedErrorMessage(err, t.operationFailed) });
      } finally {
        setNginxDisableBusy(false);
      }
      return;
    }
    setStrictDomainLock(false);
  };

  const generateRandomPanelPath = () => {
    const chars = 'abcdefghijklmnopqrstuvwxyz0123456789';
    let out = 'mg-';
    for (let i = 0; i < 8; i++) {
      out += chars[Math.floor(Math.random() * chars.length)];
    }
    setPanelPathDraft(out);
  };

  const handleSavePanelPath = async () => {
    const clean = panelPathDraft.trim().replace(/^\/+|\/+$/g, '');
    if (!clean) return;
    const confirmMsg = t.settings.changePathConfirm.replace('{path}', clean);
    if (!(await confirm({ message: confirmMsg, danger: false }))) {
      return;
    }
    setFeedback(null);
    setPanelPathBusy(true);
    try {
      const resp = await api.updatePanelPath(clean);
      const nextPath = resp.panel_path;
      setFeedback({
        type: 'ok',
        text: t.settings.pathUpdatedRedirect.replace('{path}', nextPath),
      });
      window.setTimeout(() => {
        const normalized = nextPath.startsWith('/') ? nextPath : `/${nextPath}`;
        window.location.href = `${normalized.replace(/\/+$/, '')}/settings`;
      }, 450);
    } catch (err) {
      setFeedback({ type: 'err', text: localizedErrorMessage(err, t.operationFailed) });
    } finally {
      setPanelPathBusy(false);
    }
  };

  const handleSubTemplateFile = async (file: File | null) => {
    if (!file) return;
    setFeedback(null);
    setSubTemplateBusy(true);
    try {
      const text = await file.text();
      setCustomHtmlDraft(text);
      await api.uploadSubTemplateFile(file, true);
      setHasCustomSaved(true);
      setSubCustomMode(true);
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      queryClient.invalidateQueries({ queryKey: ['settings-sub-template'] });
      setFeedback({
        type: 'ok',
        text: t.settings.customTplSavedOk,
      });
    } catch (err) {
      showError(err, t.operationFailed);
    } finally {
      setSubTemplateBusy(false);
    }
  };

  const handleSaveCustomHtml = async () => {
    if (!customHtmlDraft.trim()) return;
    setFeedback(null);
    setSubTemplateBusy(true);
    try {
      await api.saveSubTemplateHTML(customHtmlDraft, true);
      setHasCustomSaved(true);
      setSubCustomMode(true);
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      queryClient.invalidateQueries({ queryKey: ['settings-sub-template'] });
      setFeedback({
        type: 'ok',
        text: t.settings.customTplSavedOk,
      });
    } catch (err) {
      showError(err, t.operationFailed);
    } finally {
      setSubTemplateBusy(false);
    }
  };

  const handleResetSubTemplate = async () => {
    setFeedback(null);
    setSubTemplateBusy(true);
    try {
      await api.deleteSubTemplate();
      setCustomHtmlDraft('');
      setHasCustomSaved(false);
      setSubCustomMode(false);
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      queryClient.invalidateQueries({ queryKey: ['settings-sub-template'] });
      setFeedback({
        type: 'ok',
        text: t.settings.customTplResetOk,
      });
    } catch (err) {
      showError(err, t.operationFailed);
    } finally {
      setSubTemplateBusy(false);
    }
  };

  const handleDownloadStarterHtml = async () => {
    setFeedback(null);
    try {
      const { blob, filename } = await api.downloadStarterSubTemplate();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      showError(err, t.operationFailed);
    }
  };

  const openSubPreview = async (modeOrTheme: string, useDraft = false) => {
    setFeedback(null);
    const preferredLang: 'en' | 'fa' = lang === 'fa' ? 'fa' : 'en';
    setSubPreviewLang(preferredLang);
    setSubPreviewTheme(modeOrTheme);
    setSubPreviewSrcDoc(null);
    if (useDraft && customHtmlDraft.trim()) {
      try {
        const rendered = await api.renderDraftSubTemplatePreview(customHtmlDraft, preferredLang);
        setSubPreviewSrcDoc(rendered);
      } catch (err) {
        showError(err, t.operationFailed);
        return;
      }
    }
    setSubPreviewNonce((n) => n + 1);
    setSubPreviewOpen(true);
  };

  const SUB_THEMES: { id: SubTheme }[] = [
    { id: 'bento' },
    { id: 'glass' },
    { id: 'minimal' },
    { id: 'mobile_app' },
  ];

  const TEMPLATE_VARS = [
    '{{.Username}}',
    '{{.Status}}',
    '{{.TrafficUsed}}',
    '{{.TrafficLimit}}',
    '{{.TrafficRemaining}}',
    '{{.TrafficPercent}}',
    '{{.UploadBytes}}',
    '{{.DownloadBytes}}',
    '{{.ExpiryDate}}',
    '{{.DaysLeft}}',
    '{{.SubURL}}',
    '{{.PanelTitle}}',
    '{{.Lang}}',
    '{{.Dir}}',
    '{{.Configs}}',
    '{{.ConfigsJSON}}',
  ];

  const saveSslMutation = useMutation({
    mutationFn: api.updateSSLSettings,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['settings-ssl'] });
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      setFeedback({ type: 'ok', text: t.settings.savedOk });
    },
    onError: (err) => showError(err, t.operationFailed),
  });

  const issueSslMutation = useMutation({
    mutationFn: () =>
      api.issueACMESSL({
        panel_domain: panelDomain.trim(),
        sub_domain: subDomain.trim(),
        acme_email: acmeEmail.trim(),
        strict_domain_lock: strictDomainLock,
      }),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['settings-ssl'] });
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      const extra = res.installed_nginx ? ' (Nginx auto-installed)' : '';
      setFeedback({
        type: 'ok',
        text: (res.message || "Let's Encrypt SSL certificates issued successfully") + extra,
      });
    },
    onError: (err) => showError(err, t.operationFailed),
  });

  const uploadSslMutation = useMutation({
    mutationFn: api.uploadSSLCert,
    onSuccess: () => {
      setUploadCertPem('');
      setUploadKeyPem('');
      queryClient.invalidateQueries({ queryKey: ['settings-ssl'] });
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      setFeedback({ type: 'ok', text: t.settings.savedOk });
    },
    onError: (err) => showError(err, t.operationFailed),
  });

  const createKeyMutation = useMutation({
    mutationFn: ({
      payload,
      creds,
    }: {
      payload: Parameters<typeof api.createAPIKey>[0];
      creds: StepUpCreds;
    }) => api.createAPIKey(payload, creds),
    onSuccess: (res) => {
      setRevealedApiKey(res.raw_key);
      setKeyModalOpen(false);
      queryClient.invalidateQueries({ queryKey: ['api-keys'] });
    },
    onError: (err) => showError(err, t.operationFailed),
  });

  const toggleKeyMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: number; enabled: boolean }) =>
      api.updateAPIKey(id, { enabled }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['api-keys'] }),
    onError: (err) => showError(err),
  });

  const deleteKeyMutation = useMutation({
    mutationFn: api.deleteAPIKey,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['api-keys'] }),
    onError: (err) => showError(err),
  });

  const createWebhookMutation = useMutation({
    mutationFn: api.createWebhook,
    onSuccess: (res) => {
      setRevealedWhSecret(res.raw_secret);
      setWhModalOpen(false);
      queryClient.invalidateQueries({ queryKey: ['webhooks'] });
    },
    onError: (err) => showError(err, t.operationFailed),
  });

  const toggleWebhookMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: number; enabled: boolean }) =>
      api.updateWebhook(id, { enabled }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['webhooks'] }),
    onError: (err) => showError(err),
  });

  const deleteWebhookMutation = useMutation({
    mutationFn: api.deleteWebhook,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['webhooks'] }),
    onError: (err) => showError(err),
  });

  const testWebhookMutation = useMutation({
    mutationFn: api.testWebhook,
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['webhooks'] });
      setFeedback({ type: 'ok', text: `Webhook HTTP ${res.status_code}` });
    },
    onError: (err) => {
      queryClient.invalidateQueries({ queryKey: ['webhooks'] });
      showError(err, t.operationFailed);
    },
  });

  const [tgChatDraft, setTgChatDraft] = useState('');

  const commitTgChatDraft = (form: TelegramSettings): TelegramSettings => {
    const parts = tgChatDraft
      .split(/[\s,]+/)
      .map((v) => v.trim())
      .filter((v) => v.length > 0);
    if (parts.length === 0) return form;
    const merged = [...form.tg_chat_ids];
    for (const part of parts) {
      if (!merged.includes(part)) merged.push(part);
    }
    const next = { ...form, tg_chat_ids: merged };
    setTgForm(next);
    setTgChatDraft('');
    return next;
  };

  const saveTgMutation = useMutation({
    mutationFn: ({ payload, creds }: { payload: TelegramSettings; creds: StepUpCreds }) =>
      api.updateTelegramSettings(payload, creds),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['settings-telegram'] });
      setFeedback({ type: 'ok', text: t.settings.savedOk });
    },
    onError: (err) => showError(err, t.operationFailed),
  });

  const testTgReportMutation = useMutation({
    mutationFn: api.testTelegramReport,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['settings-telegram'] });
      setFeedback({ type: 'ok', text: t.settings.tgReportSent });
    },
    onError: (err) => {
      queryClient.invalidateQueries({ queryKey: ['settings-telegram'] });
      showError(err, t.operationFailed);
    },
  });

  const sendTgBackupMutation = useMutation({
    mutationFn: (creds: StepUpCreds) => api.sendTelegramBackup(creds),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['settings-telegram'] });
      setFeedback({ type: 'ok', text: t.settings.tgBackupSent });
    },
    onError: (err) => {
      queryClient.invalidateQueries({ queryKey: ['settings-telegram'] });
      showError(err, t.operationFailed);
    },
  });

  const savePassphraseMutation = useMutation({
    mutationFn: ({ passphrase, creds }: { passphrase: string; creds: StepUpCreds }) =>
      api.updateBackupPassphrase(passphrase, creds),
    onSuccess: () => {
      setBackupPassphraseDraft('');
      queryClient.invalidateQueries({ queryKey: ['settings-backup'] });
      setFeedback({ type: 'ok', text: t.settings.savedOk });
    },
    onError: (err) => showError(err, t.operationFailed),
  });

  const handleDownloadBackup = async (creds: StepUpCreds) => {
    setFeedback(null);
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
      showError(err, t.operationFailed);
    } finally {
      setBackupBusy(false);
    }
  };

  const handleConfirmRestore = async (creds: StepUpCreds) => {
    if (!restoreFile) return;
    setFeedback(null);
    setBackupBusy(true);
    try {
      await api.restoreBackupFile(restoreFile, restorePassphrase.trim() || undefined, creds);
      setRestoreConfirmOpen(false);
      setRestoreFile(null);
      setRestorePassphrase('');
      queryClient.invalidateQueries();
      setFeedback({ type: 'ok', text: t.settings.restoreSuccess });
    } catch (err) {
      setRestoreConfirmOpen(false);
      showError(err, t.operationFailed);
    } finally {
      setBackupBusy(false);
    }
  };

  const handleResetDatabase = async (creds: StepUpCreds) => {
    setFeedback(null);
    setDbResetBusy(true);
    try {
      const result = await api.resetDatabase(dbResetConfirm.trim(), creds);
      setDbResetConfirm('');
      setDbResetResult(result);
    } catch (err) {
      showError(err, t.operationFailed);
    } finally {
      setDbResetBusy(false);
    }
  };

  const changePwdMutation = useMutation({
    mutationFn: api.changeOwnPassword,
    onSuccess: () => {
      setCurrentPassword('');
      setNewPassword('');
      setFeedback({ type: 'ok', text: t.admins.updatePassword });
    },
    onError: (err) => showError(err, t.operationFailed),
  });

  const startTotpSetup = () => {
    if (totpBusy) return;
    setFeedback(null);
    requestStepUp(async (creds) => {
      setTotpBusy(true);
      try {
        const res = await api.setupTOTP(creds);
        setTotpSecret(res.secret);
        const dataUrl = await QRCode.toDataURL(res.otpauth_uri, { width: 200, margin: 1 });
        setTotpQrDataUrl(dataUrl);
      } catch (err) {
        showError(err, t.operationFailed);
      } finally {
        setTotpBusy(false);
      }
    });
  };

  const enableTotp = (e: React.FormEvent) => {
    e.preventDefault();
    if (totpBusy) return;
    setFeedback(null);
    const code = totpCode.trim();
    requestStepUp(async (creds) => {
      setTotpBusy(true);
      try {
        await api.enableTOTP(code, creds);
        setTotpSecret('');
        setTotpQrDataUrl('');
        setTotpCode('');
        onAdminUpdated();
        setFeedback({ type: 'ok', text: t.settings.activate2FA });
      } catch (err) {
        showError(err, t.operationFailed);
      } finally {
        setTotpBusy(false);
      }
    });
  };

  const disableTotp = (e: React.FormEvent) => {
    e.preventDefault();
    if (totpBusy) return;
    setFeedback(null);
    const code = totpCode.trim();
    requestStepUp(async (creds) => {
      setTotpBusy(true);
      try {
        await api.disableTOTP(creds.totpCode ?? code, creds);
        setTotpCode('');
        onAdminUpdated();
        setFeedback({ type: 'ok', text: t.settings.disable2FA });
      } catch (err) {
        showError(err, t.operationFailed);
      } finally {
        setTotpBusy(false);
      }
    });
  };

  const settings = settingsQuery.data?.settings;
  const publicIp = settingsQuery.data?.public_ip || '127.0.0.1';
  const liveResolvedHost =
    subDomain.trim() || panelDomain.trim() || publicIp;
  const liveSourceLabel = subDomain.trim()
    ? t.settings.activeSourceSub
    : panelDomain.trim()
      ? t.settings.activeSourcePanel
      : t.settings.activeSourceIP;

  const firstSampleClient = previewClientsQuery.data?.clients?.[0];
  const previewSubUrl = settings
    ? firstSampleClient
      ? `${settings.effective_sub_url}/sub/${firstSampleClient.sub_token}?format=html`
      : settings.effective_sub_url
    : '';

  const tabs: { id: SettingsTab; label: string; icon: React.ReactNode; superOnly?: boolean }[] = [
    { id: 'general', label: t.settings.tabGeneral, icon: <Globe size={14} />, superOnly: true },
    { id: 'sub', label: t.settings.tabSub, icon: <Link size={14} />, superOnly: true },
    { id: 'ssl', label: t.settings.tabSSL, icon: <Lock size={14} />, superOnly: true },
    { id: 'api', label: t.settings.tabAPI, icon: <WebhooksLogo size={14} />, superOnly: true },
    { id: 'telegram', label: t.settings.tabTelegram, icon: <Robot size={14} />, superOnly: true },
    { id: 'notifications', label: t.settings.tabNotifications, icon: <PaperPlaneTilt size={14} />, superOnly: true },
    { id: 'backup', label: t.settings.tabBackup, icon: <Database size={14} />, superOnly: true },
    { id: 'security', label: t.settings.tabSecurity, icon: <ShieldCheck size={14} /> },
  ];

  const availableScopes = apiKeysQuery.data?.available_scopes ?? [
    'info:read',
    'clients:read',
    'clients:write',
    'inbounds:read',
    'nodes:read',
    'tunnels:read',
    'admins:write',
  ];

  const availableEvents = webhooksQuery.data?.available_events ?? [
    'client.created',
    'client.expired',
    'client.quota_reached',
    'node.offline',
    'node.online',
    'tunnel.down',
    'tunnel.up',
    'security.ban',
  ];

  const distinctSubDomain =
    subDomain.trim() !== '' && subDomain.trim().toLowerCase() !== panelDomain.trim().toLowerCase();

  const liveCerts = sslQuery.data?.certificates ?? [];
  const primaryCert = liveCerts.find((c) => !c.error && c.active !== false) ?? liveCerts[0];

  const renderLiveSslBadge = () => {
    if (primaryCert && !primaryCert.error && primaryCert.active !== false) {
      return (
        <Badge tone={primaryCert.days_left > 14 ? 'emerald' : 'amber'} dot>
          {t.settings.sslValidDays.replace('{days}', String(primaryCert.days_left))}
        </Badge>
      );
    }
    if (primaryCert?.error) {
      return (
        <Badge tone="rose" dot>
          {t.settings.sslErrorBadge}
        </Badge>
      );
    }
    return (
      <Badge tone="neutral" dot>
        {sslMode === 'none' ? t.settings.noSslBadge : `SSL (${sslMode.toUpperCase()})`}
      </Badge>
    );
  };

  return (
    <div className="space-y-6">
      <Tabs
        value={activeTab}
        onChange={(id) => {
          setFeedback(null);
          setActiveTab(id);
        }}
        tabs={tabs
          .filter((tab) => !tab.superOnly || isSuper)
          .map((tab) => ({ id: tab.id, label: tab.label, icon: tab.icon }))}
      />

      {feedback && (
        <div
          className={
            feedback.type === 'ok'
              ? 'mg-sharp flex items-center gap-2 border-ok/35 bg-ok/10 px-3.5 py-2 text-xs text-ok'
              : 'mg-sharp border-bad/35 bg-bad/10 px-3.5 py-2 text-xs text-bad'
          }
        >
          {feedback.type === 'ok' && <CheckCircle size={16} className="shrink-0" />}
          <span>{feedback.text}</span>
        </div>
      )}

      {activeTab === 'general' && isSuper && (
        <form onSubmit={submitCoreSettings} className="space-y-6">
          <SettingsSection
            title={t.settings.appearanceTitle}
            hint={t.settings.appearanceHint}
          >
            <Card className="p-4 sm:p-5 space-y-5">
              <div className="space-y-2.5">
                <div className="flex items-center gap-2 text-xs font-semibold text-ink">
                  <Swatches size={15} className="text-accent" />
                  <span>{t.settings.curatedThemesLabel}</span>
                </div>
                <div className="grid gap-2.5 sm:grid-cols-2 xl:grid-cols-5">
                  {THEME_PRESETS.map((preset) => {
                    const selected = themeId === preset.id;
                    return (
                      <button
                        key={preset.id}
                        type="button"
                        onClick={() => setThemeId(preset.id)}
                        aria-pressed={selected}
                        className={cn(
                          'mg-sharp flex flex-col justify-between gap-2.5 p-3 text-start transition-colors duration-150',
                          selected
                            ? 'border-accent bg-accent/10 text-ink ring-1 ring-accent'
                            : 'bg-inset text-inkSecondary hover:border-hairlineHover hover:text-ink',
                        )}
                      >
                        <div className="w-full space-y-2">
                          <div
                            className="flex h-10 w-full overflow-hidden rounded-[6px] border border-[var(--border-sharp)]"
                            style={{ backgroundColor: preset.canvas }}
                          >
                            <div
                              className="flex w-[26%] flex-col gap-1 border-e border-black/10 p-1.5"
                              style={{ backgroundColor: preset.dark ? 'rgba(255,255,255,0.06)' : 'rgba(0,0,0,0.04)' }}
                            >
                              <span className="h-[3px] w-full rounded-[1px]" style={{ backgroundColor: 'rgba(128,128,128,0.45)' }} />
                              <span className="h-[3px] w-3/4 rounded-[1px]" style={{ backgroundColor: 'rgba(128,128,128,0.28)' }} />
                              <span className="h-[3px] w-2/3 rounded-[1px]" style={{ backgroundColor: preset.accent, opacity: 0.9 }} />
                            </div>
                            <div className="flex flex-1 flex-col justify-between p-1.5">
                              <span className="h-[3px] w-1/2 rounded-[1px]" style={{ backgroundColor: preset.accent }} />
                              <div className="flex gap-1">
                                <span className="h-2.5 flex-1 rounded-[1px]" style={{ backgroundColor: preset.dark ? 'rgba(255,255,255,0.12)' : 'rgba(0,0,0,0.08)' }} />
                                <span className="h-2.5 flex-1 rounded-[1px]" style={{ backgroundColor: preset.dark ? 'rgba(255,255,255,0.08)' : 'rgba(0,0,0,0.05)' }} />
                                <span className="h-2.5 w-3 rounded-[1px]" style={{ backgroundColor: preset.accent, opacity: 0.85 }} />
                              </div>
                            </div>
                          </div>
                          <div className="flex w-full items-center justify-between gap-2">
                            <Badge tone="neutral">
                              {preset.dark ? t.themes.darkTag : t.themes.lightTag}
                            </Badge>
                            {selected && <Check size={14} className="text-accent" />}
                          </div>
                        </div>
                        <div className="space-y-0.5">
                          <div className="text-xs font-semibold text-ink">
                            {t.themes[preset.id]}
                          </div>
                          <div className="text-[11px] leading-snug text-inkMuted">
                            {t.themes[themeDescKey(preset.id)]}
                          </div>
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="space-y-2.5 border-t border-hairline pt-4">
                <div>
                  <div className="text-xs font-semibold text-ink">{t.themes.accentTitle}</div>
                  <div className="mt-0.5 text-[11px] text-inkMuted">{t.themes.accentHint}</div>
                </div>
                <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
                  <button
                    type="button"
                    onClick={() => setAccent('theme')}
                    aria-pressed={accent === 'theme'}
                    className={cn(
                      'mg-sharp flex items-center gap-2.5 px-3 py-2 text-start transition-colors duration-150',
                      accent === 'theme'
                        ? 'border-accent bg-accent/10 text-ink ring-1 ring-accent'
                        : 'bg-inset text-inkSecondary hover:border-hairlineHover hover:text-ink',
                    )}
                  >
                    <span
                      className="h-2 w-2 shrink-0 rounded-[2px]"
                      style={{ backgroundColor: activeThemePreset.accent }}
                    />
                    <span className="truncate text-xs font-medium">{t.themes.accentDefault}</span>
                  </button>
                  {ACCENT_PRESETS.map((preset) => {
                    const selected = accent === preset.id;
                    const swatchColor = theme === 'dark' ? preset.darkSwatch : preset.lightSwatch;
                    return (
                      <button
                        key={preset.id}
                        type="button"
                        onClick={() => setAccent(preset.id)}
                        aria-pressed={selected}
                        className={cn(
                          'mg-sharp flex items-center gap-2.5 px-3 py-2 text-start transition-colors duration-150',
                          selected
                            ? 'border-accent bg-accent/10 text-ink ring-1 ring-accent'
                            : 'bg-inset text-inkSecondary hover:border-hairlineHover hover:text-ink',
                        )}
                      >
                        <span
                          className="h-2 w-2 shrink-0 rounded-[2px]"
                          style={{ backgroundColor: swatchColor }}
                        />
                        <span className="truncate text-xs font-medium">
                          {t.themes.accents[preset.id]}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            </Card>
          </SettingsSection>

          <SettingsSection
            title={t.settings.domainNginxSslTitle}
            hint={t.settings.domainNginxSslHint}
          >
            <Card className="p-4 sm:p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline pb-3">
                <span className="text-xs font-semibold text-ink">
                  {t.settings.domainsLiveCert}
                </span>
                <div className="flex flex-wrap items-center gap-2">
                  <Badge
                    tone={
                      settingsQuery.data?.settings?.nginx_active ||
                      settingsQuery.data?.settings?.strict_domain_lock
                        ? 'emerald'
                        : 'neutral'
                    }
                    dot
                  >
                    {t.settings.nginxStateLabel}:{' '}
                    {settingsQuery.data?.settings?.nginx_active ||
                    settingsQuery.data?.settings?.strict_domain_lock
                      ? t.settings.nginxStateActive
                      : t.settings.nginxStateDisabled}
                  </Badge>
                  {renderLiveSslBadge()}
                </div>
              </div>

              <div className="grid gap-3.5 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.panelDomain}
                  </label>
                  <Input
                    dir="ltr"
                    value={panelDomain}
                    onChange={(e) => setPanelDomain(e.target.value)}
                    placeholder="panel.example.com"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.subDomain}
                  </label>
                  <Input
                    dir="ltr"
                    value={subDomain}
                    onChange={(e) => setSubDomain(e.target.value)}
                    placeholder={t.settings.subDomainPlaceholder}
                  />
                </div>
              </div>

              <div className="mg-sharp bg-inset p-3 space-y-2.5">
                <Switch
                  checked={strictDomainLock}
                  onChange={handleStrictDomainLockToggle}
                  disabled={nginxDisableBusy}
                  label={t.settings.strictDomainLockLabel}
                />
                <p className="text-[11px] text-inkMuted">
                  {t.settings.strictDomainLockHint}
                </p>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    type="button"
                    size="sm"
                    disabled={
                      issueSslMutation.isPending ||
                      nginxBusy ||
                      nginxDisableBusy ||
                      (!panelDomain.trim() && !subDomain.trim())
                    }
                    onClick={() => issueSslMutation.mutate()}
                  >
                    <Lock size={14} />
                    {issueSslMutation.isPending
                      ? t.settings.settingUpNginxSsl
                      : t.settings.verifyDnsSetupSsl}
                  </Button>
                  <Button
                    type="button"
                    variant="secondary"
                    size="sm"
                    disabled={nginxBusy || nginxDisableBusy || (!panelDomain.trim() && !subDomain.trim())}
                    onClick={() => handleApplyNginx(true)}
                  >
                    {nginxBusy ? '...' : t.settings.previewNginx}
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    disabled={nginxBusy || nginxDisableBusy || (!panelDomain.trim() && !subDomain.trim())}
                    onClick={() => handleApplyNginx(false)}
                  >
                    {t.settings.applyNginxOnly}
                  </Button>
                </div>
                <Button
                  type="button"
                  variant="danger"
                  size="sm"
                  disabled={nginxDisableBusy || nginxBusy || issueSslMutation.isPending}
                  onClick={handleDisableNginx}
                >
                  <LockOpen size={14} />
                  {nginxDisableBusy ? t.settings.disablingNginx : t.settings.disableNginxUnlock}
                </Button>
              </div>

              {nginxPreview && (
                <div className="space-y-2 border-t border-hairline pt-3">
                  <div className="text-[11px] text-inkSecondary">{nginxPreview.message}</div>
                  {nginxPreview.panelDNS && (
                    <div dir="ltr" className="break-all font-mono text-[11px] text-inkMuted">
                      Panel DNS: {nginxPreview.panelDNS}
                    </div>
                  )}
                  {nginxPreview.subDNS && (
                    <div dir="ltr" className="break-all font-mono text-[11px] text-inkMuted">
                      Sub DNS: {nginxPreview.subDNS}
                    </div>
                  )}
                  {nginxPreview.config && (
                    <pre
                      dir="ltr"
                      className="mg-sharp max-h-48 overflow-auto bg-inset p-3 font-mono text-[11px] text-inkSecondary"
                    >
                      {nginxPreview.config}
                    </pre>
                  )}
                </div>
              )}
            </Card>
          </SettingsSection>

          <SettingsSection
            title={t.settings.coreNetworkTitle}
            hint={t.settings.coreNetworkHint}
          >
            <Card className="p-4 sm:p-5 space-y-4">
              <div className="space-y-2">
                <Switch
                  checked={panelEnabled}
                  onChange={setPanelEnabled}
                  label={t.settings.panelEnabled}
                />
                {!panelEnabled && (
                  <div className="mg-sharp flex items-start gap-2 border-warn/35 bg-warn/10 px-3 py-2 text-xs text-warn">
                    <Warning size={16} className="mt-0.5 shrink-0" />
                    <span>{t.settings.panelDisabledWarn}</span>
                  </div>
                )}
              </div>

              <div className="grid gap-3.5 sm:grid-cols-3">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.panelPort}
                  </label>
                  <Input
                    type="number"
                    min={1}
                    max={65535}
                    dir="ltr"
                    className="font-mono"
                    value={panelPort}
                    onChange={(e) => setPanelPort(e.target.value)}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.globalDns}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono"
                    value={globalDns}
                    onChange={(e) => setGlobalDns(e.target.value)}
                    placeholder="1.1.1.1, 8.8.8.8"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.autoConfigDefault}
                  </label>
                  <Select
                    value={autoProfile}
                    onChange={setAutoProfile}
                    options={[
                      { value: 'hybrid_wg_reality', label: t.settings.profileBalanced },
                      { value: 'kernel_wireguard', label: t.settings.profileWG },
                      { value: 'amneziawg', label: t.settings.profileAWG },
                      { value: 'vless_reality', label: t.settings.profileReality },
                    ]}
                  />
                </div>
              </div>
            </Card>
          </SettingsSection>

          <SettingsSection
            title={t.settings.secretPathTitle}
            hint={t.settings.secretPathHint}
          >
            <Card className="p-4 sm:p-5 space-y-3">
              <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
                <div className="flex min-w-0 flex-1 items-center gap-1.5" dir="ltr">
                  <span className="font-mono text-xs text-inkMuted">/</span>
                  <Input
                    dir="ltr"
                    className="font-mono"
                    value={panelPathDraft}
                    onChange={(e) => setPanelPathDraft(e.target.value.replace(/^\/+/, ''))}
                    placeholder="my-secret-panel"
                  />
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Button type="button" variant="secondary" size="sm" onClick={generateRandomPanelPath}>
                    {t.random}
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="secondary"
                    disabled={panelPathBusy || !panelPathDraft.trim()}
                    onClick={handleSavePanelPath}
                  >
                    {panelPathBusy ? '...' : t.settings.updatePathBtn}
                  </Button>
                </div>
              </div>
              <div dir="ltr" className="break-all font-mono text-[11px] text-inkMuted">
                {window.location.origin}/{panelPathDraft.trim().replace(/^\/+|\/+$/g, '') || 'mg-panel'}
              </div>
            </Card>
          </SettingsSection>

          <SettingsSection
            title={t.settings.antiBanTitle}
            hint={t.settings.antiBanHint}
          >
            <Card className="p-4 sm:p-5 space-y-4">
              <Switch
                checked={autoUpdateAgents}
                onChange={setAutoUpdateAgents}
                label={t.settings.autoUpdateAgents}
              />

              <div className="max-w-sm border-t border-hairline pt-3.5">
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.settings.engineStealthAlias}
                </label>
                <Input
                  dir="ltr"
                  className="font-mono"
                  value={engineStealthAlias}
                  onChange={(e) => setEngineStealthAlias(e.target.value)}
                  placeholder="mg-engine"
                />
              </div>

              <div className="grid gap-2.5 border-t border-hairline pt-3.5 sm:grid-cols-2">
                <Switch
                  checked={antiBanPrivate}
                  onChange={setAntiBanPrivate}
                  label={t.settings.antiBanPrivate}
                />
                <Switch
                  checked={antiBanTorrent}
                  onChange={setAntiBanTorrent}
                  label={t.settings.antiBanTorrent}
                />
                <Switch
                  checked={antiBanPorts}
                  onChange={setAntiBanPorts}
                  label={t.settings.antiBanAbusePorts}
                />
              </div>

              <div className="flex justify-end border-t border-hairline pt-3.5">
                <Button type="submit" disabled={!settingsQuery.data?.settings || saveSettingsMutation.isPending}>
                  {t.settings.saveSettings}
                </Button>
              </div>
            </Card>
          </SettingsSection>
        </form>
      )}

      {activeTab === 'sub' && isSuper && (
        <form onSubmit={submitCoreSettings} className="space-y-6">
          <SettingsSection
            title={t.settings.resolvedEndpoint}
            hint={t.settings.subEndpointHint}
          >
            <Card className="p-4 sm:p-5 space-y-4">
              <div className="mg-sharp flex flex-wrap items-center justify-between gap-2 bg-inset px-3 py-2.5 text-xs">
                <div dir="ltr" className="flex flex-wrap items-center gap-3 font-mono">
                  <span className="text-ink">Host: {liveResolvedHost}</span>
                  {settings && (
                    <span className="text-inkSecondary">
                      {settings.effective_sub_url}/sub/:token
                    </span>
                  )}
                </div>
                <Badge tone="emerald" dot>
                  {liveSourceLabel}
                </Badge>
              </div>

              <div className="grid gap-3.5 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.subDomain}
                  </label>
                  <Input
                    dir="ltr"
                    value={subDomain}
                    onChange={(e) => setSubDomain(e.target.value)}
                    placeholder={t.settings.subDomainPlaceholder}
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.subPort}
                  </label>
                  <Input
                    type="number"
                    min={1}
                    max={65535}
                    dir="ltr"
                    className="font-mono"
                    value={subPort}
                    onChange={(e) => setSubPort(e.target.value)}
                  />
                </div>
              </div>

              <div className="grid gap-3.5 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.brandTitle}
                  </label>
                  <Input
                    value={subBrandTitle}
                    onChange={(e) => setSubBrandTitle(e.target.value)}
                    placeholder="MixGate VPN"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.supportUrl}
                  </label>
                  <Input
                    dir="ltr"
                    value={subSupportUrl}
                    onChange={(e) => setSubSupportUrl(e.target.value)}
                    placeholder="https://t.me/support"
                  />
                </div>
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.settings.announcement}
                </label>
                <Input
                  value={subAnnouncement}
                  onChange={(e) => setSubAnnouncement(e.target.value)}
                  placeholder=""
                />
              </div>
            </Card>
          </SettingsSection>

          <SettingsSection
            title={t.settings.remarkModelTitle}
            hint={t.settings.remarkModelHint}
          >
            <Card className="p-4 sm:p-5 space-y-4">
              {(() => {
                const knownPresets = ['i', '-ie', '-ei', '-io', '-iet'];
                const effectivePreset = knownPresets.includes(remarkPreset) ? remarkPreset : 'custom';
                const currentSep = /^[^ieotd]/i.test(remarkModel) ? remarkModel[0] : '-';
                const currentTokens = remarkModel.replace(/^[^ieotd]/i, '').toLowerCase();
                const joiner = currentSep === ' ' ? ' ' : ` ${currentSep} `;
                const sampleMap: Record<string, string> = {
                  i: '🇩🇪 Germany Reality',
                  e: 'ali',
                  o: 'CDN',
                  t: '4.2GB',
                  d: '12d',
                };
                const previewText = currentTokens
                  .split('')
                  .map((ch) => sampleMap[ch])
                  .filter(Boolean)
                  .join(joiner) || '🇩🇪 Germany Reality - ali';
                const toggleToken = (tok: string) => {
                  const nextTokens = currentTokens.includes(tok)
                    ? currentTokens.replace(tok, '')
                    : currentTokens + tok;
                  const finalTokens = nextTokens || 'i';
                  setRemarkPreset('custom');
                  setRemarkModel(finalTokens.length === 1 ? finalTokens : `${currentSep}${finalTokens}`);
                };
                const setSep = (sep: string) => {
                  const toks = currentTokens || 'ie';
                  setRemarkPreset('custom');
                  setRemarkModel(`${sep}${toks}`);
                };
                return (
                  <>
                    <div className="grid gap-3 sm:grid-cols-2">
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">
                          {t.settings.remarkPresetLabel}
                        </label>
                        <Select
                          value={effectivePreset}
                          onChange={(val) => {
                            setRemarkPreset(val);
                            if (val !== 'custom') {
                              setRemarkModel(val);
                            }
                          }}
                          options={[
                            { value: 'i', label: t.settings.remarkPresetI },
                            { value: '-ie', label: t.settings.remarkPresetIE },
                            { value: '-ei', label: t.settings.remarkPresetEI },
                            { value: '-io', label: t.settings.remarkPresetIO },
                            { value: '-iet', label: t.settings.remarkPresetIET },
                            { value: 'custom', label: t.settings.remarkPresetCustom },
                          ]}
                        />
                      </div>
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">
                          {t.settings.templateCode}
                        </label>
                        <Input
                          dir="ltr"
                          className="font-mono"
                          value={remarkModel}
                          onChange={(e) => {
                            setRemarkModel(e.target.value);
                            setRemarkPreset('custom');
                          }}
                          placeholder="-ie"
                        />
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-4">
                      <div>
                        <div className="mb-1 text-[11px] font-medium text-inkMuted">
                          {t.settings.separatorLabel}
                        </div>
                        <div className="flex items-center gap-1.5">
                          {[
                            { v: '-', l: '-' },
                            { v: '|', l: '|' },
                            { v: '·', l: '·' },
                            { v: ' ', l: t.settings.spaceSep },
                          ].map((s) => (
                            <button
                              key={s.v}
                              type="button"
                              onClick={() => setSep(s.v)}
                              className={cn(
                                'mg-sharp px-2.5 py-1 font-mono text-xs transition-colors',
                                currentSep === s.v
                                  ? 'border-accent bg-accent/12 text-ink font-semibold'
                                  : 'bg-subtle text-inkSecondary hover:text-ink',
                              )}
                            >
                              {s.l}
                            </button>
                          ))}
                        </div>
                      </div>

                      <div>
                        <div className="mb-1 text-[11px] font-medium text-inkMuted">
                          {t.settings.tokensClickToggle}
                        </div>
                        <div className="flex flex-wrap items-center gap-1.5">
                          {[
                            { k: 'i', l: t.settings.tokInbound },
                            { k: 'e', l: t.settings.tokClient },
                            { k: 'o', l: t.settings.tokHost },
                            { k: 't', l: t.settings.tokTraffic },
                            { k: 'd', l: t.settings.tokDays },
                          ].map((tok) => (
                            <button
                              key={tok.k}
                              type="button"
                              onClick={() => toggleToken(tok.k)}
                              className={cn(
                                'mg-sharp px-2.5 py-1 text-xs transition-colors',
                                currentTokens.includes(tok.k)
                                  ? 'border-accent bg-accent/12 text-ink font-semibold'
                                  : 'bg-subtle text-inkSecondary hover:text-ink',
                              )}
                            >
                              {tok.l}
                            </button>
                          ))}
                        </div>
                      </div>
                    </div>

                    <div className="mg-sharp bg-inset px-3.5 py-2.5">
                      <div className="text-[11px] font-medium text-inkMuted">
                        {t.settings.liveRemarkPreview}
                      </div>
                      <div className="mt-1 text-sm font-semibold text-ink">{previewText}</div>
                    </div>
                  </>
                );
              })()}
            </Card>
          </SettingsSection>

          <SettingsSection
            title={t.settings.subThemeTitle}
            hint={t.settings.subThemeHint}
          >
            <Card className="p-4 sm:p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-semibold text-ink">
                  {t.settings.builtInThemes}
                </span>
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  onClick={() => openSubPreview(subCustomMode ? 'custom' : subTheme, subCustomMode)}
                >
                  <Eye size={14} />
                  {t.settings.livePreviewBtn}
                </Button>
              </div>

              <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
                {SUB_THEMES.map((th) => {
                  const selected = !subCustomMode && subTheme === th.id;
                  const meta = t.settings.subThemes[th.id];
                  return (
                    <div
                      key={th.id}
                      className={cn(
                        'group flex flex-col gap-3 rounded-[8px] border bg-inset p-3 transition-colors',
                        selected ? 'border-accent ring-2 ring-accent/60' : 'border-hairline hover:border-hairlineHover',
                      )}
                    >
                      <button
                        type="button"
                        aria-pressed={selected}
                        onClick={() => {
                          setSubCustomMode(false);
                          setSubTheme(th.id);
                        }}
                        className="flex flex-col gap-3 text-start outline-none focus-visible:ring-2 focus-visible:ring-accent"
                      >
                        <SubTemplateThumb template={th.id} />
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-xs font-semibold text-ink">{meta.name}</span>
                          <span className="flex items-center gap-1.5">
                            <span className="rounded-[3px] border border-hairline px-1.5 py-0.5 text-[10px] font-medium text-muted">
                              {meta.badge}
                            </span>
                            {selected && <Check size={14} className="text-accent" />}
                          </span>
                        </div>
                        <p className="text-[11px] leading-relaxed text-muted">{meta.desc}</p>
                      </button>
                      <div className="mt-auto flex items-center justify-between gap-2">
                        <span dir="ltr" className="font-mono text-[10px] text-muted">
                          {th.id}
                        </span>
                        <Button
                          type="button"
                          size="sm"
                          variant="secondary"
                          onClick={() => openSubPreview(th.id, false)}
                        >
                          <Eye size={12} />
                          {t.preview}
                        </Button>
                      </div>
                    </div>
                  );
                })}

                <button
                  type="button"
                  onClick={() => setSubCustomMode(true)}
                  className={cn(
                    'mg-sharp flex flex-col justify-between border-dashed p-3.5 text-start transition-colors sm:col-span-2 xl:col-span-4',
                    subCustomMode
                      ? 'border-accent bg-accent/10 ring-1 ring-accent'
                      : 'bg-inset hover:border-hairlineHover',
                  )}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="flex items-center gap-2 text-xs font-semibold text-ink">
                      <FileCode size={16} className="text-inkSecondary" />
                      {t.settings.customHtmlMode}
                    </span>
                    <div className="flex items-center gap-2">
                      {hasCustomSaved && (
                        <Badge tone={subCustomMode ? 'emerald' : 'neutral'}>
                          {subCustomMode ? t.active : t.settings.savedBadge}
                        </Badge>
                      )}
                      {subCustomMode && <Check size={15} className="text-accent" />}
                    </div>
                  </div>
                  <p className="mt-1 text-[11px] text-inkMuted">
                    {t.settings.customHtmlDesc}
                  </p>
                </button>
              </div>

              {subCustomMode && (
                <div className="mg-sharp space-y-3.5 bg-inset p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 text-xs font-semibold text-ink">
                      <Code size={15} className="text-inkSecondary" />
                      {t.settings.customHtmlEditor}
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <Button type="button" size="sm" variant="secondary" onClick={handleDownloadStarterHtml}>
                        <DownloadSimple size={14} />
                        {t.settings.starterHtml}
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        variant="secondary"
                        disabled={!customHtmlDraft.trim() && !hasCustomSaved}
                        onClick={() => openSubPreview('custom', Boolean(customHtmlDraft.trim()))}
                      >
                        <Eye size={14} />
                        {t.preview}
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        variant="danger"
                        disabled={subTemplateBusy}
                        onClick={handleResetSubTemplate}
                      >
                        <ArrowCounterClockwise size={14} />
                        {t.reset}
                      </Button>
                    </div>
                  </div>

                  <FileDropButton
                    variant="dropzone"
                    accept=".html,.htm,.tmpl,text/html"
                    busy={subTemplateBusy}
                    label={t.settings.dropHtmlHint}
                    icon={<UploadSimple size={18} />}
                    onFileSelect={handleSubTemplateFile}
                  />

                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-inkMuted">
                      <span>{t.settings.templateVarsHint}</span>
                      <span dir="ltr" className="font-mono">
                        {(new Blob([customHtmlDraft]).size / 1024).toFixed(1)} KB / 512 KB
                      </span>
                    </div>
                    <div dir="ltr" className="flex flex-wrap gap-1.5">
                      {TEMPLATE_VARS.map((v) => (
                        <button
                          key={v}
                          type="button"
                          onClick={() => handleCopy(`tplvar-${v}`, v)}
                          className="mg-sharp bg-subtle px-2 py-0.5 font-mono text-[10px] text-inkSecondary hover:border-accent hover:text-ink"
                        >
                          {copiedId === `tplvar-${v}` ? '✓ ' + v : v}
                        </button>
                      ))}
                    </div>
                  </div>

                  <textarea
                    dir="ltr"
                    rows={10}
                    value={customHtmlDraft}
                    onChange={(e) => setCustomHtmlDraft(e.target.value)}
                    placeholder="<!doctype html><html><body><h1>{{.PanelTitle}} - {{.Username}}</h1></body></html>"
                    className="mg-sharp w-full bg-subtle p-3 font-mono text-xs text-ink focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent"
                  />

                  <div className="flex flex-wrap items-center justify-end gap-2">
                    <Button
                      type="button"
                      variant="primary"
                      size="sm"
                      disabled={subTemplateBusy || !customHtmlDraft.trim()}
                      onClick={handleSaveCustomHtml}
                    >
                      <Sparkle size={14} />
                      {t.settings.validateSaveHtml}
                    </Button>
                  </div>
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-hairline pt-3.5">
                <div className="flex flex-wrap items-center gap-2">
                  {previewSubUrl && (
                    <a
                      href={previewSubUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="mg-sharp inline-flex h-8 items-center gap-1.5 bg-subtle px-3 text-xs font-medium text-ink hover:border-hairlineHover"
                    >
                      <ArrowSquareOut size={14} className="text-inkSecondary" />
                      {t.settings.livePreview}
                    </a>
                  )}
                </div>
                <Button type="submit" disabled={!settingsQuery.data?.settings || saveSettingsMutation.isPending}>
                  {t.settings.saveSettings}
                </Button>
              </div>
            </Card>
          </SettingsSection>
        </form>
      )}

      {activeTab === 'ssl' && isSuper && (
        <div className="space-y-6">
          <SettingsSection
            title={t.settings.tabSSL}
            hint={t.settings.sslSectionHint}
          >
            <Card className="p-4 sm:p-5 space-y-4">
            <div className="grid gap-3.5 md:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.settings.sslMode}
                </label>
                <Select
                  value={sslMode}
                  onChange={(v) => setSslMode(v as SSLMode)}
                  options={[
                    { value: 'none', label: t.settings.sslNone },
                    { value: 'custom', label: t.settings.sslCustom },
                    { value: 'upload', label: t.settings.sslUpload },
                    { value: 'acme', label: t.settings.sslAcme },
                  ]}
                />
              </div>
              {sslMode === 'acme' && (
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.acmeEmail}
                  </label>
                  <Input
                    dir="ltr"
                    type="email"
                    value={acmeEmail}
                    onChange={(e) => setAcmeEmail(e.target.value)}
                    placeholder="admin@example.com"
                  />
                </div>
              )}
            </div>

            {sslMode === 'custom' && (
              <div className="grid gap-3.5 md:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.certPath}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={certPath}
                    onChange={(e) => setCertPath(e.target.value)}
                    placeholder="/etc/ssl/mixgate/fullchain.pem"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.keyPath}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono text-xs"
                    value={keyPath}
                    onChange={(e) => setKeyPath(e.target.value)}
                    placeholder="/etc/ssl/mixgate/privkey.pem"
                  />
                </div>
              </div>
            )}

            {distinctSubDomain && sslMode !== 'acme' && sslMode !== 'none' && (
              <div className="mg-sharp bg-inset p-3.5 space-y-3">
                <div className="text-xs font-semibold text-ink">
                  {t.settings.subSeparateCert} ({subDomain})
                </div>
                <div className="grid gap-3 md:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs text-inkSecondary">
                      {t.settings.certPath}
                    </label>
                    <Input
                      dir="ltr"
                      className="font-mono text-xs"
                      value={subCertPath}
                      onChange={(e) => setSubCertPath(e.target.value)}
                      placeholder="/etc/ssl/mixgate/sub-fullchain.pem"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs text-inkSecondary">
                      {t.settings.keyPath}
                    </label>
                    <Input
                      dir="ltr"
                      className="font-mono text-xs"
                      value={subKeyPath}
                      onChange={(e) => setSubKeyPath(e.target.value)}
                      placeholder="/etc/ssl/mixgate/sub-privkey.pem"
                    />
                  </div>
                </div>
              </div>
            )}

            {sslMode === 'upload' && (
              <div className="mg-sharp bg-inset p-4 space-y-3">
                <div className="max-w-sm">
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.uploadTarget}
                  </label>
                  <Select
                    value={uploadTarget}
                    onChange={(v) => setUploadTarget(v as 'panel' | 'sub')}
                    options={[
                      { value: 'panel', label: t.settings.targetPanel },
                      { value: 'sub', label: t.settings.targetSub },
                    ]}
                  />
                </div>
                <div className="grid gap-3 md:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.settings.certPem}
                    </label>
                    <textarea
                      dir="ltr"
                      rows={5}
                      value={uploadCertPem}
                      onChange={(e) => setUploadCertPem(e.target.value)}
                      placeholder="-----BEGIN CERTIFICATE-----"
                      className="mg-sharp w-full bg-subtle p-2.5 font-mono text-xs text-ink focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent"
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.settings.keyPem}
                    </label>
                    <textarea
                      dir="ltr"
                      rows={5}
                      value={uploadKeyPem}
                      onChange={(e) => setUploadKeyPem(e.target.value)}
                      placeholder="-----BEGIN PRIVATE KEY-----"
                      className="mg-sharp w-full bg-subtle p-2.5 font-mono text-xs text-ink focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent"
                    />
                  </div>
                </div>
                <div className="flex justify-end">
                  <Button
                    size="sm"
                    onClick={() =>
                      uploadSslMutation.mutate({
                        target: uploadTarget,
                        cert_pem: uploadCertPem,
                        key_pem: uploadKeyPem,
                      })
                    }
                    disabled={
                      uploadSslMutation.isPending ||
                      !uploadCertPem.trim() ||
                      !uploadKeyPem.trim()
                    }
                  >
                    <UploadSimple size={14} />
                    {t.settings.uploadPemBtn}
                  </Button>
                </div>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-end gap-2">
              {sslMode === 'acme' && (
                <Button
                  variant="secondary"
                  onClick={() => issueSslMutation.mutate()}
                  disabled={issueSslMutation.isPending}
                >
                  {issueSslMutation.isPending
                    ? t.settings.issuingSsl
                    : t.settings.issueRenewSsl}
                </Button>
              )}
              <Button
                onClick={() =>
                  saveSslMutation.mutate({
                    mode: sslMode,
                    cert_path: certPath,
                    key_path: keyPath,
                    sub_cert_path: subCertPath,
                    sub_key_path: subKeyPath,
                    acme_email: acmeEmail,
                  })
                }
                disabled={saveSslMutation.isPending}
              >
                {t.settings.saveSettings}
              </Button>
            </div>
          </Card>
          </SettingsSection>

          <SettingsSection
            title={t.settings.certStatusTitle}
            hint={t.settings.certStatusHint}
          >
            <Card className="p-4 sm:p-5 space-y-3">
              {renderLiveSslBadge()}
            {(sslQuery.data?.certificates ?? []).length === 0 ? (
              <p className="text-xs text-inkMuted">{t.settings.noActiveCerts}</p>
            ) : (
              <div className="grid gap-3 md:grid-cols-2">
                {(sslQuery.data?.certificates ?? []).map((cert) => (
                  <div
                    key={`${cert.role}-${cert.domain}`}
                    className="mg-sharp bg-inset p-3.5 text-xs space-y-2"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span dir="ltr" className="font-mono font-semibold text-ink">
                        {cert.role.toUpperCase()} · {cert.domain || cert.subject || '-'}
                      </span>
                      {cert.error ? (
                        <Badge tone="rose">{t.settings.certErrorBadge}</Badge>
                      ) : (
                        <div className="flex items-center gap-1.5">
                          <Badge tone={cert.active === false ? 'amber' : 'emerald'}>
                            {cert.active === false ? t.settings.certInactiveBadge : t.active}
                          </Badge>
                          <Badge tone={cert.days_left > 14 ? 'emerald' : 'amber'}>
                            {cert.days_left} {t.settings.daysLeft}
                          </Badge>
                        </div>
                      )}
                    </div>
                    {cert.error ? (
                      <div className="text-bad">{cert.error}</div>
                    ) : (
                      <>
                        <div className="text-inkSecondary">
                          {t.settings.issuer}: <span className="text-ink">{cert.issuer}</span>
                        </div>
                        <div className="text-inkSecondary">
                          {t.settings.expires}:{' '}
                          <span dir="ltr" className="font-mono text-ink">
                            {cert.not_after?.slice(0, 10)}
                          </span>
                        </div>
                        {(cert.sans ?? []).length > 0 && (
                          <div className="text-inkSecondary">
                            {t.settings.sans}:{' '}
                            <span dir="ltr" className="font-mono text-inkMuted">
                              {cert.sans.join(', ')}
                            </span>
                          </div>
                        )}
                      </>
                    )}
                  </div>
                ))}
              </div>
            )}
            </Card>
          </SettingsSection>
        </div>
      )}

      {activeTab === 'api' && isSuper && (
        <div className="space-y-5">
          {revealedApiKey && (
            <div className="mg-sharp border-ok/40 bg-ok/10 p-4 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-ok">
                  {t.settings.oneTimeKeyTitle}
                </span>
                <Button size="sm" variant="ghost" className="h-7 w-7 p-0" onClick={() => setRevealedApiKey('')}>
                  <X size={14} />
                </Button>
              </div>
              <div className="flex gap-2">
                <Input dir="ltr" readOnly value={revealedApiKey} className="font-mono text-xs" />
                <Button
                  size="sm"
                  onClick={() => handleCopy('new-api-key', revealedApiKey)}
                >
                  {copiedId === 'new-api-key' ? <Check size={14} /> : <Copy size={14} />}
                  {copiedId === 'new-api-key' ? t.copied : t.copy}
                </Button>
              </div>
            </div>
          )}

          <Card className="p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-ink">{t.settings.apiKeysTitle}</h2>
                <p className="text-xs text-inkMuted">{t.settings.apiKeysSubtitle}</p>
              </div>
              <Button
                size="sm"
                onClick={() => {
                  setNewKeyName('');
                  setNewKeyAdminId(String(currentAdmin.id));
                  setNewKeyRpm('120');
                  setNewKeyScopes(['info:read', 'clients:read', 'clients:write']);
                  setNewKeyExpiry('');
                  setKeyModalOpen(true);
                }}
              >
                <Plus size={14} />
                {t.settings.newApiKey}
              </Button>
            </div>

            <div className="mg-sharp overflow-x-auto">
              <table className="w-full text-start text-xs">
                <thead className="border-b border-[var(--border-sharp)] bg-subtle/60 text-inkMuted">
                  <tr>
                    <th className="px-3 py-2.5 text-start font-medium">{t.settings.keyName}</th>
                    <th className="px-3 py-2.5 text-start font-medium">{t.settings.apiColPrefix}</th>
                    <th className="px-3 py-2.5 text-start font-medium">{t.settings.boundAdmin}</th>
                    <th className="px-3 py-2.5 text-start font-medium">{t.settings.scopes}</th>
                    <th className="px-3 py-2.5 text-start font-medium">{t.settings.apiColRpm}</th>
                    <th className="px-3 py-2.5 text-start font-medium">{t.settings.lastUsed}</th>
                    <th className="px-3 py-2.5 text-end font-medium"></th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-hairline">
                  {(apiKeysQuery.data?.keys ?? []).map((k) => (
                    <tr key={k.id} className="hover:bg-subtle/60">
                      <td className="px-3 py-2.5 font-medium text-ink">{k.name}</td>
                      <td dir="ltr" className="px-3 py-2.5 font-mono text-accent">
                        {k.key_prefix}...
                      </td>
                      <td className="px-3 py-2.5 text-inkSecondary">{k.admin_username || `#${k.admin_id}`}</td>
                      <td className="px-3 py-2.5">
                        <div className="flex flex-wrap gap-1">
                          {k.scopes.map((sc) => (
                            <Badge key={sc} tone="neutral">
                              <span dir="ltr" className="font-mono text-[10px]">{sc}</span>
                            </Badge>
                          ))}
                        </div>
                      </td>
                      <td dir="ltr" className="px-3 py-2.5 font-mono text-inkSecondary">{k.rate_limit_rpm}</td>
                      <td dir="ltr" className="px-3 py-2.5 font-mono text-inkMuted">
                        {k.last_used_at ? formatDateTime(k.last_used_at, t.settings.neverUsed) : t.settings.neverUsed}
                      </td>
                      <td className="px-3 py-2.5">
                        <div className="flex items-center justify-end gap-2">
                          <Switch
                            checked={k.enabled}
                            onChange={(val) => toggleKeyMutation.mutate({ id: k.id, enabled: val })}
                          />
                          <Button
                            size="sm"
                            variant="danger"
                            onClick={() => deleteKeyMutation.mutate(k.id)}
                          >
                            <Trash size={14} />
                            {t.settings.revoke}
                          </Button>
                        </div>
                      </td>
                    </tr>
                  ))}
                  {(apiKeysQuery.data?.keys ?? []).length === 0 && (
                    <tr>
                      <td colSpan={7} className="px-3 py-6 text-center text-inkMuted">
                        {t.noData}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </Card>

          {revealedWhSecret && (
            <div className="mg-sharp border-ok/40 bg-ok/10 p-4 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-ok">
                  {t.settings.oneTimeKeyTitle}
                </span>
                <Button size="sm" variant="ghost" className="h-7 w-7 p-0" onClick={() => setRevealedWhSecret('')}>
                  <X size={14} />
                </Button>
              </div>
              <div className="flex gap-2">
                <Input dir="ltr" readOnly value={revealedWhSecret} className="font-mono text-xs" />
                <Button
                  size="sm"
                  onClick={() => handleCopy('new-wh-secret', revealedWhSecret)}
                >
                  {copiedId === 'new-wh-secret' ? <Check size={14} /> : <Copy size={14} />}
                  {copiedId === 'new-wh-secret' ? t.copied : t.copy}
                </Button>
              </div>
            </div>
          )}

          <Card className="p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-ink">{t.settings.webhooksTitle}</h2>
                <p className="text-xs text-inkMuted">{t.settings.webhooksSubtitle}</p>
              </div>
              <Button
                size="sm"
                onClick={() => {
                  setWhName('');
                  setWhUrl('');
                  setWhSecret('');
                  setWhEvents(['client.created', 'client.expired', 'node.offline']);
                  setWhModalOpen(true);
                }}
              >
                <Plus size={14} />
                {t.settings.newWebhook}
              </Button>
            </div>

            <div className="mg-sharp overflow-x-auto">
              <table className="w-full text-start text-xs">
                <thead className="border-b border-[var(--border-sharp)] bg-subtle/60 text-inkMuted">
                  <tr>
                    <th className="px-3 py-2.5 text-start font-medium">{t.settings.webhookName}</th>
                    <th className="px-3 py-2.5 text-start font-medium">{t.settings.webhookUrl}</th>
                    <th className="px-3 py-2.5 text-start font-medium">{t.settings.webhookEvents}</th>
                    <th className="px-3 py-2.5 text-start font-medium">{t.settings.lastDelivery}</th>
                    <th className="px-3 py-2.5 text-end font-medium"></th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-hairline">
                  {(webhooksQuery.data?.webhooks ?? []).map((wh) => (
                    <tr key={wh.id} className="hover:bg-subtle/60">
                      <td className="px-3 py-2.5 font-medium text-ink">{wh.name}</td>
                      <td dir="ltr" className="max-w-xs truncate px-3 py-2.5 font-mono text-inkSecondary">
                        {wh.url}
                      </td>
                      <td className="px-3 py-2.5">
                        <div className="flex flex-wrap gap-1">
                          {wh.events.map((ev) => (
                            <Badge key={ev} tone="neutral">
                              <span dir="ltr" className="font-mono text-[10px]">{ev}</span>
                            </Badge>
                          ))}
                        </div>
                      </td>
                      <td className="px-3 py-2.5">
                        {wh.last_status_code > 0 ? (
                          <Badge tone={wh.last_status_code < 300 ? 'emerald' : 'rose'}>
                            HTTP {wh.last_status_code}
                          </Badge>
                        ) : wh.last_error ? (
                          <Badge tone="rose">{wh.last_error}</Badge>
                        ) : (
                          <span className="text-inkMuted">{t.settings.neverUsed}</span>
                        )}
                      </td>
                      <td className="px-3 py-2.5">
                        <div className="flex items-center justify-end gap-2">
                          <Switch
                            checked={wh.enabled}
                            onChange={(val) => toggleWebhookMutation.mutate({ id: wh.id, enabled: val })}
                          />
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() => testWebhookMutation.mutate(wh.id)}
                            disabled={testWebhookMutation.isPending}
                          >
                            <PaperPlaneTilt size={14} />
                            {t.settings.testDelivery}
                          </Button>
                          <Button
                            size="sm"
                            variant="danger"
                            onClick={() => deleteWebhookMutation.mutate(wh.id)}
                          >
                            <Trash size={14} />
                          </Button>
                        </div>
                      </td>
                    </tr>
                  ))}
                  {(webhooksQuery.data?.webhooks ?? []).length === 0 && (
                    <tr>
                      <td colSpan={5} className="px-3 py-6 text-center text-inkMuted">
                        {t.noData}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </Card>
        </div>
      )}

      {activeTab === 'notifications' && isSuper && (
        <NotificationsSettingsPanel
          onNotice={(msg) => setFeedback({ type: 'ok', text: msg })}
          onError={(err, fallback) => showError(err, fallback)}
        />
      )}

      {activeTab === 'telegram' && isSuper && (
        <div className="space-y-6">
          <SettingsSection
            title={t.settings.tabTelegram}
            hint={t.settings.telegramHint}
          >
          <Card className="p-4 sm:p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <Switch
                checked={tgForm.tg_enabled}
                onChange={(val) => setTgForm((p) => ({ ...p, tg_enabled: val }))}
                label={t.settings.tgEnable}
              />
              <div className="flex flex-wrap gap-2">
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() =>
                    requestStepUp(async (creds) => {
                      try {
                        await saveTgMutation.mutateAsync({ payload: commitTgChatDraft(tgForm), creds });
                        testTgReportMutation.mutate();
                      } catch {
                        return;
                      }
                    })
                  }
                  disabled={testTgReportMutation.isPending || saveTgMutation.isPending}
                >
                  <PaperPlaneTilt size={14} />
                  {t.settings.tgSendTestReport}
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() =>
                    requestStepUp(async (creds) => {
                      try {
                        if (tgChatDraft.trim()) {
                          await saveTgMutation.mutateAsync({ payload: commitTgChatDraft(tgForm), creds });
                        }
                        sendTgBackupMutation.mutate(creds);
                      } catch {
                        return;
                      }
                    })
                  }
                  disabled={sendTgBackupMutation.isPending || saveTgMutation.isPending}
                >
                  <Database size={14} />
                  {t.settings.tgSendBackupNow}
                </Button>
              </div>
            </div>

            <div className="grid gap-3.5 md:grid-cols-2">
              <div>
                <div className="mb-1 flex items-center justify-between">
                  <label className="text-xs font-medium text-inkSecondary">
                    {t.settings.tgBotToken}
                  </label>
                  {tgForm.has_bot_token && <Badge tone="emerald">{t.settings.encryptedBadge}</Badge>}
                </div>
                <Input
                  dir="ltr"
                  type="password"
                  className="font-mono text-xs"
                  value={tgForm.tg_bot_token ?? ''}
                  onChange={(e) => setTgForm((p) => ({ ...p, tg_bot_token: e.target.value }))}
                  placeholder={tgForm.has_bot_token ? t.settings.tgTokenSaved : '123456789:AAH...'}
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.settings.tgApiBase}
                </label>
                <Input
                  dir="ltr"
                  className="font-mono text-xs"
                  value={tgForm.tg_api_base_url}
                  onChange={(e) => setTgForm((p) => ({ ...p, tg_api_base_url: e.target.value }))}
                  placeholder="https://api.telegram.org"
                />
              </div>
            </div>

            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.settings.tgChatIds}
              </label>
              <TagChips
                values={tgForm.tg_chat_ids}
                draft={tgChatDraft}
                onDraftChange={setTgChatDraft}
                onChange={(vals) => setTgForm((p) => ({ ...p, tg_chat_ids: vals }))}
                placeholder="123456789"
                dir="ltr"
              />
            </div>

            <div className="mg-sharp grid gap-3.5 bg-inset p-3.5 md:grid-cols-3">
              <div className="flex items-center">
                <Switch
                  checked={tgForm.tg_daily_report_enabled}
                  onChange={(v) => setTgForm((p) => ({ ...p, tg_daily_report_enabled: v }))}
                  label={t.settings.tgDailyEnable}
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.settings.tgDailyTime}
                </label>
                <Input
                  dir="ltr"
                  className="font-mono"
                  value={tgForm.tg_daily_report_time}
                  onChange={(e) => setTgForm((p) => ({ ...p, tg_daily_report_time: e.target.value }))}
                  placeholder="09:00"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.settings.tgTimezone}
                </label>
                <Select
                  value={tgForm.tg_daily_report_timezone}
                  onChange={(v) => setTgForm((p) => ({ ...p, tg_daily_report_timezone: v }))}
                  options={TIMEZONE_OPTIONS}
                />
              </div>
            </div>

            <div className="mg-sharp space-y-3 bg-inset p-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <Switch
                  checked={tgForm.tg_auto_backup_enabled ?? true}
                  onChange={(v) =>
                    setTgForm((p) => ({
                      ...p,
                      tg_auto_backup_enabled: v,
                      tg_backup_enabled: v,
                    }))
                  }
                  label={t.settings.nightlyBackupLabel}
                />
                <p className="w-full text-xs text-inkSecondary">{t.settings.tgBackupPassphraseRequired}</p>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={sendTgBackupMutation.isPending || saveTgMutation.isPending}
                  onClick={() =>
                    requestStepUp(async (creds) => {
                      try {
                        if (tgChatDraft.trim()) {
                          await saveTgMutation.mutateAsync({ payload: commitTgChatDraft(tgForm), creds });
                        }
                        sendTgBackupMutation.mutate(creds);
                      } catch {
                        return;
                      }
                    })
                  }
                >
                  <Database size={14} />
                  {t.settings.tgSendBackupNow}
                </Button>
              </div>
              <div className="grid gap-3.5 md:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.nightlyBackupTime}
                  </label>
                  <Input
                    dir="ltr"
                    className="font-mono"
                    value={tgForm.tg_backup_time || '01:00'}
                    onChange={(e) => setTgForm((p) => ({ ...p, tg_backup_time: e.target.value }))}
                    placeholder="01:00"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-inkSecondary">
                    {t.settings.backupTimezone}
                  </label>
                  <Select
                    value={tgForm.tg_backup_timezone || 'Asia/Tehran'}
                    onChange={(v) => setTgForm((p) => ({ ...p, tg_backup_timezone: v }))}
                    options={BACKUP_TIMEZONE_OPTIONS}
                  />
                </div>
              </div>
            </div>

            <div className="mg-sharp bg-inset p-3.5 space-y-2.5">
              <div className="text-xs font-semibold text-ink">{t.settings.tgAlertsTitle}</div>
              <div className="grid gap-2.5 sm:grid-cols-2">
                <Switch
                  checked={tgForm.tg_alerts_node_status}
                  onChange={(v) => setTgForm((p) => ({ ...p, tg_alerts_node_status: v }))}
                  label={t.settings.tgAlertNodes}
                />
                <Switch
                  checked={tgForm.tg_alerts_tunnel_status}
                  onChange={(v) => setTgForm((p) => ({ ...p, tg_alerts_tunnel_status: v }))}
                  label={t.settings.tgAlertTunnels}
                />
                <Switch
                  checked={tgForm.tg_alerts_security_ban}
                  onChange={(v) => setTgForm((p) => ({ ...p, tg_alerts_security_ban: v }))}
                  label={t.settings.tgAlertSecurity}
                />
                <Switch
                  checked={tgForm.tg_alerts_client_limits}
                  onChange={(v) => setTgForm((p) => ({ ...p, tg_alerts_client_limits: v }))}
                  label={t.settings.tgAlertClients}
                />
              </div>
            </div>

            <div className="flex justify-end">
              <Button
                onClick={() => requestStepUp((creds) => saveTgMutation.mutate({ payload: commitTgChatDraft(tgForm), creds }))}
                disabled={!tgQuery.data?.telegram || saveTgMutation.isPending}
              >
                {t.settings.saveSettings}
              </Button>
            </div>
          </Card>
          </SettingsSection>

          <SettingsSection
            title={t.settings.notifLogsTitle}
            hint={t.settings.notifLogsHint}
          >
          <div className="mg-sharp overflow-hidden">
            <div className="border-b border-[var(--border-sharp)] bg-subtle/60 px-4 py-3 text-xs font-semibold text-ink">
              {t.settings.notifLogsTitle}
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-start text-xs">
                <thead className="border-b border-[var(--border-sharp)] bg-subtle/40 text-inkMuted">
                  <tr>
                    <th className="px-4 py-2.5 text-start font-medium">{t.settings.auditTime}</th>
                    <th className="px-4 py-2.5 text-start font-medium">{t.settings.notifColChannel}</th>
                    <th className="px-4 py-2.5 text-start font-medium">{t.settings.notifColEvent}</th>
                    <th className="px-4 py-2.5 text-start font-medium">{t.status}</th>
                    <th className="px-4 py-2.5 text-start font-medium">{t.settings.auditDetails}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-hairline">
                  {(tgQuery.data?.logs ?? []).map((log) => (
                    <tr key={log.id} className="hover:bg-subtle/60">
                      <td dir="ltr" className="whitespace-nowrap px-4 py-2.5 font-mono text-inkMuted">
                        {formatDateTime(log.created_at)}
                      </td>
                      <td className="px-4 py-2.5 uppercase text-inkSecondary">{log.channel}</td>
                      <td dir="ltr" className="px-4 py-2.5 font-mono text-ink">{log.event_type}</td>
                      <td className="px-4 py-2.5">
                        <Badge tone={log.status === 'sent' ? 'emerald' : 'rose'}>
                          {log.status}
                        </Badge>
                      </td>
                      <td className="max-w-md truncate px-4 py-2.5 text-inkMuted">
                        {log.error_message || log.summary}
                      </td>
                    </tr>
                  ))}
                  {(tgQuery.data?.logs ?? []).length === 0 && (
                    <tr>
                      <td colSpan={5} className="px-4 py-6 text-center text-inkMuted">
                        {t.settings.noNotifLogs}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
          </SettingsSection>
        </div>
      )}

      {activeTab === 'backup' && isSuper && (
        <div className="space-y-6">
          <SettingsSection title={t.settings.backupTitle} hint={t.settings.backupSubtitle}>
            <Card className="p-4 sm:p-5 space-y-4">
              <Button onClick={() => requestStepUp((creds) => void handleDownloadBackup(creds))} disabled={backupBusy}>
                <DownloadSimple size={15} />
                {t.settings.downloadBackupBtn}
              </Button>

              <div className="border-t border-hairline pt-4 space-y-3">
                <p className="text-xs text-inkSecondary">{t.settings.tgBackupPassphraseRequired}</p>
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-xs font-semibold text-ink">{t.settings.passphraseTitle}</h3>
                  <Badge tone={backupInfoQuery.data?.has_passphrase ? 'emerald' : 'neutral'}>
                    {backupInfoQuery.data?.has_passphrase
                      ? t.settings.passphraseActive
                      : t.settings.passphraseMaster}
                  </Badge>
                </div>
                <div className="flex gap-2">
                  <Input
                    type="password"
                    value={backupPassphraseDraft}
                    onChange={(e) => setBackupPassphraseDraft(e.target.value)}
                    placeholder={t.settings.passphraseInput}
                  />
                  <Button
                    size="sm"
                    variant="secondary"
                    onClick={() => requestStepUp((creds) => savePassphraseMutation.mutate({ passphrase: backupPassphraseDraft, creds }))}
                    disabled={savePassphraseMutation.isPending}
                  >
                    {t.settings.savePassphrase}
                  </Button>
                </div>
              </div>
            </Card>
          </SettingsSection>

          <SettingsSection title={t.settings.restoreTitle} hint={t.settings.restoreSubtitle}>
            <Card className="p-4 sm:p-5 space-y-4">
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.settings.selectBackupFile}
                </label>
                <FileDropButton
                  variant="dropzone"
                  accept=".mgbak,application/octet-stream"
                  label={t.settings.selectBackupFile}
                  selectedName={restoreFile?.name}
                  disabled={backupBusy}
                  onFileSelect={(file) => setRestoreFile(file)}
                />
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.settings.restorePassphraseOpt}
                </label>
                <Input
                  type="password"
                  value={restorePassphrase}
                  onChange={(e) => setRestorePassphrase(e.target.value)}
                  placeholder="••••••••"
                />
              </div>

              <Button
                variant="danger"
                disabled={!restoreFile || backupBusy}
                onClick={() => setRestoreConfirmOpen(true)}
              >
                <Archive size={16} />
                {t.settings.restoreBtn}
              </Button>
            </Card>
          </SettingsSection>
          <SettingsSection title={t.settings.dbResetTitle} hint={t.settings.dbResetSubtitle}>
            <Card className="p-4 sm:p-5 space-y-4 border-bad/40">
              <div className="flex items-start gap-3 text-xs leading-relaxed text-inkSecondary">
                <Warning size={20} className="mt-0.5 shrink-0 text-bad" />
                <div className="space-y-2">
                  <p>{t.settings.dbResetWarnDeleted}</p>
                  <p>{t.settings.dbResetWarnKept}</p>
                  <p>{t.settings.dbResetWarnSessions}</p>
                </div>
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-inkSecondary">
                  {t.settings.dbResetConfirmLabel}
                </label>
                <Input
                  dir="ltr"
                  className="font-mono"
                  value={dbResetConfirm}
                  onChange={(e) => setDbResetConfirm(e.target.value)}
                  placeholder="RESET DATABASE"
                  autoComplete="off"
                />
              </div>
              <Button
                variant="danger"
                disabled={dbResetConfirm.trim() !== 'RESET DATABASE' || dbResetBusy || backupBusy}
                onClick={() => requestStepUp((creds) => void handleResetDatabase(creds))}
              >
                <Trash size={16} />
                {t.settings.dbResetBtn}
              </Button>
            </Card>
          </SettingsSection>
        </div>
      )}

      {activeTab === 'security' && (
        <div className="space-y-6">
          <SettingsSection
            title={t.settings.changePassword}
            hint={t.settings.changePasswordHint}
          >
            <Card className="p-4 sm:p-5">
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  changePwdMutation.mutate({
                    current_password: currentPassword,
                    new_password: newPassword,
                  });
                }}
                className="space-y-3.5"
              >
                <div className="grid gap-3.5 sm:grid-cols-2">
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.settings.currentPassword}
                    </label>
                    <Input
                      type="password"
                      required
                      value={currentPassword}
                      onChange={(e) => setCurrentPassword(e.target.value)}
                    />
                  </div>
                  <div>
                    <label className="mb-1 block text-xs font-medium text-inkSecondary">
                      {t.admins.newPasswordMin}
                    </label>
                    <Input
                      type="password"
                      required
                      minLength={8}
                      value={newPassword}
                      onChange={(e) => setNewPassword(e.target.value)}
                    />
                  </div>
                </div>
                <div className="flex justify-end">
                  <Button type="submit" disabled={changePwdMutation.isPending}>
                    {t.admins.updatePassword}
                  </Button>
                </div>
              </form>
            </Card>
          </SettingsSection>

          <SettingsSection
            title={t.settings.totpTitle}
            hint={t.settings.totpHint}
          >
            <Card className="p-4 sm:p-5">
              <div className="mb-3 flex items-center justify-between">
                <span className="text-xs font-medium text-inkSecondary">{t.settings.totpStatusLabel}</span>
                <Badge tone={currentAdmin.totp_enabled ? 'emerald' : 'neutral'} dot>
                  {currentAdmin.totp_enabled ? t.active : t.disabled}
                </Badge>
              </div>

              {!currentAdmin.totp_enabled ? (
                <div className="space-y-4">
                  {!totpQrDataUrl ? (
                    <Button onClick={startTotpSetup} disabled={totpBusy}>{t.settings.generate2FA}</Button>
                  ) : (
                    <form onSubmit={enableTotp} className="space-y-4">
                      <div className="mg-sharp flex flex-col items-center gap-3 bg-inset p-4">
                        <img src={totpQrDataUrl} alt="TOTP QR Code" className="h-44 w-44 rounded-[4px] bg-white p-2" />
                        <div className="text-center">
                          <div className="text-[11px] text-inkMuted">{t.settings.manualKey}</div>
                          <code dir="ltr" className="font-mono text-xs text-accent">
                            {totpSecret}
                          </code>
                        </div>
                      </div>
                      <div>
                        <label className="mb-1 block text-xs font-medium text-inkSecondary">
                          {t.settings.verifyCode}
                        </label>
                        <Input
                          inputMode="numeric"
                          maxLength={6}
                          required
                          dir="ltr"
                          value={totpCode}
                          onChange={(e) => setTotpCode(e.target.value)}
                          placeholder="123456"
                          className="font-mono tracking-widest"
                        />
                      </div>
                      <Button type="submit" disabled={totpBusy}>{t.settings.activate2FA}</Button>
                    </form>
                  )}
                </div>
              ) : (
                <form onSubmit={disableTotp} className="space-y-4">
                  <Input
                    inputMode="numeric"
                    maxLength={6}
                    required
                    dir="ltr"
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value)}
                    placeholder="123456"
                    className="font-mono tracking-widest"
                  />
                  <Button type="submit" variant="danger" disabled={totpBusy}>
                    {t.settings.disable2FA}
                  </Button>
                </form>
              )}
            </Card>
          </SettingsSection>

          {isSuper && (
            <SettingsSection
              title={t.settings.tabAudit}
              hint={t.settings.auditHint}
            >
            <div className="mg-sharp overflow-hidden">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border-sharp)] bg-subtle/60 px-4 py-3">
                <span className="text-xs font-semibold text-ink">{t.settings.tabAudit}</span>
                <div className="w-64">
                  <Input
                    value={auditSearch}
                    onChange={(e) => setAuditSearch(e.target.value)}
                    placeholder={t.settings.auditSearch}
                    className="text-xs"
                  />
                </div>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-start text-xs">
                  <thead className="border-b border-[var(--border-sharp)] bg-subtle/40 text-inkMuted">
                    <tr>
                      <th className="px-4 py-2.5 text-start font-medium">{t.settings.auditTime}</th>
                      <th className="px-4 py-2.5 text-start font-medium">{t.settings.auditActor}</th>
                      <th className="px-4 py-2.5 text-start font-medium">{t.settings.auditAction}</th>
                      <th className="px-4 py-2.5 text-start font-medium">{t.settings.auditIP}</th>
                      <th className="px-4 py-2.5 text-start font-medium">{t.settings.auditDetails}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-hairline">
                    {auditLogs.map((log) => (
                      <tr key={log.id} className="hover:bg-subtle/60">
                        <td dir="ltr" className="whitespace-nowrap px-4 py-2.5 font-mono text-inkMuted">
                          {formatDateTime(log.created_at)}
                        </td>
                        <td className="px-4 py-2.5 font-medium text-ink">{log.admin_username || 'system'}</td>
                        <td dir="ltr" className="px-4 py-2.5 font-mono text-accent">
                          {log.action}
                        </td>
                        <td dir="ltr" className="px-4 py-2.5 font-mono text-inkMuted">
                          {log.ip_address}
                        </td>
                        <td dir="ltr" className="max-w-xs truncate px-4 py-2.5 font-mono text-inkMuted">
                          {log.details_json}
                        </td>
                      </tr>
                    ))}
                    {auditLogs.length === 0 && (
                      <tr>
                        <td colSpan={5} className="px-4 py-8 text-center text-inkMuted">
                          {auditQuery.isLoading ? t.loading : t.settings.noAudit}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
              {auditQuery.hasNextPage && (
                <div className="flex justify-center border-t border-[var(--border-sharp)] px-4 py-3">
                  <Button
                    type="button"
                    size="sm"
                    variant="secondary"
                    disabled={auditQuery.isFetchingNextPage}
                    onClick={() => void auditQuery.fetchNextPage()}
                  >
                    {auditQuery.isFetchingNextPage ? t.loading : t.loadMore}
                  </Button>
                </div>
              )}
            </div>
            </SettingsSection>
          )}
        </div>
      )}

      <Modal
        open={keyModalOpen}
        title={t.settings.newApiKey}
        onClose={() => setKeyModalOpen(false)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setKeyModalOpen(false)}>
              {t.cancel}
            </Button>
            <Button
              onClick={() =>
                requestStepUp((creds) =>
                  createKeyMutation.mutate({
                    payload: {
                      name: newKeyName.trim(),
                      admin_id: Number(newKeyAdminId) || currentAdmin.id,
                      rate_limit_rpm: Math.min(60000, Math.max(1, Math.trunc(Number(newKeyRpm) || 120))),
                      scopes: newKeyScopes,
                      expires_at: newKeyExpiry ? `${newKeyExpiry}T23:59:59Z` : undefined,
                      enabled: true,
                    },
                    creds,
                  }),
                )
              }
              disabled={createKeyMutation.isPending || !newKeyName.trim() || newKeyScopes.length === 0}
            >
              {t.create}
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">
              {t.settings.keyName}
            </label>
            <Input
              value={newKeyName}
              onChange={(e) => setNewKeyName(e.target.value)}
              placeholder="Telegram Sales Bot"
            />
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.settings.boundAdmin}
              </label>
              <Select
                value={newKeyAdminId}
                onChange={setNewKeyAdminId}
                options={(adminsQuery.data?.admins ?? [currentAdmin]).map((a) => ({
                  value: String(a.id),
                  label: `${a.username} (${a.role})`,
                }))}
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-inkSecondary">
                {t.settings.rpmLimit}
              </label>
              <Input
                type="number"
                min={1}
                max={60000}
                dir="ltr"
                className="font-mono"
                value={newKeyRpm}
                onChange={(e) => setNewKeyRpm(e.target.value)}
              />
            </div>
          </div>
          <div>
            <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
              {t.settings.scopes}
            </label>
            <MultiSelect
              values={newKeyScopes}
              onChange={setNewKeyScopes}
              options={availableScopes.map((sc) => ({ value: sc, label: sc }))}
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">
              {t.settings.expiresAtOptional}
            </label>
            <DateDurationPicker value={newKeyExpiry} onChange={setNewKeyExpiry} />
          </div>
        </div>
      </Modal>

      <Modal
        open={whModalOpen}
        title={t.settings.newWebhook}
        onClose={() => setWhModalOpen(false)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setWhModalOpen(false)}>
              {t.cancel}
            </Button>
            <Button
              onClick={() =>
                createWebhookMutation.mutate({
                  name: whName.trim(),
                  url: whUrl.trim(),
                  secret: whSecret.trim() || undefined,
                  events: whEvents,
                  enabled: true,
                })
              }
              disabled={
                createWebhookMutation.isPending ||
                !whName.trim() ||
                !whUrl.trim() ||
                whEvents.length === 0
              }
            >
              {t.create}
            </Button>
          </>
        }
      >
        <div className="space-y-4">
          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">
              {t.settings.webhookName}
            </label>
            <Input
              value={whName}
              onChange={(e) => setWhName(e.target.value)}
              placeholder="Billing Notification Hook"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">
              {t.settings.webhookUrl}
            </label>
            <Input
              dir="ltr"
              value={whUrl}
              onChange={(e) => setWhUrl(e.target.value)}
              placeholder="https://bot.example.com/mixgate/webhook"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">
              {t.settings.webhookSecret}
            </label>
            <Input
              dir="ltr"
              className="font-mono text-xs"
              value={whSecret}
              onChange={(e) => setWhSecret(e.target.value)}
              placeholder="whsec_..."
            />
          </div>
          <div>
            <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
              {t.settings.webhookEvents}
            </label>
            <MultiSelect
              values={whEvents}
              onChange={setWhEvents}
              options={availableEvents.map((ev) => ({ value: ev, label: ev }))}
            />
          </div>
        </div>
      </Modal>

      <Modal
        open={subPreviewOpen}
        title={t.settings.liveSubPreviewModal.replace('{theme}', subPreviewTheme)}
        onClose={() => setSubPreviewOpen(false)}
        size="lg"
      >
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5">
              {SUB_THEMES.map((th) => (
                <Button
                  key={th.id}
                  type="button"
                  size="sm"
                  variant={subPreviewTheme === th.id ? 'primary' : 'secondary'}
                  onClick={() => {
                    setSubPreviewSrcDoc(null);
                    setSubPreviewTheme(th.id);
                    setSubPreviewNonce((n) => n + 1);
                  }}
                >
                  {t.settings.subThemes[th.id].short}
                </Button>
              ))}
              {(hasCustomSaved || customHtmlDraft.trim()) && (
                <Button
                  type="button"
                  size="sm"
                  variant={subPreviewTheme === 'custom' ? 'primary' : 'secondary'}
                  onClick={() => openSubPreview('custom', Boolean(customHtmlDraft.trim()))}
                >
                  {t.settings.customShort}
                </Button>
              )}
            </div>
            <div className="flex items-center gap-1.5">
              <Button
                type="button"
                size="sm"
                variant={subPreviewViewport === 'desktop' ? 'primary' : 'secondary'}
                onClick={() => setSubPreviewViewport('desktop')}
              >
                <Desktop size={14} />
              </Button>
              <Button
                type="button"
                size="sm"
                variant={subPreviewViewport === 'mobile' ? 'primary' : 'secondary'}
                onClick={() => setSubPreviewViewport('mobile')}
              >
                <DeviceMobile size={14} />
              </Button>
              <Button
                type="button"
                size="sm"
                variant="secondary"
                onClick={() => {
                  const next = subPreviewLang === 'en' ? 'fa' : 'en';
                  setSubPreviewLang(next);
                  setSubPreviewNonce((n) => n + 1);
                }}
              >
                {subPreviewLang === 'en' ? 'FA' : 'EN'}
              </Button>
            </div>
          </div>

          <div className="mg-sharp flex justify-center bg-inset p-2">
            <iframe
              key={`${subPreviewTheme}-${subPreviewLang}-${subPreviewNonce}`}
              title="Subscription Page Preview"
              sandbox={subPreviewTheme === 'custom' ? '' : 'allow-scripts'}
              src={
                subPreviewSrcDoc
                  ? undefined
                  : `${api.getSubTemplatePreviewUrl(subPreviewTheme, subPreviewLang)}&_t=${subPreviewNonce}`
              }
              srcDoc={subPreviewSrcDoc ?? undefined}
              className={cn(
                'h-[540px] rounded-[4px] border border-[var(--border-sharp)] bg-black transition-all',
                subPreviewViewport === 'mobile' ? 'w-[390px]' : 'w-full',
              )}
            />
          </div>
        </div>
      </Modal>

      <Modal
        open={dbResetResult !== null}
        title={t.settings.dbResetSuccessTitle}
        onClose={() => setDbResetResult(null)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setDbResetResult(null)}>
              {t.close}
            </Button>
            <Button
              onClick={() => {
                if (dbResetResult) {
                  window.location.assign(dbResetResult.initial_admin.custom_path);
                }
              }}
            >
              {t.settings.dbResetGoLogin}
            </Button>
          </>
        }
      >
        {dbResetResult && (
          <div className="space-y-3 text-xs text-inkSecondary">
            <p className="leading-relaxed">{t.settings.dbResetSuccessDesc}</p>
            {[
              { label: t.settings.dbResetNewPath, value: dbResetResult.initial_admin.custom_path },
              { label: t.login.username, value: dbResetResult.initial_admin.username },
              { label: t.login.password, value: dbResetResult.initial_admin.password },
              { label: t.settings.dbResetBackupFile, value: dbResetResult.backup_filename },
            ].map((row) => (
              <div key={row.label}>
                <div className="mb-1 font-medium">{row.label}</div>
                <div className="flex items-center gap-2">
                  <code dir="ltr" className="mg-sharp min-w-0 flex-1 truncate bg-inset px-2.5 py-1.5 font-mono text-ink">
                    {row.value}
                  </code>
                  <Button
                    type="button"
                    size="sm"
                    variant="secondary"
                    onClick={() => void copyToClipboard(row.value)}
                  >
                    <Copy size={14} />
                    {t.copy}
                  </Button>
                </div>
              </div>
            ))}
          </div>
        )}
      </Modal>

      <StepUpModal
        open={stepUpAction !== null}
        totpEnabled={currentAdmin.totp_enabled}
        busy={backupBusy || dbResetBusy}
        onCancel={() => setStepUpAction(null)}
        onConfirm={(creds) => {
          const action = stepUpAction;
          setStepUpAction(null);
          action?.(creds);
        }}
      />

      <Modal
        open={restoreConfirmOpen}
        title={t.settings.restoreConfirmTitle}
        onClose={() => setRestoreConfirmOpen(false)}
        footer={
          <>
            <Button variant="secondary" onClick={() => setRestoreConfirmOpen(false)}>
              {t.cancel}
            </Button>
            <Button
              variant="danger"
              onClick={() => {
                setRestoreConfirmOpen(false);
                requestStepUp((creds) => void handleConfirmRestore(creds));
              }}
              disabled={backupBusy}
            >
              <Archive size={14} />
              {t.settings.restoreBtn}
            </Button>
          </>
        }
      >
        <div className="flex items-start gap-3 text-xs text-inkSecondary">
          <Warning size={20} className="mt-0.5 shrink-0 text-warn" />
          <div className="space-y-2">
            <p>{t.settings.restoreConfirmWarn}</p>
            {restoreFile && (
              <div dir="ltr" className="mg-sharp bg-inset px-2.5 py-1.5 font-mono text-ink">
                {restoreFile.name} ({Math.round(restoreFile.size / 1024)} KB)
              </div>
            )}
          </div>
        </div>
      </Modal>
    </div>
  );
}
