import React, { useRef, useState } from 'react';
import { Key, Lock, User } from '../components/icons';
import { MixGateLogo } from '../components/MixGateLogo';
import { GithubIcon } from '../components/icons';
import { api, ApiError, localizedErrorMessage } from '../lib/api';
import { getBasePath } from '../lib/basePath';
import { useI18n } from '../i18n/I18nContext';
import type { Admin } from '../types';
import { Button, Card, Input } from '../components/ui/Primitives';

interface LoginPageProps {
  onSuccess: (admin: Admin) => void;
}

export function LoginPage({ onSuccess }: LoginPageProps) {
  const { lang, toggleLang, t } = useI18n();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [requiresTotp, setRequiresTotp] = useState(false);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const submittingRef = useRef(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submittingRef.current) return;
    submittingRef.current = true;
    setError('');
    setLoading(true);
    try {
      const res = await api.login({
        username: username.trim(),
        password,
        totp_code: requiresTotp ? totpCode.trim() : undefined,
      });
      onSuccess(res.admin);
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.totpRequired) {
          setRequiresTotp(true);
          setError(t.login.totpPrompt);
        } else {
          setError(localizedErrorMessage(err, t.login.serverUnreachable));
        }
      } else {
        setError(t.login.serverUnreachable);
      }
    } finally {
      submittingRef.current = false;
      setLoading(false);
    }
  };

  return (
    <div className="grid-canvas relative flex min-h-screen items-center justify-center p-4">
      <div className="absolute end-4 top-4 flex items-center gap-1.5">
        <button
          type="button"
          onClick={toggleLang}
          className="mg-sharp inline-flex h-8 min-w-[44px] items-center justify-center rounded-[4px] px-2.5 text-xs font-medium text-inkSecondary transition-colors hover:border-hairlineHover hover:text-ink"
        >
          {lang === 'en' ? 'فا' : 'EN'}
        </button>
      </div>

      <div className="w-full max-w-[380px]">
        <div className="mb-6 text-center">
          <div className="mg-glass mx-auto mb-3 flex h-14 w-14 items-center justify-center rounded-[20px]">
            <MixGateLogo size={36} className="h-9 w-9" />
          </div>
          <h1 className="text-[22px] font-semibold tracking-tight text-ink">{t.appName}</h1>
          <p className="mt-1 text-xs text-inkMuted">
            {t.login.portal}{' '}
            <span dir="ltr" className="font-mono text-inkSecondary">
              {getBasePath() || '/'}
            </span>
          </p>
        </div>
        <Card className="rounded-[24px] p-7">
          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
                {t.login.username}
              </label>
              <div className="relative">
                <User size={16} className="pointer-events-none absolute start-3 top-[10px] text-inkMuted" />
                <Input
                  type="text"
                  autoComplete="username"
                  required
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="ps-9"
                  placeholder="admin"
                />
              </div>
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
                {t.login.password}
              </label>
              <div className="relative">
                <Lock size={16} className="pointer-events-none absolute start-3 top-[10px] text-inkMuted" />
                <Input
                  type="password"
                  autoComplete="current-password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="ps-9"
                  placeholder="••••••••••••"
                />
              </div>
            </div>

            {requiresTotp && (
              <div>
                <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
                  {t.login.totpLabel}
                </label>
                <div className="relative">
                  <Key size={16} className="pointer-events-none absolute start-3 top-[10px] text-inkMuted" />
                  <Input
                    type="text"
                    inputMode="numeric"
                    maxLength={6}
                    required
                    dir="ltr"
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value)}
                    className="ps-9 font-mono tracking-widest"
                    placeholder="000000"
                  />
                </div>
              </div>
            )}

            {error && (
              <div className="mg-sharp border-bad/30 bg-bad/10 px-3 py-2 text-xs text-bad">
                {error}
              </div>
            )}

            <Button type="submit" disabled={loading} className="w-full py-2.5">
              {loading ? t.login.verifying : requiresTotp ? t.login.verifySignIn : t.login.signIn}
            </Button>
          </form>
        </Card>

        <div className="mt-6 text-center">
          <a
            href="https://github.com/Mrzinex/MixGate"
            target="_blank"
            rel="noopener noreferrer"
            dir="ltr"
            className="inline-flex items-center gap-1.5 text-[11px] font-medium text-inkMuted transition-colors hover:text-ink"
          >
            <GithubIcon size={15} className="shrink-0" />
            <span>MixGate v0.9.2 · GitHub</span>
          </a>
        </div>
      </div>
    </div>
  );
}
