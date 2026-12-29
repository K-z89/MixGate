import { useEffect, useState } from 'react';
import { useI18n } from '../i18n/I18nContext';
import type { StepUpCreds } from '../lib/api';
import { Button, Input, Modal } from './ui/Primitives';

interface StepUpModalProps {
  open: boolean;
  totpEnabled: boolean;
  busy?: boolean;
  onCancel: () => void;
  onConfirm: (creds: StepUpCreds) => void;
}

export function StepUpModal({ open, totpEnabled, busy = false, onCancel, onConfirm }: StepUpModalProps) {
  const { t } = useI18n();
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');

  useEffect(() => {
    if (!open) {
      setPassword('');
      setTotpCode('');
    }
  }, [open]);

  const canConfirm = password.length > 0 && (!totpEnabled || totpCode.trim().length >= 6) && !busy;

  return (
    <Modal
      open={open}
      title={t.settings.stepUpTitle}
      onClose={onCancel}
      footer={
        <>
          <Button variant="secondary" onClick={onCancel} disabled={busy}>
            {t.cancel}
          </Button>
          <Button
            disabled={!canConfirm}
            onClick={() => onConfirm({ password, totpCode: totpEnabled ? totpCode.trim() : undefined })}
          >
            {t.settings.stepUpConfirm}
          </Button>
        </>
      }
    >
      <form
        className="space-y-3"
        onSubmit={(e) => {
          e.preventDefault();
          if (canConfirm) {
            onConfirm({ password, totpCode: totpEnabled ? totpCode.trim() : undefined });
          }
        }}
      >
        <p className="text-xs text-inkSecondary">{t.settings.stepUpDesc}</p>
        <div>
          <label className="mb-1 block text-xs font-medium text-inkSecondary">
            {t.settings.stepUpPassword}
          </label>
          <Input
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoFocus
          />
        </div>
        {totpEnabled && (
          <div>
            <label className="mb-1 block text-xs font-medium text-inkSecondary">
              {t.settings.stepUpTotp}
            </label>
            <Input
              dir="ltr"
              inputMode="numeric"
              autoComplete="one-time-code"
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
              placeholder="123456"
            />
          </div>
        )}
      </form>
    </Modal>
  );
}
