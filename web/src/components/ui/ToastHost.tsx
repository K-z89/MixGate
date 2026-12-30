import { useEffect, useRef, useState } from 'react';
import { Check, Warning } from '../icons';
import { subscribeCopyToast, type ToastEvent } from '../../lib/clipboard';
import { useI18n } from '../../i18n/I18nContext';

export function ToastHost() {
  const { t } = useI18n();
  const [toast, setToast] = useState<{ message: string; kind: ToastEvent['kind'] } | null>(null);
  const timerRef = useRef<number | null>(null);
  const lastRef = useRef<{ message: string; at: number }>({ message: '', at: 0 });

  useEffect(() => {
    return subscribeCopyToast((event) => {
      const message = event.message || t.copied;
      const now = Date.now();
      if (event.kind === 'error' && lastRef.current.message === message && now - lastRef.current.at < 15000) {
        return;
      }
      lastRef.current = { message, at: now };
      setToast({ message, kind: event.kind });
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
      timerRef.current = window.setTimeout(() => {
        setToast(null);
        timerRef.current = null;
      }, event.kind === 'error' ? 5000 : 2000);
    });
  }, [t.copied]);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  if (!toast) {
    return null;
  }

  return (
    <div
      role={toast.kind === 'error' ? 'alert' : 'status'}
      aria-live="polite"
      className={
        toast.kind === 'error'
          ? 'mg-glass pointer-events-none fixed bottom-4 end-4 z-[100] flex max-w-[min(420px,calc(100vw-32px))] items-center gap-2 rounded-[14px] border border-bad/35 px-3.5 py-2 text-xs font-medium text-ink'
          : 'mg-glass pointer-events-none fixed bottom-4 end-4 z-[100] flex items-center gap-2 rounded-[14px] px-3.5 py-2 text-xs font-medium text-ink'
      }
    >
      {toast.kind === 'error' ? (
        <Warning size={14} className="shrink-0 text-bad" />
      ) : (
        <Check size={14} className="shrink-0 text-accent" />
      )}
      <span className="min-w-0 break-words">{toast.message}</span>
    </div>
  );
}
