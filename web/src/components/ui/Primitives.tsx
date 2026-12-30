import React, { useEffect, useRef, useState } from 'react';
import { CaretDown, Check, X } from '../icons';
import { cn } from '../../lib/utils';
import { useI18n } from '../../i18n/I18nContext';

interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary' | 'danger' | 'ghost';
  size?: 'sm' | 'md';
}

export function Button({
  variant = 'primary',
  size = 'md',
  type = 'button',
  className,
  ...props
}: ButtonProps) {
  const variants = {
    primary: 'border border-transparent bg-accent text-accentFg hover:bg-accentHover',
    secondary:
      'border border-[var(--border-sharp)] bg-[var(--surface-sharp)] text-ink hover:border-hairlineHover hover:bg-subtle',
    danger: 'border border-transparent bg-bad text-white hover:opacity-90',
    ghost: 'border border-transparent bg-transparent text-inkSecondary hover:bg-subtle hover:text-ink',
  };
  const sizes = {
    sm: 'h-8 px-3 text-xs',
    md: 'h-9 px-3.5 text-sm',
  };
  return (
    <button
      type={type}
      className={cn(
        'inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-[4px] font-medium transition-colors duration-150 active:translate-y-px disabled:cursor-not-allowed disabled:opacity-45',
        variants[variant],
        sizes[size],
        className,
      )}
      {...props}
    />
  );
}

export function Card({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn('mg-glass rounded-[22px]', className)} {...props} />;
}

export function Input({ className, onChange, ...props }: React.InputHTMLAttributes<HTMLInputElement>) {
  const handleChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (props.type === 'number') {
      e.target.value = e.target.value
        .replace(/[۰-۹]/g, (d) => String('۰۱۲۳۴۵۶۷۸۹'.indexOf(d)))
        .replace(/[٠-٩]/g, (d) => String('٠١٢٣٤٥٦٧٨٩'.indexOf(d)))
        .replace('٫', '.');
    }
    onChange?.(e);
  };
  return (
    <input
      onChange={handleChange}
      className={cn(
        'mg-sharp h-9 w-full rounded-[4px] bg-inset px-3 text-sm text-ink placeholder:text-inkMuted transition-colors duration-150 hover:border-hairlineHover focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent disabled:opacity-50',
        className,
      )}
      {...props}
    />
  );
}

interface UnitInputProps extends React.InputHTMLAttributes<HTMLInputElement> {
  unit: string;
}

export function UnitInput({ unit, className, ...props }: UnitInputProps) {
  return (
    <div className="relative flex items-center">
      <Input className={cn('pe-14 font-mono', className)} {...props} />
      <span
        dir="ltr"
        className="mg-sharp pointer-events-none absolute end-2 rounded-[2px] bg-subtle px-1.5 py-0.5 font-mono text-[10px] font-medium text-inkMuted"
      >
        {unit}
      </span>
    </div>
  );
}

interface SelectOption {
  value: string;
  label: string;
}

interface SelectProps {
  value: string;
  onChange: (value: string) => void;
  options: SelectOption[];
  placeholder?: string;
  disabled?: boolean;
  className?: string;
}

export function Select({ value, onChange, options, placeholder, disabled, className }: SelectProps) {
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);
  const current = options.find((o) => o.value === value);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);

  return (
    <div ref={rootRef} className={cn('relative', className)}>
      <button
        type="button"
        disabled={disabled}
        aria-haspopup="listbox"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        className={cn(
          'mg-sharp flex h-9 w-full items-center justify-between gap-2 rounded-[4px] bg-inset px-3 text-start text-sm text-ink transition-colors duration-150 hover:border-hairlineHover focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent disabled:opacity-50',
          open && 'border-accent',
        )}
      >
        <span className={cn('min-w-0 flex-1 truncate', !current && 'text-inkMuted')}>
          {current ? current.label : placeholder ?? ''}
        </span>
        <CaretDown size={14} className={cn('shrink-0 text-inkMuted transition-transform', open && 'rotate-180')} />
      </button>
      {open && (
        <div
          role="listbox"
          data-mg-popover="true"
          className="mg-glass absolute start-0 top-[calc(100%+6px)] z-50 max-h-60 min-w-full overflow-y-auto rounded-[16px] p-1.5"
        >
          {options.map((opt) => {
            const selected = opt.value === value;
            return (
              <button
                key={opt.value}
                type="button"
                role="option"
                aria-selected={selected}
                onClick={() => {
                  onChange(opt.value);
                  setOpen(false);
                }}
                className={cn(
                  'flex h-8 w-full items-center gap-2 rounded-[8px] px-2.5 text-start text-[13px] transition-colors',
                  selected ? 'bg-subtle text-ink' : 'text-inkSecondary hover:bg-subtle/70 hover:text-ink',
                )}
              >
                <span className="min-w-0 flex-1 truncate">{opt.label}</span>
                {selected && <Check size={14} className="shrink-0 text-accent" />}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}

interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement> {
  tone?: 'emerald' | 'amber' | 'rose' | 'sky' | 'blue' | 'indigo' | 'neutral' | 'slate';
  dot?: boolean;
}

export function Badge({ tone = 'neutral', dot = false, className, children, ...props }: BadgeProps) {
  const tones = {
    emerald: 'border-ok/30 bg-ok/10 text-[#15803d] dark:text-[#34d399]',
    amber: 'border-warn/30 bg-warn/10 text-[#b45309] dark:text-[#fbbf24]',
    rose: 'border-bad/30 bg-bad/10 text-[#b91c1c] dark:text-[#fb7185]',
    sky: 'border-[var(--border-sharp)] bg-subtle text-ink',
    blue: 'border-[var(--border-sharp)] bg-subtle text-ink',
    indigo: 'border-[var(--border-sharp)] bg-subtle text-ink',
    neutral: 'border-[var(--border-sharp)] bg-subtle text-inkSecondary',
    slate: 'border-[var(--border-sharp)] bg-subtle text-inkSecondary',
  };
  const dots = {
    emerald: 'bg-ok',
    amber: 'bg-warn',
    rose: 'bg-bad',
    sky: 'bg-inkSecondary',
    blue: 'bg-inkSecondary',
    indigo: 'bg-inkSecondary',
    neutral: 'bg-inkMuted',
    slate: 'bg-inkMuted',
  };
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-[3px] border px-1.5 py-0.5 text-[11px] font-medium leading-4 tabular-nums',
        tones[tone],
        className,
      )}
      {...props}
    >
      {dot && <span className={cn('status-dot', dots[tone])} />}
      {children}
    </span>
  );
}

export function StatusDot({ tone, className }: { tone: 'ok' | 'warn' | 'bad' | 'muted'; className?: string }) {
  const map = { ok: 'bg-ok', warn: 'bg-warn', bad: 'bg-bad', muted: 'bg-inkMuted' };
  return <span className={cn('status-dot', map[tone], className)} />;
}

const overlayStack: number[] = [];
let overlaySeq = 0;
let scrollLockCount = 0;
let savedBodyOverflow = '';

function useOverlay(open: boolean, onClose: () => void) {
  const panelRef = useRef<HTMLDivElement>(null);
  const closeRef = useRef(onClose);
  closeRef.current = onClose;

  useEffect(() => {
    if (!open) return;
    overlaySeq += 1;
    const id = overlaySeq;
    overlayStack.push(id);
    if (scrollLockCount === 0) {
      savedBodyOverflow = document.body.style.overflow;
      document.body.style.overflow = 'hidden';
    }
    scrollLockCount += 1;
    const previouslyFocused = document.activeElement as HTMLElement | null;
    const panel = panelRef.current;
    const focusTarget =
      panel?.querySelector<HTMLElement>('input:not([disabled]), textarea:not([disabled]), [data-autofocus]') ??
      panel;
    focusTarget?.focus({ preventScroll: true });

    const onKeyDown = (e: KeyboardEvent) => {
      if (overlayStack[overlayStack.length - 1] !== id) return;
      if ((e.key === 'Escape' || e.key === 'Tab') && document.querySelector('[data-mg-popover]')) return;
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        closeRef.current();
        return;
      }
      if (e.key !== 'Tab' || !panelRef.current) return;
      const focusables = Array.from(
        panelRef.current.querySelectorAll<HTMLElement>(
          'button:not([disabled]), input:not([disabled]), textarea:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])',
        ),
      ).filter((el) => el.offsetParent !== null || el === document.activeElement);
      if (focusables.length === 0) {
        e.preventDefault();
        panelRef.current.focus({ preventScroll: true });
        return;
      }
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (e.shiftKey && (document.activeElement === first || document.activeElement === panelRef.current)) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    };
    document.addEventListener('keydown', onKeyDown, true);
    return () => {
      document.removeEventListener('keydown', onKeyDown, true);
      const idx = overlayStack.indexOf(id);
      if (idx >= 0) overlayStack.splice(idx, 1);
      scrollLockCount = Math.max(0, scrollLockCount - 1);
      if (scrollLockCount === 0) {
        document.body.style.overflow = savedBodyOverflow;
      }
      if (previouslyFocused && document.contains(previouslyFocused)) {
        previouslyFocused.focus({ preventScroll: true });
      }
    };
  }, [open]);

  return panelRef;
}

interface ModalProps {
  open: boolean;
  title: string;
  headerExtra?: React.ReactNode;
  subHeader?: React.ReactNode;
  footer?: React.ReactNode;
  onClose: () => void;
  size?: 'md' | 'lg' | '3xl' | 'xl';
  fixedHeight?: boolean;
  noBodyPadding?: boolean;
  children: React.ReactNode;
}

export function Modal({
  open,
  title,
  headerExtra,
  subHeader,
  footer,
  onClose,
  size = 'md',
  fixedHeight = false,
  noBodyPadding = false,
  children,
}: ModalProps) {
  const { t } = useI18n();
  const panelRef = useOverlay(open, onClose);
  if (!open) return null;
  const widths = {
    md: 'max-w-xl',
    lg: 'max-w-2xl',
    '3xl': 'max-w-3xl',
    xl: 'max-w-4xl',
  };
  return (
    <div
      className="backdrop-fade fixed inset-0 z-50 flex items-center justify-center bg-[var(--overlay)] p-3 sm:p-4"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-label={title}
        tabIndex={-1}
        className={cn(
          'glass-modal flex w-[calc(100vw-24px)] flex-col overflow-hidden rounded-[24px] sm:w-full',
          fixedHeight ? 'h-[min(86dvh,760px)]' : 'max-h-[90dvh]',
          widths[size],
        )}
      >
        <div className="flex shrink-0 items-center justify-between gap-3 border-b border-[var(--border-glass)] px-4 py-3 sm:px-5">
          <div className="flex min-w-0 items-center gap-2">
            <h3 className="truncate text-[15px] font-semibold text-ink">{title}</h3>
            {headerExtra}
          </div>
          <button
            type="button"
            aria-label={t.close}
            onClick={onClose}
            className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[9px] text-inkMuted transition-colors hover:bg-subtle hover:text-ink"
          >
            <X size={16} />
          </button>
        </div>
        {subHeader && (
          <div className="shrink-0 overflow-x-auto border-b border-[var(--border-glass)]">{subHeader}</div>
        )}
        <div
          className={cn(
            'min-h-0 flex-1 overflow-y-auto overflow-x-hidden',
            !noBodyPadding && 'px-4 py-4 sm:px-5 sm:py-5',
          )}
        >
          {children}
        </div>
        {footer && (
          <div className="flex shrink-0 flex-wrap items-center justify-end gap-2 border-t border-[var(--border-glass)] px-4 py-3 sm:px-5">
            {footer}
          </div>
        )}
      </div>
    </div>
  );
}

interface DrawerProps {
  open: boolean;
  title: string;
  onClose: () => void;
  footer?: React.ReactNode;
  children: React.ReactNode;
}

export function Drawer({ open, title, onClose, footer, children }: DrawerProps) {
  const { t } = useI18n();
  const panelRef = useOverlay(open, onClose);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <div className="backdrop-fade absolute inset-0 bg-[var(--overlay)]" onClick={onClose} />
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-label={title}
        tabIndex={-1}
        className="mg-glass sheet-slide relative flex m-3 h-[calc(100%-24px)] w-[min(480px,100vw-24px)] flex-col overflow-hidden rounded-[24px]"
      >
        <div className="flex shrink-0 items-center justify-between gap-3 border-b border-[var(--border-glass)] px-5 py-3">
          <h3 className="truncate text-[15px] font-semibold text-ink">{title}</h3>
          <button
            type="button"
            aria-label={t.close}
            onClick={onClose}
            className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[9px] text-inkMuted transition-colors hover:bg-subtle hover:text-ink"
          >
            <X size={16} />
          </button>
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{children}</div>
        {footer && (
          <div className="flex shrink-0 flex-wrap items-center justify-end gap-2 border-t border-[var(--border-glass)] px-5 py-3">
            {footer}
          </div>
        )}
      </div>
    </div>
  );
}
