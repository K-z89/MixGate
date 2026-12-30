import { useEffect, useMemo, useRef, useState } from 'react';
import { CalendarBlank, CaretLeft, CaretRight, X } from '../icons';
import { cn } from '../../lib/utils';
import { useI18n } from '../../i18n/I18nContext';

interface DateDurationPickerProps {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  disabled?: boolean;
  showPresets?: boolean;
  className?: string;
}

const PRESET_DAYS = [7, 30, 90, 180, 365];

function formatDateISO(d: Date): string {
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${y}-${m}-${day}`;
}

function parseDateISO(val: string): Date | null {
  if (!val || !/^\d{4}-\d{2}-\d{2}$/.test(val)) return null;
  const [y, m, d] = val.split('-').map(Number);
  const dt = new Date(y, m - 1, d);
  if (Number.isNaN(dt.getTime())) return null;
  if (dt.getFullYear() !== y || dt.getMonth() !== m - 1 || dt.getDate() !== d) return null;
  return dt;
}

function addDaysFromToday(days: number): string {
  const d = new Date();
  d.setHours(0, 0, 0, 0);
  d.setDate(d.getDate() + days);
  return formatDateISO(d);
}

function diffDaysFromToday(val: string): number | null {
  const dt = parseDateISO(val);
  if (!dt) return null;
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  return Math.round((dt.getTime() - today.getTime()) / 86400000);
}

const WEEKDAYS_EN = ['Su', 'Mo', 'Tu', 'We', 'Th', 'Fr', 'Sa'];
const MONTHS_EN = [
  'January', 'February', 'March', 'April', 'May', 'June',
  'July', 'August', 'September', 'October', 'November', 'December',
];

export function DateDurationPicker({
  value,
  onChange,
  placeholder,
  disabled = false,
  showPresets = true,
  className,
}: DateDurationPickerProps) {
  const { lang, t } = useI18n();
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);

  const selectedDate = useMemo(() => parseDateISO(value), [value]);
  const [viewYear, setViewYear] = useState(() => (selectedDate ?? new Date()).getFullYear());
  const [viewMonth, setViewMonth] = useState(() => (selectedDate ?? new Date()).getMonth());

  useEffect(() => {
    if (selectedDate) {
      setViewYear(selectedDate.getFullYear());
      setViewMonth(selectedDate.getMonth());
    }
  }, [selectedDate]);

  useEffect(() => {
    if (!open) return;
    const onOutside = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', onOutside);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onOutside);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);

  const calendarDays = useMemo(() => {
    const first = new Date(viewYear, viewMonth, 1);
    const startWeekday = first.getDay();
    const daysInMonth = new Date(viewYear, viewMonth + 1, 0).getDate();
    const cells: (number | null)[] = [];
    for (let i = 0; i < startWeekday; i++) cells.push(null);
    for (let d = 1; d <= daysInMonth; d++) cells.push(d);
    return cells;
  }, [viewYear, viewMonth]);

  const todayISO = useMemo(() => formatDateISO(new Date()), []);
  const activeDiff = useMemo(() => diffDaysFromToday(value), [value]);

  const prevMonth = () => {
    if (viewMonth === 0) {
      setViewMonth(11);
      setViewYear((y) => y - 1);
    } else {
      setViewMonth((m) => m - 1);
    }
  };

  const nextMonth = () => {
    if (viewMonth === 11) {
      setViewMonth(0);
      setViewYear((y) => y + 1);
    } else {
      setViewMonth((m) => m + 1);
    }
  };

  return (
    <div ref={rootRef} className={cn('relative space-y-1.5', className)}>
      {showPresets && (
        <div className="flex flex-wrap items-center gap-1">
          <button
            type="button"
            disabled={disabled}
            onClick={() => onChange('')}
            className={cn(
              'rounded-[3px] border px-2 py-0.5 text-[11px] font-medium transition-colors',
              !value
                ? 'border-accent bg-accent/15 text-accent'
                : 'border-[var(--border-sharp)] bg-subtle text-inkMuted hover:border-hairlineHover hover:text-ink',
            )}
          >
            {t.unlimited}
          </button>
          {PRESET_DAYS.map((d) => {
            const isActive = activeDiff === d;
            return (
              <button
                key={d}
                type="button"
                disabled={disabled}
                onClick={() => onChange(addDaysFromToday(d))}
                dir="ltr"
                className={cn(
                  'rounded-[3px] border px-2 py-0.5 font-mono text-[11px] font-medium transition-colors',
                  isActive
                    ? 'border-accent bg-accent/15 text-accent'
                    : 'border-[var(--border-sharp)] bg-subtle text-inkMuted hover:border-hairlineHover hover:text-ink',
                )}
              >
                +{d}d
              </button>
            );
          })}
        </div>
      )}

      <div className="relative flex items-center">
        <button
          type="button"
          disabled={disabled}
          aria-haspopup="dialog"
          aria-expanded={open}
          onClick={() => !disabled && setOpen((o) => !o)}
          className={cn(
            'mg-sharp flex h-9 w-full items-center justify-between gap-2 rounded-[4px] bg-inset px-3 pe-8 text-[13px] transition-colors hover:border-hairlineHover focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent disabled:cursor-not-allowed disabled:opacity-50',
          )}
        >
          <span className="flex items-center gap-2 truncate">
            <CalendarBlank size={14} className="shrink-0 text-inkMuted" />
            {value ? (
              <span dir="ltr" className="font-mono text-xs text-ink">
                {value}
                {activeDiff !== null && (
                  <span className="ms-1.5 text-[11px] text-inkMuted">
                    ({activeDiff >= 0 ? `+${activeDiff}d` : `${activeDiff}d`})
                  </span>
                )}
              </span>
            ) : (
              <span className="text-xs text-inkMuted">{placeholder ?? t.unlimited}</span>
            )}
          </span>
        </button>
        {value && !disabled && (
          <button
            type="button"
            aria-label={t.close}
            onClick={() => onChange('')}
            className="absolute end-2 rounded p-0.5 text-inkMuted hover:bg-panel hover:text-ink"
          >
            <X size={12} />
          </button>
        )}
      </div>

      {open && !disabled && (
        <div
          dir="ltr"
          data-mg-popover="true"
          className="mg-glass absolute start-0 z-50 mt-1.5 w-64 rounded-[18px] p-3"
        >
          <div className="mb-2 flex items-center justify-between">
            <button
              type="button"
              aria-label={t.previousMonth}
              onClick={prevMonth}
              className="rounded-[6px] p-1 text-inkMuted hover:bg-subtle hover:text-ink"
            >
              <CaretLeft size={14} />
            </button>
            <div className="text-xs font-semibold text-ink">
              {lang === 'fa'
                ? new Intl.DateTimeFormat('fa-IR-u-ca-gregory', { month: 'long' }).format(
                    new Date(viewYear, viewMonth, 1),
                  )
                : MONTHS_EN[viewMonth]}{' '}
              {viewYear}
            </div>
            <button
              type="button"
              aria-label={t.nextMonth}
              onClick={nextMonth}
              className="rounded-[6px] p-1 text-inkMuted hover:bg-subtle hover:text-ink"
            >
              <CaretRight size={14} />
            </button>
          </div>

          <div className="mb-1 grid grid-cols-7 gap-0.5 text-center text-[10px] font-medium text-inkMuted">
            {WEEKDAYS_EN.map((wd, idx) => (
              <div key={wd} className="py-1">
                {lang === 'fa'
                  ? new Intl.DateTimeFormat('fa-IR-u-ca-gregory', { weekday: 'narrow' }).format(
                      new Date(2024, 0, 7 + idx),
                    )
                  : wd}
              </div>
            ))}
          </div>

          <div className="grid grid-cols-7 gap-0.5">
            {calendarDays.map((day, idx) => {
              if (day === null) {
                return <div key={`empty-${idx}`} />;
              }
              const cellISO = formatDateISO(new Date(viewYear, viewMonth, day));
              const isSelected = cellISO === value;
              const isToday = cellISO === todayISO;
              return (
                <button
                  key={cellISO}
                  type="button"
                  onClick={() => {
                    onChange(cellISO);
                    setOpen(false);
                  }}
                  className={cn(
                    'flex h-7 w-7 items-center justify-center rounded-[5px] font-mono text-xs transition-colors',
                    isSelected
                      ? 'bg-accent font-semibold text-accentFg'
                      : isToday
                        ? 'border border-accent/40 bg-accent/10 text-ink'
                        : 'text-inkSecondary hover:bg-subtle hover:text-ink',
                  )}
                >
                  {day}
                </button>
              );
            })}
          </div>

          <div className="mt-2.5 flex items-center justify-between border-t border-hairline pt-2">
            <button
              type="button"
              onClick={() => {
                onChange('');
                setOpen(false);
              }}
              className="text-[11px] font-medium text-inkMuted hover:text-ink"
            >
              {t.unlimited}
            </button>
            <button
              type="button"
              onClick={() => {
                onChange(todayISO);
                setOpen(false);
              }}
              className="text-[11px] font-medium text-accent hover:underline"
            >
              {t.today}
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
