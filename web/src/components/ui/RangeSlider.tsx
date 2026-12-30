import React, { useRef } from 'react';
import { cn } from '../../lib/utils';

interface RangeSliderProps {
  value: number;
  min?: number;
  max?: number;
  step?: number;
  disabled?: boolean;
  label?: string;
  valueLabel?: string;
  className?: string;
  onChange: (value: number) => void;
}

export function RangeSlider({
  value,
  min = 0,
  max = 100,
  step = 1,
  disabled = false,
  label,
  valueLabel,
  className,
  onChange,
}: RangeSliderProps) {
  const trackRef = useRef<HTMLDivElement>(null);
  const safeMin = Number.isFinite(min) ? min : 0;
  const safeMax = Number.isFinite(max) && max > safeMin ? max : safeMin + 1;
  const safeStep = Number.isFinite(step) && step > 0 ? step : 1;
  const span = Math.max(safeMax - safeMin, 1);
  const clamped = Math.min(safeMax, Math.max(safeMin, Number.isFinite(value) ? value : safeMin));
  const pct = ((clamped - safeMin) / span) * 100;

  const updateFromClientX = (clientX: number) => {
    if (disabled || !trackRef.current) return;
    const rect = trackRef.current.getBoundingClientRect();
    if (rect.width <= 0) return;
    const isRtl = getComputedStyle(trackRef.current).direction === 'rtl';
    const rawRatio = isRtl
      ? (rect.right - clientX) / rect.width
      : (clientX - rect.left) / rect.width;
    const ratio = Math.min(1, Math.max(0, rawRatio));
    const stepped = Math.round((safeMin + ratio * span) / safeStep) * safeStep;
    onChange(Math.min(safeMax, Math.max(safeMin, Number(stepped.toFixed(6)))));
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (disabled) return;
    const isRtl = trackRef.current ? getComputedStyle(trackRef.current).direction === 'rtl' : false;
    const increaseKey = isRtl ? 'ArrowLeft' : 'ArrowRight';
    const decreaseKey = isRtl ? 'ArrowRight' : 'ArrowLeft';
    if (e.key === increaseKey || e.key === 'ArrowUp') {
      e.preventDefault();
      onChange(Math.min(safeMax, clamped + safeStep));
    } else if (e.key === decreaseKey || e.key === 'ArrowDown') {
      e.preventDefault();
      onChange(Math.max(safeMin, clamped - safeStep));
    } else if (e.key === 'Home') {
      e.preventDefault();
      onChange(safeMin);
    } else if (e.key === 'End') {
      e.preventDefault();
      onChange(safeMax);
    }
  };

  return (
    <div className={cn('space-y-1.5', disabled && 'opacity-50', className)}>
      {(label || valueLabel) && (
        <div className="flex items-center justify-between gap-2 text-xs">
          {label && <span className="font-medium text-inkSecondary">{label}</span>}
          {valueLabel && <span className="font-mono text-[11px] text-inkMuted tnum">{valueLabel}</span>}
        </div>
      )}
      <div
        ref={trackRef}
        role="slider"
        tabIndex={disabled ? -1 : 0}
        aria-valuemin={safeMin}
        aria-valuemax={safeMax}
        aria-valuenow={clamped}
        aria-disabled={disabled}
        onKeyDown={handleKeyDown}
        onPointerDown={(e) => {
          if (disabled) return;
          e.currentTarget.setPointerCapture(e.pointerId);
          updateFromClientX(e.clientX);
        }}
        onPointerMove={(e) => {
          if (disabled || !e.currentTarget.hasPointerCapture(e.pointerId)) return;
          updateFromClientX(e.clientX);
        }}
        className="relative flex h-5 cursor-pointer items-center select-none touch-none"
      >
        <div className="h-1.5 w-full overflow-hidden rounded-full bg-subtle">
          <div className="h-full rounded-full bg-accent" style={{ width: `${pct}%` }} />
        </div>
        <span
          className="pointer-events-none absolute top-1/2 h-3.5 w-3.5 -translate-x-1/2 -translate-y-1/2 rtl:translate-x-1/2 rounded-full border border-accent bg-elevated shadow-sm"
          style={{ insetInlineStart: `${pct}%` }}
        />
      </div>
    </div>
  );
}
