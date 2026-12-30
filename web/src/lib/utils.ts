import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes === 0) return '0 B';
  const sign = bytes < 0 ? '-' : '';
  const abs = Math.abs(bytes);
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  const i = Math.min(Math.floor(Math.log(abs) / Math.log(1024)), units.length - 1);
  const val = abs / Math.pow(1024, i);
  return `${sign}${val.toFixed(i === 0 ? 0 : 2)} ${units[i]}`;
}

export function formatDateTime(value: string | number | null | undefined, fallback = '-'): string {
  if (value === null || value === undefined || value === '') return fallback;
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return fallback;
  return d.toLocaleString();
}

export function formatDateOnly(value: string | number | null | undefined, fallback = '-'): string {
  if (value === null || value === undefined || value === '') return fallback;
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return fallback;
  return d.toLocaleDateString();
}

export function formatTimeOnly(value: string | number | null | undefined, fallback = '-'): string {
  if (value === null || value === undefined || value === '') return fallback;
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return fallback;
  return d.toLocaleTimeString();
}

export function bytesToGB(bytes: number): number {
  if (!Number.isFinite(bytes) || bytes <= 0) return 0;
  return Number((bytes / (1024 * 1024 * 1024)).toFixed(2));
}

export function gbToBytes(gb: number): number {
  if (Number.isNaN(gb) || gb <= 0) return 0;
  const capped = Math.min(gb, 8000000);
  return Math.round(capped * 1024 * 1024 * 1024);
}

const PURE_NUMBER_RE = /^-?[0-9]+(\.[0-9]+)?$/;

export function sanitizeCSVCell(val: string): string {
  if (!val) return '';
  if (PURE_NUMBER_RE.test(val)) return val;
  const first = val.charCodeAt(0);
  if (
    val[0] === '=' ||
    val[0] === '+' ||
    val[0] === '-' ||
    val[0] === '@' ||
    first === 0x09 ||
    first === 0x0d
  ) {
    return `'${val}`;
  }
  const trimmed = val.replace(/^[\x00-\x20]+/, '');
  if (trimmed.length > 0 && (trimmed[0] === '=' || trimmed[0] === '+' || trimmed[0] === '-' || trimmed[0] === '@')) {
    return `'${val}`;
  }
  return val;
}
