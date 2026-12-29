function stripKnownSuffixes(value: string): string {
  let result = value;
  for (;;) {
    const lower = result.toLowerCase();
    const suffix = ['.conf', '.txt', '.text'].find((candidate) => lower.endsWith(candidate));
    if (!suffix) return result;
    result = result.slice(0, -suffix.length);
  }
}

function isSeparator(value: string): boolean {
  return value === '-' || value === '_';
}

function trimBase(value: string): string {
  return value.slice(0, 15).replace(/[-_]+$/, '');
}

function cleanBase(value: string): string {
  const stripped = stripKnownSuffixes(value);
  let out = '';
  for (const char of stripped) {
    if (/^[a-zA-Z0-9]$/.test(char)) {
      out += char;
    } else if (isSeparator(char)) {
      if (out && !isSeparator(out[out.length - 1])) out += char;
    } else if (out && !isSeparator(out[out.length - 1])) {
      out += '-';
    }
  }
  return trimBase(out);
}

export function sanitizeWireGuardFilename(
  name: string | null | undefined,
  fallbackId?: string | number | null,
): string {
  let base = cleanBase(name ?? '');
  if (!base) {
    const fallback = cleanBase(fallbackId == null ? '' : String(fallbackId));
    base = fallback ? trimBase(`wg-${fallback}`) : 'mixgate-wg';
  }
  return `${base}.conf`;
}
