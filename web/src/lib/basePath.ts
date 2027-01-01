const KNOWN_ROUTES = new Set([
  'inbounds',
  'hosts',
  'clients',
  'admins',
  'outbounds',
  'routing',
  'tunnels',
  'nodes',
  'migration',
  'settings',
  'bot',
  'api-docs',
  'api',
  'sub',
  'assets',
]);

export function getBasePath(): string {
  const meta = document.querySelector('meta[name="mixgate-base"]');
  const content = meta?.getAttribute('content')?.trim() ?? '';
  if (content && content !== '__MIXGATE_BASE__') {
    const normalized = content.endsWith('/') ? content.slice(0, -1) : content;
    return normalized === '/' ? '' : normalized;
  }
  const segments = window.location.pathname.split('/').filter(Boolean);
  if (segments.length > 0 && !KNOWN_ROUTES.has(segments[0])) {
    return `/${segments[0]}`;
  }
  return '';
}
