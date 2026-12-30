import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  CaretDown,
  CaretUp,
  Check,
  Code,
  Copy,
  DownloadSimple,
  Key,
  MagnifyingGlass,
  Play,
  ShieldCheck,
  WebhooksLogo,
} from '../components/icons';
import { api, localizedErrorMessage } from '../lib/api';
import { getBasePath } from '../lib/basePath';
import { copyToClipboard } from '../lib/clipboard';
import { useI18n } from '../i18n/I18nContext';
import { cn } from '../lib/utils';
import type { OpenAPIOperation, OpenAPIParameter, OpenAPISpec } from '../types';
import { Badge, Button, Card, Input, Modal } from '../components/ui/Primitives';
import { SegmentedControl } from '../components/ui/Controls';
import { AuthorizeShieldIcon, SchemaWidgetsIcon } from '../components/icons';

type MethodKey = 'get' | 'post' | 'put' | 'patch' | 'delete';
type SnippetLang = 'curl' | 'python' | 'node' | 'go';
type AuthMode = 'session' | 'bearer';
type ApiCategory =
  | 'authentication'
  | 'clients'
  | 'inbounds'
  | 'nodes'
  | 'tunnels'
  | 'hosts'
  | 'backup'
  | 'settings'
  | 'bot';

interface EndpointEntry {
  id: string;
  tag: string;
  category: ApiCategory;
  method: MethodKey;
  path: string;
  op: OpenAPIOperation;
}

interface RunnerState {
  pending: boolean;
  status: number;
  latencyMs: number;
  body: string;
}

const METHOD_STYLES: Record<MethodKey, string> = {
  get: 'border-ok/35 bg-ok/10 text-ok',
  post: 'border-accent/35 bg-accent/12 text-ink',
  put: 'border-[var(--border-sharp)] bg-subtle text-ink',
  patch: 'border-warn/35 bg-warn/10 text-warn',
  delete: 'border-bad/35 bg-bad/10 text-bad',
};

const CATEGORY_ORDER: ApiCategory[] = [
  'authentication',
  'clients',
  'inbounds',
  'nodes',
  'tunnels',
  'hosts',
  'backup',
  'settings',
  'bot',
];

function classifyCategory(pathStr: string, tag: string): ApiCategory {
  const p = pathStr.toLowerCase();
  const t = tag.toLowerCase();

  if (p.startsWith('/api/v1/') || p.includes('/bot') || p.includes('api-key') || p.includes('webhook') || t.includes('bot') || t.includes('webhook')) {
    return 'bot';
  }
  if (p.includes('/auth') || p.includes('/login') || p.includes('/totp') || p.includes('/admins') || t.includes('auth')) {
    return 'authentication';
  }
  if (p.includes('/backup') || p.includes('/restore') || p.includes('/migration') || t.includes('backup') || t.includes('migration')) {
    return 'backup';
  }
  if (p.includes('/tunnels') || t.includes('tunnel')) {
    return 'tunnels';
  }
  if (p.includes('/hosts') || t.includes('host')) {
    return 'hosts';
  }
  if (p.includes('/inbounds') || p.includes('/autoconfig') || p.includes('/outbounds') || p.includes('/routing') || t.includes('inbound') || t.includes('outbound') || t.includes('routing')) {
    return 'inbounds';
  }
  if (p.includes('/clients') || p.includes('/client-groups') || p.includes('/sub/') || t.includes('client')) {
    return 'clients';
  }
  if (p.includes('/nodes') || p.includes('/node-panels') || p.includes('/enroll') || p.includes('/bootstrap') || p.includes('/federation') || t.includes('node')) {
    return 'nodes';
  }
  return 'settings';
}

function readCsrfCookie(): string {
  const parts = document.cookie.split(';');
  for (const part of parts) {
    const [k, ...rest] = part.trim().split('=');
    if (k === 'mg_csrf') {
      const raw = rest.join('=');
      try {
        return decodeURIComponent(raw);
      } catch {
        return raw;
      }
    }
  }
  return '';
}

function resolveSchema(
  spec: OpenAPISpec | undefined,
  schema: Record<string, unknown> | undefined,
  depth = 0,
): Record<string, unknown> | undefined {
  if (!spec || !schema || depth > 6) return schema;
  const ref = typeof schema.$ref === 'string' ? schema.$ref : '';
  if (ref.startsWith('#/components/schemas/')) {
    const name = ref.replace('#/components/schemas/', '');
    const target = spec.components?.schemas?.[name];
    if (target) {
      return resolveSchema(spec, target, depth + 1);
    }
  }
  return schema;
}

function buildSampleFromSchema(
  spec: OpenAPISpec | undefined,
  rawSchema: Record<string, unknown> | undefined,
  depth = 0,
): unknown {
  if (!rawSchema || depth > 5) return {};
  const schema = resolveSchema(spec, rawSchema, depth) ?? rawSchema;
  if (schema.example !== undefined) return schema.example;
  if (schema.const !== undefined) return schema.const;
  if (schema.default !== undefined) return schema.default;

  const rawType = schema.type;
  const primaryType = Array.isArray(rawType) ? String(rawType[0]) : String(rawType ?? 'object');

  if (Array.isArray(schema.enum) && schema.enum.length > 0) {
    return schema.enum[0];
  }

  switch (primaryType) {
    case 'string':
      if (schema.format === 'date-time') return '2027-01-20T00:00:00Z';
      if (schema.format === 'uri') return 'https://sub.example.com:2096/sub/a1b2c3d4e5f6';
      return 'string';
    case 'integer':
    case 'number':
      return typeof schema.minimum === 'number' ? schema.minimum : 1;
    case 'boolean':
      return true;
    case 'array': {
      const itemSchema = schema.items as Record<string, unknown> | undefined;
      return [buildSampleFromSchema(spec, itemSchema, depth + 1)];
    }
    default: {
      const props = (schema.properties ?? {}) as Record<string, Record<string, unknown>>;
      const out: Record<string, unknown> = {};
      for (const [key, propSchema] of Object.entries(props)) {
        out[key] = buildSampleFromSchema(spec, propSchema, depth + 1);
      }
      return out;
    }
  }
}

interface SchemaPropertyRow {
  name: string;
  type: string;
  required: boolean;
  description: string;
}

function flattenSchemaRows(
  spec: OpenAPISpec | undefined,
  rawSchema: Record<string, unknown> | undefined,
): SchemaPropertyRow[] {
  const schema = resolveSchema(spec, rawSchema);
  if (!schema) return [];
  const props = (schema.properties ?? {}) as Record<string, Record<string, unknown>>;
  const reqSet = new Set<string>(
    Array.isArray(schema.required) ? (schema.required as string[]) : [],
  );
  return Object.entries(props).map(([name, rawProp]) => {
    const prop = resolveSchema(spec, rawProp) ?? rawProp;
    const rawType = prop.type;
    const typeLabel = Array.isArray(rawType) ? rawType.join(' | ') : String(rawType ?? 'object');
    const descParts: string[] = [];
    if (typeof prop.description === 'string') descParts.push(prop.description);
    if (Array.isArray(prop.enum)) descParts.push(`enum: ${(prop.enum as string[]).join(', ')}`);
    return {
      name,
      type: prop.format ? `${typeLabel} (${String(prop.format)})` : typeLabel,
      required: reqSet.has(name),
      description: descParts.join(' · '),
    };
  });
}

function buildResolvedPath(
  templatePath: string,
  params: OpenAPIParameter[],
  values: Record<string, string>,
): string {
  let finalPath = templatePath;
  const query = new URLSearchParams();
  for (const p of params) {
    const val = (values[p.name] ?? '').trim();
    if (p.in === 'path') {
      const replacement = val || `{${p.name}}`;
      finalPath = finalPath.split(`{${p.name}}`).join(encodeURIComponent(replacement));
    } else if (p.in === 'query' && val !== '') {
      query.set(p.name, val);
    }
  }
  const qs = query.toString();
  return qs ? `${finalPath}?${qs}` : finalPath;
}

function isBotApiPath(path: string): boolean {
  return path.startsWith('/api/v1/');
}

function generateCodeSnippet(
  lang: SnippetLang,
  method: MethodKey,
  fullUrl: string,
  authMode: AuthMode,
  bearerToken: string,
  bodyText: string,
  hasBody: boolean,
  botApi: boolean,
): string {
  const upper = method.toUpperCase();
  const token = bearerToken.trim() || 'mgapi_your_secret_api_key';
  const cleanBody = bodyText.trim();
  const useBearer = botApi || authMode === 'bearer';
  const authHeaderName = botApi && token.startsWith('mgapi_') ? 'X-API-Key' : 'Authorization';
  const authHeaderVal = authHeaderName === 'X-API-Key' ? token : `Bearer ${token}`;

  const shellQuote = (value: string) => `'${value.replace(/'/g, `'\\''`)}'`;
  const jsonQuote = (value: string) => JSON.stringify(value);
  if (lang === 'curl') {
    const lines = [`curl -X ${upper} ${shellQuote(fullUrl)} \\`];
    if (useBearer) {
      lines.push(`  -H ${shellQuote(`${authHeaderName}: ${authHeaderVal}`)}`);
    } else {
      lines.push('  -b "mg_session=<session_cookie>" \\');
      lines.push('  -H "X-CSRF-Token: <csrf_cookie>"');
    }
    if (hasBody && cleanBody) {
      lines[lines.length - 1] += ' \\';
      lines.push('  -H "Content-Type: application/json" \\');
      lines.push(`  -d ${shellQuote(cleanBody)}`);
    }
    return lines.join('\n');
  }

  if (lang === 'python') {
    const lines = ['import json', 'import requests', '', `url = ${jsonQuote(fullUrl)}`];
    if (useBearer) {
      lines.push(`headers = {${jsonQuote(authHeaderName)}: ${jsonQuote(authHeaderVal)}}`);
    } else {
      lines.push('headers = {"X-CSRF-Token": "<csrf_cookie>"}');
      lines.push('cookies = {"mg_session": "<session_cookie>"}');
    }
    if (hasBody && cleanBody) {
      lines.push(`payload = json.loads(${jsonQuote(cleanBody)})`);
      lines.push(
        useBearer
          ? `resp = requests.request("${upper}", url, headers=headers, json=payload, timeout=15)`
          : `resp = requests.request("${upper}", url, headers=headers, cookies=cookies, json=payload, timeout=15)`,
      );
    } else {
      lines.push(
        useBearer
          ? `resp = requests.request("${upper}", url, headers=headers, timeout=15)`
          : `resp = requests.request("${upper}", url, headers=headers, cookies=cookies, timeout=15)`,
      );
    }
    lines.push('print(resp.status_code, resp.json())');
    return lines.join('\n');
  }

  if (lang === 'node') {
    const lines = [
      `const res = await fetch(${jsonQuote(fullUrl)}, {`,
      `  method: "${upper}",`,
      '  headers: {',
      ...(useBearer
        ? [`    ${jsonQuote(authHeaderName)}: ${jsonQuote(authHeaderVal)},`]
        : ['    "X-CSRF-Token": "<csrf_cookie>",']),
      ...(hasBody && cleanBody ? ['    "Content-Type": "application/json",'] : []),
      '  },',
      ...(!useBearer ? ['  credentials: "include",'] : []),
      ...(hasBody && cleanBody
        ? [
            (() => {
              try {
                JSON.parse(cleanBody);
                return `  body: JSON.stringify(${cleanBody}),`;
              } catch {
                return `  body: ${jsonQuote(cleanBody)},`;
              }
            })(),
          ]
        : []),
      '});',
      'const data = await res.json();',
      'console.log(res.status, data);',
    ];
    return lines.join('\n');
  }

  const goLines = [
    'package main',
    '',
    'import (',
    '\t"fmt"',
    '\t"io"',
    '\t"net/http"',
    ...(hasBody && cleanBody ? ['\t"strings"'] : []),
    ')',
    '',
    'func main() {',
  ];
  if (hasBody && cleanBody) {
    goLines.push(`\tbody := strings.NewReader(${JSON.stringify(cleanBody)})`);
    goLines.push(`\treq, _ := http.NewRequest(${jsonQuote(upper)}, ${jsonQuote(fullUrl)}, body)`);
    goLines.push('\treq.Header.Set("Content-Type", "application/json")');
  } else {
    goLines.push(`\treq, _ := http.NewRequest(${jsonQuote(upper)}, ${jsonQuote(fullUrl)}, nil)`);
  }
  if (useBearer) {
    goLines.push(`\treq.Header.Set(${jsonQuote(authHeaderName)}, ${jsonQuote(authHeaderVal)})`);
  } else {
    goLines.push('\treq.Header.Set("X-CSRF-Token", "<csrf_cookie>")');
    goLines.push('\treq.Header.Set("Cookie", "mg_session=<session_cookie>")');
  }
  goLines.push(
    '\tresp, err := http.DefaultClient.Do(req)',
    '\tif err != nil {',
    '\t\tpanic(err)',
    '\t}',
    '\tdefer resp.Body.Close()',
    '\traw, _ := io.ReadAll(resp.Body)',
    '\tfmt.Println(resp.StatusCode, string(raw))',
    '}',
  );
  return goLines.join('\n');
}

const PYTHON_WEBHOOK_VERIFY = `import hashlib
import hmac
import time
from fastapi import FastAPI, Header, HTTPException, Request

WEBHOOK_SECRET=<redacted>
app = FastAPI()
seen_event_ids = {}

@app.post("/mixgate/webhook")
async def mixgate_webhook(
    request: Request,
    x_mixgate_event: str = Header(...),
    x_mixgate_event_id: str = Header(...),
    x_mixgate_timestamp: str = Header(...),
    x_mixgate_signature_256: str = Header(...),
):
    now = time.time()
    try:
        ts = int(x_mixgate_timestamp)
    except ValueError:
        raise HTTPException(status_code=401, detail="Invalid timestamp")
    if abs(now - ts) > 300:
        raise HTTPException(status_code=401, detail="Timestamp outside allowed window")
    raw_body = await request.body()
    ts_b = x_mixgate_timestamp.strip().encode("utf-8")
    id_b = x_mixgate_event_id.strip().encode("utf-8")
    canonical = f"{len(ts_b)}:".encode() + ts_b + f"{len(id_b)}:".encode() + id_b + f"{len(raw_body)}:".encode() + raw_body
    expected = hmac.new(WEBHOOK_SECRET.encode("utf-8"), canonical, hashlib.sha256).digest()
    try:
        provided = bytes.fromhex(x_mixgate_signature_256.removeprefix("sha256="))
    except ValueError:
        raise HTTPException(status_code=401, detail="Invalid signature")
    if len(provided) != 32 or not hmac.compare_digest(expected, provided):
        raise HTTPException(status_code=401, detail="Invalid signature")
    for eid, exp in list(seen_event_ids.items()):
        if exp <= now:
            seen_event_ids.pop(eid, None)
    if x_mixgate_event_id in seen_event_ids:
        raise HTTPException(status_code=409, detail="Duplicate event delivery")
    seen_event_ids[x_mixgate_event_id] = now + 660
    payload = await request.json()
    return {"received": x_mixgate_event, "timestamp": payload.get("timestamp")}`;

const NODE_WEBHOOK_VERIFY = `import crypto from "node:crypto";
import express from "express";

const WEBHOOK_SECRET=<redacted>
const app = express();
const seenEventIds = new Map();

app.post("/mixgate/webhook", express.raw({ type: "application/json" }), (req, res) => {
  const event = String(req.header("X-MixGate-Event") || "");
  const eventId = String(req.header("X-MixGate-Event-ID") || "").trim();
  const timestampRaw = String(req.header("X-MixGate-Timestamp") || "").trim();
  const signature = String(req.header("X-MixGate-Signature-256") || "");
  const nowSec = Math.floor(Date.now() / 1000);
  const ts = Number.parseInt(timestampRaw, 10);
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > 300) {
    return res.status(401).json({ error: "invalid or stale timestamp" });
  }
  const tsBuf = Buffer.from(timestampRaw, "utf8");
  const idBuf = Buffer.from(eventId, "utf8");
  const canonical = Buffer.concat([
    Buffer.from(tsBuf.length + ":", "utf8"), tsBuf,
    Buffer.from(idBuf.length + ":", "utf8"), idBuf,
    Buffer.from(req.body.length + ":", "utf8"), req.body,
  ]);
  const expected = crypto.createHmac("sha256", WEBHOOK_SECRET).update(canonical).digest();
  let provided;
  try {
    provided = Buffer.from(signature.replace(/^sha256=/, ""), "hex");
  } catch {
    return res.status(401).json({ error: "invalid signature" });
  }
  if (provided.length !== 32 || !crypto.timingSafeEqual(expected, provided)) {
    return res.status(401).json({ error: "invalid signature" });
  }
  for (const [id, exp] of seenEventIds.entries()) {
    if (exp <= nowSec) seenEventIds.delete(id);
  }
  if (!eventId || seenEventIds.has(eventId)) {
    return res.status(409).json({ error: "duplicate event delivery" });
  }
  seenEventIds.set(eventId, nowSec + 660);
  const payload = JSON.parse(req.body.toString("utf8"));
  return res.json({ received: event, timestamp: payload.timestamp });
});`;

export function ApiDocsPage() {
  const { t } = useI18n();
  const [activeCategory, setActiveCategory] = useState<ApiCategory>('authentication');
  const [searchQuery, setSearchQuery] = useState('');
  const [expandedId, setExpandedId] = useState<string>('');
  const [snippetLang, setSnippetLang] = useState<SnippetLang>('curl');
  const [webhookLang, setWebhookLang] = useState<'python' | 'node'>('python');
  const [copiedId, setCopiedId] = useState('');

  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [authMode, setAuthMode] = useState<AuthMode>('session');
  const [bearerToken, setBearerToken] = useState('');
  const [authModeDraft, setAuthModeDraft] = useState<AuthMode>('session');
  const [bearerDraft, setBearerDraft] = useState('');

  const [paramDrafts, setParamDrafts] = useState<Record<string, Record<string, string>>>({});
  const [bodyDrafts, setBodyDrafts] = useState<Record<string, string>>({});
  const [runners, setRunners] = useState<Record<string, RunnerState>>({});

  const [schemasOpen, setSchemasOpen] = useState(false);
  const [expandedSchema, setExpandedSchema] = useState<string>('');
  const [webhooksOpen, setWebhooksOpen] = useState(false);

  const specQuery = useQuery({
    queryKey: ['openapi-spec'],
    queryFn: api.getOpenAPISpec,
  });

  const spec = specQuery.data;

  const endpoints = useMemo<EndpointEntry[]>(() => {
    if (!spec?.paths) return [];
    const list: EndpointEntry[] = [];
    const methods: MethodKey[] = ['get', 'post', 'put', 'patch', 'delete'];
    for (const [pathStr, ops] of Object.entries(spec.paths)) {
      for (const m of methods) {
        const op = ops[m];
        if (!op) continue;
        const tag = op.tags?.[0] || 'General';
        list.push({
          id: `${m}:${pathStr}`,
          tag,
          category: classifyCategory(pathStr, tag),
          method: m,
          path: pathStr,
          op,
        });
      }
    }
    return list;
  }, [spec]);

  const categoryCounts = useMemo(() => {
    const counts: Record<ApiCategory, number> = {
      authentication: 0,
      clients: 0,
      inbounds: 0,
      nodes: 0,
      tunnels: 0,
      hosts: 0,
      backup: 0,
      settings: 0,
      bot: 0,
    };
    for (const ep of endpoints) {
      counts[ep.category] += 1;
    }
    return counts;
  }, [endpoints]);

  const visibleEndpoints = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return endpoints.filter((ep) => {
      if (!q && ep.category !== activeCategory) return false;
      if (!q) return true;
      return (
        ep.path.toLowerCase().includes(q) ||
        ep.tag.toLowerCase().includes(q) ||
        ep.method.toLowerCase().includes(q) ||
        (ep.op.summary ?? '').toLowerCase().includes(q)
      );
    });
  }, [endpoints, activeCategory, searchQuery]);

  const categoryLabel = (cat: ApiCategory): string => {
    switch (cat) {
      case 'authentication':
        return t.apiDocs.tabAuthentication;
      case 'clients':
        return t.apiDocs.tabClients;
      case 'inbounds':
        return t.apiDocs.tabInbounds;
      case 'nodes':
        return t.apiDocs.tabNodes;
      case 'tunnels':
        return t.apiDocs.tabTunnels;
      case 'hosts':
        return t.apiDocs.tabHosts;
      case 'backup':
        return t.apiDocs.tabBackup;
      case 'settings':
        return t.apiDocs.tabSettings;
      case 'bot':
        return t.apiDocs.tabBot;
    }
  };

  const toggleExpandEndpoint = (ep: EndpointEntry) => {
    if (expandedId === ep.id) {
      setExpandedId('');
      return;
    }
    setExpandedId(ep.id);
    if (!paramDrafts[ep.id]) {
      const defaults: Record<string, string> = {};
      for (const p of ep.op.parameters ?? []) {
        if (p.in === 'path') {
          defaults[p.name] = p.name === 'id' ? '1' : 'sample';
        }
      }
      setParamDrafts((prev) => ({ ...prev, [ep.id]: defaults }));
    }
    if (bodyDrafts[ep.id] === undefined) {
      const reqSchema = ep.op.requestBody?.content?.['application/json']?.schema;
      const sampleStr = reqSchema ? JSON.stringify(buildSampleFromSchema(spec, reqSchema), null, 2) : '';
      setBodyDrafts((prev) => ({ ...prev, [ep.id]: sampleStr }));
    }
  };

  const handleCopy = async (id: string, text: string) => {
    const ok = await copyToClipboard(text);
    if (ok) {
      setCopiedId(id);
      window.setTimeout(() => setCopiedId(''), 1800);
    }
  };

  const handleDownloadSpec = () => {
    if (!spec) return;
    const blob = new Blob([JSON.stringify(spec, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'mixgate-openapi-3.1.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleRunLive = async (ep: EndpointEntry) => {
    if (runners[ep.id]?.pending) return;
    const params = ep.op.parameters ?? [];
    const missingRequired = params.filter(
      (param) => param.required && !(paramDrafts[ep.id]?.[param.name] ?? '').trim(),
    );
    if (missingRequired.length > 0) {
      setRunners((prev) => ({
        ...prev,
        [ep.id]: {
          pending: false,
          status: 0,
          latencyMs: 0,
          body: t.requiredField.replace('{field}', missingRequired.map((param) => param.name).join(', ')),
        },
      }));
      return;
    }
    const draftBody = bodyDrafts[ep.id] ?? '';
    if (draftBody.trim()) {
      try {
        JSON.parse(draftBody);
      } catch {
        setRunners((prev) => ({
          ...prev,
          [ep.id]: { pending: false, status: 0, latencyMs: 0, body: t.invalidJson },
        }));
        return;
      }
    }
    const currentParams = paramDrafts[ep.id] ?? {};
    const targetPath = buildResolvedPath(ep.path, params, currentParams);
    const method = ep.method.toUpperCase();
    const hasBody = method === 'POST' || method === 'PUT' || method === 'PATCH';
    const bodyText = bodyDrafts[ep.id] ?? '';
    const botApi = isBotApiPath(ep.path);
    const fetchUrl = botApi ? targetPath : `${getBasePath()}${targetPath}`;

    const headers = new Headers();
    const trimmedToken = bearerToken.trim();
    if (botApi) {
      if (trimmedToken) {
        if (trimmedToken.startsWith('mgapi_')) {
          headers.set('X-API-Key', trimmedToken);
        } else {
          headers.set('Authorization', `Bearer ${trimmedToken}`);
        }
      }
    } else if (authMode === 'bearer' && trimmedToken) {
      headers.set('Authorization', `Bearer ${trimmedToken}`);
    } else if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
      const csrf = readCsrfCookie();
      if (csrf) {
        headers.set('X-CSRF-Token', csrf);
      }
    }
    if (hasBody && bodyText.trim()) {
      headers.set('Content-Type', 'application/json');
    }

    setRunners((prev) => ({
      ...prev,
      [ep.id]: { pending: true, status: 0, latencyMs: 0, body: '' },
    }));
    const started = performance.now();
    try {
      const resp = await fetch(fetchUrl, {
        method,
        headers,
        credentials: authMode === 'bearer' && trimmedToken ? 'same-origin' : 'include',
        body: hasBody && bodyText.trim() ? bodyText : undefined,
      });
      const elapsed = Math.round(performance.now() - started);
      const rawText = await resp.text();
      let pretty = rawText;
      try {
        pretty = JSON.stringify(JSON.parse(rawText), null, 2);
      } catch {
      }
      setRunners((prev) => ({
        ...prev,
        [ep.id]: { pending: false, status: resp.status, latencyMs: elapsed, body: pretty },
      }));
    } catch (err) {
      const elapsed = Math.round(performance.now() - started);
      setRunners((prev) => ({
        ...prev,
        [ep.id]: {
          pending: false,
          status: 0,
          latencyMs: elapsed,
          body: localizedErrorMessage(err, t.operationFailed),
        },
      }));
    }
  };

  const origin =
    typeof window !== 'undefined' ? window.location.origin : 'https://panel.example.com';

  const schemaEntries = useMemo(
    () => Object.entries(spec?.components?.schemas ?? {}).sort(([a], [b]) => a.localeCompare(b)),
    [spec],
  );

  const webhookEventNames = useMemo(() => Object.keys(spec?.webhooks ?? {}), [spec]);

  const webhookSamplePayload = useMemo(() => {
    const whSchema = spec?.components?.schemas?.WebhookPayload;
    if (!whSchema) return '{}';
    return JSON.stringify(buildSampleFromSchema(spec, whSchema), null, 2);
  }, [spec]);

  const isBearerActive = authMode === 'bearer' && bearerToken.trim().length > 0;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <h1 className="text-xl font-semibold tracking-tight text-ink">{t.apiDocs.title}</h1>
          <Badge tone="blue">OpenAPI {spec?.openapi ?? '3.1.0'}</Badge>
          <Badge tone="neutral" className="font-mono">
            {endpoints.length} {t.apiDocs.endpointsCount}
          </Badge>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            variant={isBearerActive ? 'primary' : 'secondary'}
            onClick={() => {
              setAuthModeDraft(authMode);
              setBearerDraft(bearerToken);
              setAuthModalOpen(true);
            }}
          >
            <AuthorizeShieldIcon size={15} />
            {isBearerActive ? t.apiDocs.authorizedBadge : t.apiDocs.authorizeBtn}
          </Button>
          <Button size="sm" variant="secondary" onClick={handleDownloadSpec} disabled={!spec}>
            <DownloadSimple size={14} />
            {t.apiDocs.downloadSpec}
          </Button>
        </div>
      </div>

      <Card className="p-3.5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1">
            {CATEGORY_ORDER.map((cat) => {
              const active = !searchQuery.trim() && activeCategory === cat;
              return (
                <button
                  key={cat}
                  type="button"
                  onClick={() => {
                    setSearchQuery('');
                    setActiveCategory(cat);
                  }}
                  className={cn(
                    'inline-flex items-center gap-1.5 rounded-[6px] border px-2.5 py-1.5 text-xs font-medium transition-colors',
                    active
                      ? 'border-accent bg-accent/12 text-ink'
                      : 'border-transparent text-inkSecondary hover:bg-subtle hover:text-ink',
                  )}
                >
                  <span>{categoryLabel(cat)}</span>
                  <span dir="ltr" className="font-mono text-[10px] text-inkMuted">
                    {categoryCounts[cat]}
                  </span>
                </button>
              );
            })}
          </div>
          <div className="relative w-full sm:w-60">
            <MagnifyingGlass size={14} className="pointer-events-none absolute start-2.5 top-1/2 -translate-y-1/2 text-inkMuted" />
            <Input
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder={t.apiDocs.filterRoutes}
              className="h-8 ps-8 text-xs"
            />
          </div>
        </div>
      </Card>

      <div className="space-y-2">
        {visibleEndpoints.map((ep) => {
          const isOpen = expandedId === ep.id;
          const isBot = isBotApiPath(ep.path);
          const hasBody = ep.method === 'post' || ep.method === 'put' || ep.method === 'patch';
          const params = ep.op.parameters ?? [];
          const reqSchema = ep.op.requestBody?.content?.['application/json']?.schema;
          const reqRows = isOpen ? flattenSchemaRows(spec, reqSchema) : [];
          const okEntry = ep.op.responses?.['200'] ?? ep.op.responses?.['201'];
          const respSchema = okEntry?.content?.['application/json']?.schema;
          const exampleResp = isOpen && respSchema ? JSON.stringify(buildSampleFromSchema(spec, respSchema), null, 2) : '{}';
          const currentParams = paramDrafts[ep.id] ?? {};
          const currentBody = bodyDrafts[ep.id] ?? '';
          const resolvedPath = buildResolvedPath(ep.path, params, currentParams);
          const fullUrl = `${origin}${isBot ? resolvedPath : `${getBasePath()}${resolvedPath}`}`;
          const snippet = isOpen
            ? generateCodeSnippet(snippetLang, ep.method, fullUrl, authMode, bearerToken, currentBody, hasBody, isBot)
            : '';
          const runner = runners[ep.id];

          return (
            <div key={ep.id} className="mg-sharp overflow-hidden bg-surface">
              <button
                type="button"
                onClick={() => toggleExpandEndpoint(ep)}
                className="flex w-full flex-wrap items-center justify-between gap-2 px-4 py-3 text-start transition-colors hover:bg-subtle/60"
              >
                <div className="flex min-w-0 flex-wrap items-center gap-2.5">
                  <span
                    dir="ltr"
                    className={cn(
                      'inline-flex w-16 shrink-0 justify-center rounded-[4px] border px-2 py-0.5 font-mono text-[10px] font-bold uppercase',
                      METHOD_STYLES[ep.method],
                    )}
                  >
                    {ep.method}
                  </span>
                  <code dir="ltr" className="font-mono text-xs font-semibold text-ink">
                    {ep.path}
                  </code>
                  {ep.op.summary && (
                    <span className="text-xs text-inkMuted">{ep.op.summary}</span>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  <Badge tone={isBot ? 'indigo' : 'blue'}>
                    {isBot ? 'X-API-Key' : authMode === 'bearer' && bearerToken.trim() ? 'Bearer' : 'Session'}
                  </Badge>
                  {ep.op['x-scope'] && (
                    <Badge tone="emerald">
                      <ShieldCheck size={11} />
                      <span dir="ltr" className="font-mono">{ep.op['x-scope']}</span>
                    </Badge>
                  )}
                  {isOpen ? <CaretUp size={14} className="text-inkMuted" /> : <CaretDown size={14} className="text-inkMuted" />}
                </div>
              </button>

              {isOpen && (
                <div className="space-y-4 border-t border-hairline bg-panel/40 p-4">
                  {ep.op.description && (
                    <p className="text-xs text-inkSecondary">{ep.op.description}</p>
                  )}

                  <div className="grid gap-4 xl:grid-cols-2">
                    <div className="space-y-3">
                      <div>
                        <h3 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-inkMuted">
                          {t.apiDocs.parameters}
                        </h3>
                        {params.length === 0 ? (
                          <p className="text-xs text-inkMuted">{t.apiDocs.noParams}</p>
                        ) : (
                          <div className="mg-sharp space-y-2 p-3">
                            {params.map((p) => (
                              <div key={`${p.in}-${p.name}`} className="grid grid-cols-12 items-center gap-2 text-xs">
                                <div className="col-span-5 min-w-0">
                                  <div className="flex items-center gap-1.5">
                                    <span dir="ltr" className="truncate font-mono font-semibold text-ink">{p.name}</span>
                                    {p.required && <Badge tone="amber">*</Badge>}
                                  </div>
                                  <div dir="ltr" className="font-mono text-[10px] text-inkMuted">
                                    {p.in} · {String(p.schema?.type ?? 'string')}
                                  </div>
                                </div>
                                <div className="col-span-7">
                                  <Input
                                    dir="ltr"
                                    value={currentParams[p.name] ?? ''}
                                    onChange={(e) =>
                                      setParamDrafts((prev) => ({
                                        ...prev,
                                        [ep.id]: { ...(prev[ep.id] ?? {}), [p.name]: e.target.value },
                                      }))
                                    }
                                    placeholder={p.description || p.name}
                                    className="h-8 font-mono text-xs"
                                  />
                                </div>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>

                      {reqRows.length > 0 && (
                        <div>
                          <h3 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-inkMuted">
                            {t.apiDocs.requestBody}
                          </h3>
                          <div className="mg-sharp overflow-x-auto">
                            <table className="w-full text-start text-xs">
                              <thead className="border-b border-hairline bg-subtle text-[10px] uppercase text-inkMuted">
                                <tr>
                                  <th className="px-3 py-1.5 text-start">{t.apiDocs.paramName}</th>
                                  <th className="px-3 py-1.5 text-start">{t.apiDocs.paramType}</th>
                                  <th className="px-3 py-1.5 text-start">{t.apiDocs.paramRequired}</th>
                                </tr>
                              </thead>
                              <tbody className="divide-y divide-hairline">
                                {reqRows.map((row) => (
                                  <tr key={row.name}>
                                    <td dir="ltr" className="px-3 py-1.5 font-mono font-medium text-ink">{row.name}</td>
                                    <td dir="ltr" className="px-3 py-1.5 font-mono text-inkSecondary">{row.type}</td>
                                    <td className="px-3 py-1.5">
                                      {row.required ? <Badge tone="amber">{t.apiDocs.paramRequired}</Badge> : <span className="text-inkMuted">-</span>}
                                    </td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        </div>
                      )}

                      {hasBody && (
                        <div>
                          <label className="mb-1.5 block text-[11px] font-semibold uppercase tracking-wider text-inkMuted">
                            {t.apiDocs.requestBodyInput}
                          </label>
                          <textarea
                            dir="ltr"
                            rows={6}
                            value={currentBody}
                            onChange={(e) =>
                              setBodyDrafts((prev) => ({ ...prev, [ep.id]: e.target.value }))
                            }
                            className="mg-sharp w-full bg-subtle p-2.5 font-mono text-[11px] text-ink focus:border-accent focus:outline-none"
                          />
                        </div>
                      )}

                      <div className="flex items-center justify-between gap-2">
                        <code dir="ltr" className="truncate font-mono text-[11px] text-inkMuted">
                          {resolvedPath}
                        </code>
                        <Button
                          size="sm"
                          disabled={runner?.pending}
                          onClick={() => handleRunLive(ep)}
                        >
                          <Play size={13} />
                          {runner?.pending ? t.apiDocs.sending : t.apiDocs.sendRequest}
                        </Button>
                      </div>

                      {runner && !runner.pending && (
                        <div className="space-y-1.5">
                          <div className="flex items-center gap-2 text-xs">
                            <Badge tone={runner.status >= 200 && runner.status < 300 ? 'emerald' : 'rose'}>
                              {t.apiDocs.responseStatus}: {runner.status || 'ERR'}
                            </Badge>
                            <span dir="ltr" className="font-mono text-[11px] text-inkMuted">
                              {t.apiDocs.latency}: {runner.latencyMs}ms
                            </span>
                          </div>
                          <pre
                            dir="ltr"
                            className="mg-sharp max-h-56 overflow-auto bg-subtle p-3 font-mono text-[11px] text-inkSecondary"
                          >
                            {runner.body || '{}'}
                          </pre>
                        </div>
                      )}
                    </div>

                    <div className="space-y-3">
                      <div>
                        <div className="mb-1.5 flex items-center justify-between gap-2">
                          <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-inkMuted">
                            <Code size={13} />
                            {t.apiDocs.codeExamples}
                          </span>
                          <div className="flex items-center gap-1.5">
                            <SegmentedControl<SnippetLang>
                              value={snippetLang}
                              onChange={setSnippetLang}
                              options={[
                                { value: 'curl', label: 'cURL' },
                                { value: 'python', label: 'Python' },
                                { value: 'node', label: 'Node' },
                                { value: 'go', label: 'Go' },
                              ]}
                            />
                            <Button
                              size="sm"
                              variant="ghost"
                              className="h-7 w-7 p-0"
                              onClick={() => handleCopy(`snip-${ep.id}`, snippet)}
                            >
                              {copiedId === `snip-${ep.id}` ? <Check size={13} /> : <Copy size={13} />}
                            </Button>
                          </div>
                        </div>
                        <pre
                          dir="ltr"
                          className="mg-sharp max-h-52 overflow-auto bg-subtle p-3 font-mono text-[11px] leading-relaxed text-inkSecondary"
                        >
                          {snippet}
                        </pre>
                      </div>

                      <div>
                        <div className="mb-1.5 flex items-center justify-between">
                          <span className="text-[11px] font-semibold uppercase tracking-wider text-inkMuted">
                            {t.apiDocs.exampleResponse}
                          </span>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 w-7 p-0"
                            onClick={() => handleCopy(`resp-${ep.id}`, exampleResp)}
                          >
                            {copiedId === `resp-${ep.id}` ? <Check size={13} /> : <Copy size={13} />}
                          </Button>
                        </div>
                        <pre
                          dir="ltr"
                          className="mg-sharp max-h-52 overflow-auto bg-subtle p-3 font-mono text-[11px] leading-relaxed text-inkSecondary"
                        >
                          {exampleResp}
                        </pre>
                      </div>
                    </div>
                  </div>
                </div>
              )}
            </div>
          );
        })}

        {visibleEndpoints.length === 0 && (
          <Card className="space-y-3 p-8 text-center text-xs text-inkMuted">
            <p>
              {specQuery.isLoading
                ? t.loading
                : specQuery.isError
                  ? t.loadFailed
                  : t.apiDocs.noRoutesInCategory}
            </p>
            {specQuery.isError && (
              <Button size="sm" variant="secondary" onClick={() => void specQuery.refetch()}>
                {t.refresh}
              </Button>
            )}
          </Card>
        )}
      </div>

      <div className="mg-sharp overflow-hidden bg-surface">
        <button
          type="button"
          onClick={() => setWebhooksOpen((v) => !v)}
          className="flex w-full items-center justify-between gap-2 px-4 py-3 text-start transition-colors hover:bg-subtle/60"
        >
          <span className="inline-flex items-center gap-2 text-sm font-semibold text-ink">
            <WebhooksLogo size={16} className="text-accent" />
            {t.apiDocs.webhooksTab}
            <Badge tone="neutral" className="font-mono">{webhookEventNames.length}</Badge>
          </span>
          {webhooksOpen ? <CaretUp size={15} className="text-inkMuted" /> : <CaretDown size={15} className="text-inkMuted" />}
        </button>
        {webhooksOpen && (
          <div className="space-y-4 border-t border-hairline p-4">
            <div>
              <h3 className="text-xs font-semibold text-ink">{t.apiDocs.webhookGuideTitle}</h3>
              <p className="mt-1 text-xs text-inkSecondary">{t.apiDocs.webhookGuideDesc}</p>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <SegmentedControl<'python' | 'node'>
                value={webhookLang}
                onChange={setWebhookLang}
                options={[
                  { value: 'python', label: 'Python (FastAPI)' },
                  { value: 'node', label: 'Node.js (Express)' },
                ]}
              />
              <Button
                size="sm"
                variant="secondary"
                onClick={() =>
                  handleCopy('wh-code', webhookLang === 'python' ? PYTHON_WEBHOOK_VERIFY : NODE_WEBHOOK_VERIFY)
                }
              >
                {copiedId === 'wh-code' ? <Check size={13} /> : <Copy size={13} />}
                {copiedId === 'wh-code' ? t.copied : t.copy}
              </Button>
            </div>
            <pre
              dir="ltr"
              className="mg-sharp max-h-60 overflow-auto bg-subtle p-3 font-mono text-[11px] leading-relaxed text-inkSecondary"
            >
              {webhookLang === 'python' ? PYTHON_WEBHOOK_VERIFY : NODE_WEBHOOK_VERIFY}
            </pre>
            {webhookEventNames.length > 0 && (
              <div className="space-y-2">
                <div className="text-xs font-semibold text-ink">{t.apiDocs.webhookEventsTitle}</div>
                <div className="flex flex-wrap gap-1.5">
                  {webhookEventNames.map((ev) => (
                    <Badge key={ev} tone="neutral" className="font-mono">{ev}</Badge>
                  ))}
                </div>
                <pre
                  dir="ltr"
                  className="mg-sharp max-h-48 overflow-auto bg-subtle p-3 font-mono text-[11px] text-inkSecondary"
                >
                  {webhookSamplePayload}
                </pre>
              </div>
            )}
          </div>
        )}
      </div>

      <div className="mg-sharp overflow-hidden bg-surface">
        <button
          type="button"
          onClick={() => setSchemasOpen((v) => !v)}
          className="flex w-full items-center justify-between gap-2 px-4 py-3 text-start transition-colors hover:bg-subtle/60"
        >
          <span className="inline-flex items-center gap-2 text-sm font-semibold text-ink">
            <SchemaWidgetsIcon size={16} className="text-accent" />
            {t.apiDocs.schemasTitle}
            <Badge tone="neutral" className="font-mono">{schemaEntries.length}</Badge>
          </span>
          {schemasOpen ? <CaretUp size={15} className="text-inkMuted" /> : <CaretDown size={15} className="text-inkMuted" />}
        </button>

        {schemasOpen && (
          <div className="space-y-2 border-t border-hairline p-4">
            <p className="text-xs text-inkMuted">{t.apiDocs.schemasSubtitle}</p>
            {schemaEntries.length === 0 ? (
              <div className="py-6 text-center text-xs text-inkMuted">{t.apiDocs.noSchemas}</div>
            ) : (
              <div className="space-y-2">
                {schemaEntries.map(([name, schemaObj]) => {
                  const open = expandedSchema === name;
                  const rows = open ? flattenSchemaRows(spec, schemaObj) : [];
                  return (
                    <div key={name} className="mg-sharp overflow-hidden bg-panel/40">
                      <button
                        type="button"
                        onClick={() => setExpandedSchema(open ? '' : name)}
                        className="flex w-full items-center justify-between px-3.5 py-2 text-start text-xs hover:bg-subtle/60"
                      >
                        <span dir="ltr" className="font-mono font-semibold text-ink">{name}</span>
                        {open ? <CaretUp size={13} className="text-inkMuted" /> : <CaretDown size={13} className="text-inkMuted" />}
                      </button>
                      {open && (
                        <div className="grid gap-3 border-t border-hairline p-3 lg:grid-cols-2">
                          <div className="mg-sharp overflow-x-auto">
                            <table className="w-full text-start text-xs">
                              <thead className="border-b border-hairline bg-subtle text-[10px] uppercase text-inkMuted">
                                <tr>
                                  <th className="px-3 py-1.5 text-start">{t.apiDocs.paramName}</th>
                                  <th className="px-3 py-1.5 text-start">{t.apiDocs.paramType}</th>
                                  <th className="px-3 py-1.5 text-start">{t.apiDocs.paramRequired}</th>
                                </tr>
                              </thead>
                              <tbody className="divide-y divide-hairline">
                                {rows.map((r) => (
                                  <tr key={r.name}>
                                    <td dir="ltr" className="px-3 py-1.5 font-mono text-ink">{r.name}</td>
                                    <td dir="ltr" className="px-3 py-1.5 font-mono text-inkSecondary">{r.type}</td>
                                    <td className="px-3 py-1.5">
                                      {r.required ? <Badge tone="amber">*</Badge> : <span className="text-inkMuted">-</span>}
                                    </td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                          <pre
                            dir="ltr"
                            className="mg-sharp max-h-52 overflow-auto bg-subtle p-3 font-mono text-[11px] text-inkSecondary"
                          >
                            {JSON.stringify(buildSampleFromSchema(spec, schemaObj), null, 2)}
                          </pre>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}
      </div>

      <Modal
        open={authModalOpen}
        title={t.apiDocs.authorizeModalTitle}
        onClose={() => setAuthModalOpen(false)}
      >
        <div className="space-y-4">
          <SegmentedControl<AuthMode>
            value={authModeDraft}
            onChange={setAuthModeDraft}
            options={[
              { value: 'session', label: t.apiDocs.authModeSession },
              { value: 'bearer', label: t.apiDocs.authModeBearer },
            ]}
          />

          {authModeDraft === 'bearer' && (
            <div>
              <label className="mb-1.5 block text-xs font-medium text-inkSecondary">
                {t.apiDocs.bearerTokenInput}
              </label>
              <div className="relative">
                <Key size={15} className="pointer-events-none absolute start-3 top-2.5 text-inkMuted" />
                <Input
                  type="password"
                  dir="ltr"
                  value={bearerDraft}
                  onChange={(e) => setBearerDraft(e.target.value)}
                  placeholder="mgapi_... / eyJhbGciOi..."
                  className="ps-9 font-mono text-xs"
                />
              </div>
              <p className="mt-1.5 text-[11px] text-inkMuted">{t.apiDocs.bearerTokenHint}</p>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-end gap-2">
            {bearerToken && (
              <Button
                size="sm"
                variant="ghost"
                onClick={() => {
                  setBearerToken('');
                  setBearerDraft('');
                  setAuthMode('session');
                  setAuthModeDraft('session');
                  setAuthModalOpen(false);
                }}
              >
                {t.apiDocs.clearAuth}
              </Button>
            )}
            <Button size="sm" variant="secondary" onClick={() => setAuthModalOpen(false)}>
              {t.cancel}
            </Button>
            <Button
              size="sm"
              onClick={() => {
                setAuthMode(authModeDraft);
                setBearerToken(bearerDraft.trim());
                setAuthModalOpen(false);
              }}
            >
              <AuthorizeShieldIcon size={14} />
              {t.apiDocs.applyAuth}
            </Button>
          </div>
        </div>
      </Modal>
    </div>
  );
}
