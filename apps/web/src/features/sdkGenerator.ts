import type { APIModel, Endpoint, SchemaDefinition } from '@harflow/shared-types';

export interface GeneratedSdkFile {
  path: string;
  content: string;
}

function toSnakeCase(raw: string): string {
  const cleaned = raw
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[^a-zA-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toLowerCase();
  return cleaned || 'item';
}

function toCamelCase(raw: string): string {
  const parts = toSnakeCase(raw).split('_').filter(Boolean);
  if (parts.length === 0) return 'item';
  return (
    (parts[0] ?? 'item') +
    parts
      .slice(1)
      .map((p) => p.charAt(0).toUpperCase() + p.slice(1))
      .join('')
  );
}

function toPascalCase(raw: string): string {
  const parts = toSnakeCase(raw).split('_').filter(Boolean);
  if (parts.length === 0) return 'Model';
  return parts.map((p) => p.charAt(0).toUpperCase() + p.slice(1)).join('');
}

function deriveMethodBase(ep: Endpoint): string {
  if (ep.operationId) {
    return toSnakeCase(ep.operationId);
  }
  const segs = ep.pathTemplate
    .split('/')
    .filter(Boolean)
    .map((s) => {
      const inner = s.replace(/^\{|\}$/g, '');
      return s.startsWith('{') && s.endsWith('}') ? `by_${toSnakeCase(inner)}` : toSnakeCase(inner);
    });
  return `${ep.method.toLowerCase()}_${segs.join('_') || 'root'}`;
}

function defaultBaseUrl(model: APIModel): string {
  const host = model.endpoints.find((e) => e.host.trim().length > 0)?.host;
  return host ? `https://${host}` : 'https://api.example.test';
}

function pyType(inferred: string): string {
  switch (inferred) {
    case 'integer':
      return 'int';
    case 'number':
      return 'float';
    case 'boolean':
      return 'bool';
    case 'string':
    case 'uuid':
    case 'datetime':
    case 'email':
    case 'uri':
      return 'str';
    case 'object':
      return 'dict[str, Any]';
    case 'array':
      return 'list[Any]';
    default:
      return 'Any';
  }
}

function tsType(inferred: string): string {
  switch (inferred) {
    case 'integer':
    case 'number':
      return 'number';
    case 'boolean':
      return 'boolean';
    case 'string':
    case 'uuid':
    case 'datetime':
    case 'email':
    case 'uri':
      return 'string';
    case 'object':
      return 'Record<string, unknown>';
    case 'array':
      return 'unknown[]';
    default:
      return 'unknown';
  }
}

function renderPythonModels(schemas: SchemaDefinition[]): string {
  const lines = [
    'from __future__ import annotations',
    '',
    'from typing import Any',
    'from pydantic import BaseModel, ConfigDict',
    '',
  ];
  if (schemas.length === 0) {
    lines.push('class EmptyModel(BaseModel):', '    model_config = ConfigDict(extra="allow")', '');
    return lines.join('\n');
  }
  for (const schema of schemas) {
    const cls = toPascalCase(schema.name);
    lines.push(`class ${cls}(BaseModel):`);
    lines.push('    model_config = ConfigDict(populate_by_name=True, extra="allow")');
    for (const f of schema.fields) {
      const attr = toSnakeCase(f.name);
      const opt = !f.required || f.nullable;
      const t = pyType(f.inferredType) + (opt ? ' | None = None' : '');
      lines.push(`    ${attr}: ${t}`);
    }
    lines.push('');
  }
  return lines.join('\n');
}

function renderTsModels(schemas: SchemaDefinition[]): string {
  if (schemas.length === 0) {
    return 'export type JsonRecord = Record<string, unknown>;\n';
  }
  return (
    schemas
      .map((schema) => {
        const name = toPascalCase(schema.name);
        const body = schema.fields
          .map((f) => {
            const opt = f.required ? '' : '?';
            const nullSuffix = f.nullable ? ' | null' : '';
            return `  ${JSON.stringify(f.name)}${opt}: ${tsType(f.inferredType)}${nullSuffix};`;
          })
          .join('\n');
        return `export interface ${name} {\n${body}\n}\n`;
      })
      .join('\n')
  );
}

export function generateClientSdkFiles(
  model: APIModel,
  target: 'python_httpx' | 'typescript_fetch',
): GeneratedSdkFile[] {
  const baseUrl = defaultBaseUrl(model);

  if (target === 'python_httpx') {
    const methods = model.endpoints
      .map((ep) => {
        const name = deriveMethodBase(ep);
        return [
          `    async def ${name}(self) -> Any:`,
          `        """${ep.method} ${ep.pathTemplate}"""`,
          `        resp = await self._request("${ep.method}", "${ep.pathTemplate}")`,
          `        return resp.json() if resp.content else None`,
        ].join('\n');
      })
      .join('\n\n');

    return [
      {
        path: 'README.md',
        content: `# ${model.metadata.projectName} — Python Async SDK\n\nGenerated locally by HARFlow (\`httpx\` + Pydantic v2).\nCredentials are injected at runtime via \`AuthProvider\` — zero embedded secrets.\n\nBase URL: \`${baseUrl}\`\nEndpoints: ${model.endpoints.length}\n`,
      },
      {
        path: 'harflow_sdk/auth.py',
        content: [
          'from __future__ import annotations',
          'from typing import Protocol',
          '',
          'class AuthProvider(Protocol):',
          '    async def get_headers(self) -> dict[str, str]: ...',
          '',
          'class BearerAuth:',
          '    def __init__(self, token: str) -> None:',
          '        self._token = token',
          '    async def get_headers(self) -> dict[str, str]:',
          '        return {"Authorization": f"Bearer {self._token}"}',
          '',
        ].join('\n'),
      },
      {
        path: 'harflow_sdk/models.py',
        content: renderPythonModels(model.schemas),
      },
      {
        path: 'harflow_sdk/client.py',
        content: [
          'from __future__ import annotations',
          'from typing import Any',
          'import httpx',
          'from .auth import AuthProvider',
          '',
          'class HarflowClient:',
          `    def __init__(self, base_url: str = "${baseUrl}", auth: AuthProvider | None = None, timeout: float = 30.0) -> None:`,
          '        self._auth = auth',
          '        self._client = httpx.AsyncClient(base_url=base_url.rstrip("/"), timeout=timeout, verify=True)',
          '',
          '    async def _request(self, method: str, path: str) -> httpx.Response:',
          '        headers = await self._auth.get_headers() if self._auth else {}',
          '        resp = await self._client.request(method, path, headers=headers)',
          '        resp.raise_for_status()',
          '        return resp',
          '',
          methods,
          '',
        ].join('\n'),
      },
    ];
  }

  const tsMethods = model.endpoints
    .map((ep) => {
      const name = toCamelCase(deriveMethodBase(ep));
      return [
        `  async ${name}(signal?: AbortSignal): Promise<unknown> {`,
        `    return this.request('${ep.method}', '${ep.pathTemplate}', signal);`,
        '  }',
      ].join('\n');
    })
    .join('\n\n');

  return [
    {
      path: 'README.md',
      content: `# ${model.metadata.projectName} — TypeScript Fetch SDK\n\nGenerated locally by HARFlow using native \`fetch\` and \`AbortSignal\`.\nCredentials are injected at runtime via \`AuthProvider\` — zero embedded secrets.\n\nBase URL: \`${baseUrl}\`\nEndpoints: ${model.endpoints.length}\n`,
    },
    {
      path: 'src/auth.ts',
      content: [
        'export interface AuthProvider {',
        '  getHeaders(): Promise<Record<string, string>>;',
        '}',
        '',
        'export class BearerAuth implements AuthProvider {',
        '  constructor(private readonly token: string) {}',
        '  async getHeaders(): Promise<Record<string, string>> {',
        '    return { Authorization: `Bearer ${this.token}` };',
        '  }',
        '}',
        '',
      ].join('\n'),
    },
    {
      path: 'src/models.ts',
      content: renderTsModels(model.schemas),
    },
    {
      path: 'src/client.ts',
      content: [
        "import type { AuthProvider } from './auth.js';",
        '',
        'export interface HarflowClientOptions {',
        '  baseUrl: string;',
        '  auth?: AuthProvider;',
        '  timeoutMs?: number;',
        '}',
        '',
        'export class HarflowClient {',
        '  private readonly baseUrl: string;',
        '  private readonly auth?: AuthProvider;',
        '',
        '  constructor(options: HarflowClientOptions) {',
        "    this.baseUrl = options.baseUrl.replace(/\\/+$/, '');",
        '    this.auth = options.auth;',
        '  }',
        '',
        '  async request(method: string, path: string, signal?: AbortSignal): Promise<unknown> {',
        '    const headers = this.auth ? await this.auth.getHeaders() : {};',
        '    const res = await fetch(`${this.baseUrl}${path}`, { method, headers, signal });',
        '    if (!res.ok) throw new Error(`HTTP ${res.status}`);',
        '    return res.status === 204 ? undefined : res.json();',
        '  }',
        '',
        tsMethods,
        '}',
        '',
      ].join('\n'),
    },
  ];
}

export function renderClientOpenApiYaml(openApiJson: string): string {
  const parsed = JSON.parse(openApiJson) as unknown;
  return `${toYaml(parsed, 0)}\n`;
}

function toYaml(value: unknown, indent: number): string {
  const pad = ' '.repeat(indent);
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'boolean' || typeof value === 'number') return String(value);
  if (typeof value === 'string') {
    if (/^[a-zA-Z0-9._/-]+$/.test(value) && !['true', 'false', 'null'].includes(value)) {
      return value;
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    if (value.length === 0) return '[]';
    return value
      .map((item) => {
        if (typeof item === 'object' && item !== null) {
          return `${pad}-\n${toYaml(item, indent + 2)}`;
        }
        return `${pad}- ${toYaml(item, indent + 2)}`;
      })
      .join('\n');
  }
  const entries = Object.entries(value as Record<string, unknown>);
  if (entries.length === 0) return '{}';
  return entries
    .map(([k, v]) => {
      const key = /^[a-zA-Z_$][a-zA-Z0-9_$-]*$/.test(k) ? k : JSON.stringify(k);
      if (typeof v === 'object' && v !== null && Object.keys(v).length > 0) {
        return `${pad}${key}:\n${toYaml(v, indent + 2)}`;
      }
      return `${pad}${key}: ${toYaml(v, indent + 2)}`;
    })
    .join('\n');
}

export function renderClientHtmlReport(model: APIModel): string {
  const esc = (s: string) =>
    s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const rows = model.endpoints
    .map(
      (ep) =>
        `<tr><td><code>${esc(ep.method)}</code></td><td><code>${esc(ep.pathTemplate)}</code></td><td>${esc(ep.host)}</td></tr>`,
    )
    .join('\n');
  return [
    '<!doctype html>',
    '<html lang="en"><head><meta charset="utf-8" />',
    `<title>HARFlow Report — ${esc(model.metadata.projectName)}</title></head>`,
    '<body>',
    `<h1>${esc(model.metadata.projectName)}</h1>`,
    `<p>Endpoints: ${model.endpoints.length} · Dependencies: ${model.dependencies.length} · Auth Flows: ${model.authFlows.length}</p>`,
    `<table><thead><tr><th>Method</th><th>Path</th><th>Host</th></tr></thead><tbody>${rows}</tbody></table>`,
    '</body></html>',
  ].join('\n');
}
