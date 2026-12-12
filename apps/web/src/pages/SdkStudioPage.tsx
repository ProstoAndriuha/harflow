import { useEffect, useState } from 'react';
import { Button, Card } from '@harflow/ui';
import { useI18n } from '../i18n/index.js';

type SdkTarget = 'python_httpx' | 'typescript_fetch';
type ExportFormat =
  | 'openapi_json'
  | 'openapi_yaml'
  | 'markdown_report'
  | 'html_report'
  | 'graph_json'
  | 'graph_svg';

interface SdkStudioPageProps {
  endpointCount: number;
  schemaCount: number;
  onPreviewSdk: (target: SdkTarget) => Promise<{ files: Array<{ path: string; content: string }> }>;
  onExportArtifact: (format: ExportFormat) => Promise<{ filename: string; content: string }>;
}

export function SdkStudioPage({
  endpointCount,
  schemaCount,
  onPreviewSdk,
  onExportArtifact,
}: SdkStudioPageProps) {
  const { t } = useI18n();
  const [target, setTarget] = useState<SdkTarget>('python_httpx');
  const [files, setFiles] = useState<Array<{ path: string; content: string }>>([]);
  const [selectedPath, setSelectedPath] = useState<string | null>(null);
  const [exportPreview, setExportPreview] = useState<{ filename: string; content: string } | null>(
    null,
  );
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    void onPreviewSdk(target).then((res) => {
      if (!active) return;
      setFiles(res.files);
      setSelectedPath((prev) =>
        res.files.some((f) => f.path === prev) ? prev : (res.files[0]?.path ?? null),
      );
    });
    return () => {
      active = false;
    };
  }, [target, onPreviewSdk, endpointCount, schemaCount]);

  const activeFile = files.find((f) => f.path === selectedPath) ?? files[0] ?? null;

  const handleExport = async (format: ExportFormat) => {
    const artifact = await onExportArtifact(format);
    setExportPreview(artifact);
    setStatusMessage(`${t.sdk.exportedPrefix}: ${artifact.filename}`);
  };

  return (
    <section aria-label={t.sdk.title} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      <Card title={t.sdk.title}>
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: '0.75rem',
          }}
        >
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            <Button
              variant={target === 'python_httpx' ? 'primary' : 'secondary'}
              onClick={() => setTarget('python_httpx')}
            >
              {t.sdk.pythonTarget}
            </Button>
            <Button
              variant={target === 'typescript_fetch' ? 'primary' : 'secondary'}
              onClick={() => setTarget('typescript_fetch')}
            >
              {t.sdk.typescriptTarget}
            </Button>
          </div>
          <span className="hf-pill" data-testid="sdk-secret-gate-badge">
            {t.sdk.secretGateBadge} · {endpointCount} EP · {schemaCount} {t.sdk.schemasLabel}
          </span>
        </div>

        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'minmax(200px, 260px) 1fr',
            gap: '1rem',
            marginTop: '1rem',
          }}
        >
          <div
            role="listbox"
            aria-label={t.sdk.fileTreeLabel}
            style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem' }}
          >
            {files.map((file) => (
              <Button
                key={file.path}
                variant={activeFile?.path === file.path ? 'primary' : 'secondary'}
                onClick={() => setSelectedPath(file.path)}
              >
                {file.path}
              </Button>
            ))}
          </div>

          <pre
            data-testid="sdk-code-preview"
            style={{
              margin: 0,
              padding: '0.85rem',
              borderRadius: '8px',
              background: 'var(--hf-surface-muted, #0f172a)',
              overflowX: 'auto',
              maxHeight: '420px',
              fontSize: '0.82rem',
            }}
          >
            <code>{activeFile?.content ?? t.sdk.emptyPreview}</code>
          </pre>
        </div>
      </Card>

      <Card title={t.sdk.exportCenterTitle}>
        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
          <Button onClick={() => void handleExport('openapi_json')}>OpenAPI 3.1 JSON</Button>
          <Button onClick={() => void handleExport('openapi_yaml')}>OpenAPI 3.1 YAML</Button>
          <Button onClick={() => void handleExport('markdown_report')}>Markdown Report</Button>
          <Button onClick={() => void handleExport('html_report')}>HTML Report</Button>
          <Button onClick={() => void handleExport('graph_json')}>Graph JSON</Button>
          <Button onClick={() => void handleExport('graph_svg')}>Graph SVG</Button>
        </div>

        {statusMessage ? (
          <p role="status" style={{ marginTop: '0.75rem', fontSize: '0.85rem' }}>
            {statusMessage}
          </p>
        ) : null}

        {exportPreview ? (
          <pre
            data-testid="export-artifact-preview"
            style={{
              marginTop: '0.75rem',
              padding: '0.85rem',
              borderRadius: '8px',
              background: 'var(--hf-surface-muted, #0f172a)',
              overflowX: 'auto',
              maxHeight: '300px',
              fontSize: '0.8rem',
            }}
          >
            <code>{exportPreview.content}</code>
          </pre>
        ) : null}
      </Card>
    </section>
  );
}
