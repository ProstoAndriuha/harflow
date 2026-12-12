import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { App } from '../app/App.js';

describe('Phase 5 SDK & Export Studio', () => {
  it('previews Python & TypeScript SDK files and exports OpenAPI YAML / HTML reports', async () => {
    render(<App />);

    const sdkTab = await screen.findByRole('button', { name: /SDK & Export/i });
    fireEvent.click(sdkTab);

    await waitFor(() => {
      expect(screen.getByTestId('sdk-code-preview').textContent).toContain('Python Async SDK');
    });

    fireEvent.click(screen.getByRole('button', { name: /harflow_sdk\/client\.py/i }));
    expect(screen.getByTestId('sdk-code-preview').textContent).toContain('class HarflowClient');

    fireEvent.click(screen.getByRole('button', { name: /TypeScript \(fetch \+ AbortSignal\)/i }));
    await waitFor(() => {
      expect(screen.getByTestId('sdk-code-preview').textContent).toContain('TypeScript Fetch SDK');
    });

    fireEvent.click(screen.getByRole('button', { name: /OpenAPI 3\.1 YAML/i }));
    await waitFor(() => {
      expect(screen.getByTestId('export-artifact-preview').textContent).toContain('openapi: 3.1.0');
    });

    fireEvent.click(screen.getByRole('button', { name: /HTML Report/i }));
    await waitFor(() => {
      expect(screen.getByTestId('export-artifact-preview').textContent).toContain('<!doctype html>');
    });
  });
});
