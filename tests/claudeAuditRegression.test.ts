import { afterEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createServer, injectRuntimeMarker, RUNTIME_MARKER_META } from '../src/server/index';
import { readRuntimeMarker, shouldProbeBackend } from '../src/ui/backendProbe';
import { copyTextToClipboard } from '../src/ui/clipboard';

const cleanupPaths: string[] = [];
afterEach(() => {
  for (const p of cleanupPaths.splice(0)) fs.rmSync(p, { recursive: true, force: true });
});

describe('Claude Opus 5.5 Hostile Audit Regression — static-host probe & honest clipboard', () => {
  it('never probes /api/health on static hosts (GitHub Pages 404 / Vercel HTML rewrite) unless served by the Node server or Vite dev', () => {
    expect(shouldProbeBackend({ devServer: false, runtimeMarker: null })).toBe(false);
    expect(shouldProbeBackend({ devServer: false, runtimeMarker: 'static' })).toBe(false);
    expect(shouldProbeBackend({ devServer: false, runtimeMarker: 'node' })).toBe(true);
    expect(shouldProbeBackend({ devServer: true, runtimeMarker: null })).toBe(true);
  });

  it('Node server injects exactly one runtime marker into index.html so the SPA knows a backend exists', () => {
    const html = '<!doctype html><html lang="en"><head><meta charset="UTF-8" /></head><body></body></html>';
    const injected = injectRuntimeMarker(html);
    expect(injected).toContain(RUNTIME_MARKER_META);
    expect(injected.indexOf('<head>')).toBeLessThan(injected.indexOf(RUNTIME_MARKER_META));
    // Idempotent: never double-inject
    expect(injectRuntimeMarker(injected).split(RUNTIME_MARKER_META).length - 1).toBe(1);
  });

  it('readRuntimeMarker reads the meta tag content and tolerates a missing document', () => {
    const fakeDoc = {
      querySelector: (sel: string) =>
        sel === 'meta[name="sentineldag-runtime"]' ? { getAttribute: (n: string) => (n === 'content' ? 'node' : null) } : null,
    };
    expect(readRuntimeMarker(fakeDoc)).toBe('node');
    expect(readRuntimeMarker({ querySelector: () => null })).toBeNull();
    expect(readRuntimeMarker(undefined)).toBeNull();
  });

  it('copyTextToClipboard reports success only when a copy really happened (no fake "Copied!")', async () => {
    const written: string[] = [];
    const ok = await copyTextToClipboard('diff-A', {
      clipboard: { writeText: async (t: string) => void written.push(t) },
      execCopy: () => false,
    });
    expect(ok).toBe(true);
    expect(written).toEqual(['diff-A']);

    // Clipboard API rejects (permissions) -> legacy execCommand fallback succeeds
    const fallbackOk = await copyTextToClipboard('diff-B', {
      clipboard: { writeText: async () => Promise.reject(new Error('NotAllowedError')) },
      execCopy: (t) => t === 'diff-B',
    });
    expect(fallbackOk).toBe(true);

    // Both paths fail -> must report failure honestly
    const failed = await copyTextToClipboard('diff-C', {
      clipboard: { writeText: async () => Promise.reject(new Error('NotAllowedError')) },
      execCopy: () => false,
    });
    expect(failed).toBe(false);

    const noApi = await copyTextToClipboard('diff-D', { clipboard: undefined, execCopy: () => false });
    expect(noApi).toBe(false);
  });

  it('Node server serves index.html (root + SPA fallback) with the runtime marker, and static assets untouched', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentineldag-marker-'));
    cleanupPaths.push(tmpDir);
    const distDir = path.join(tmpDir, 'dist');
    fs.mkdirSync(path.join(distDir, 'assets'), { recursive: true });
    fs.writeFileSync(path.join(distDir, 'index.html'), '<!doctype html><html><head><title>t</title></head><body></body></html>');
    fs.writeFileSync(path.join(distDir, 'assets', 'app.js'), 'console.log(1);');
    const srv = createServer({ port: 0, dbPath: path.join(tmpDir, 'db.sqlite'), distDir });
    const port = await srv.start();
    try {
      const base = `http://127.0.0.1:${port}`;
      for (const route of ['/', '/index.html', '/some/deep/link']) {
        const res = await fetch(`${base}${route}`);
        expect(res.status).toBe(200);
        expect(await res.text()).toContain(RUNTIME_MARKER_META);
      }
      const asset = await fetch(`${base}/assets/app.js`);
      expect(await asset.text()).toBe('console.log(1);');
    } finally {
      await srv.stop();
    }
  });
});
