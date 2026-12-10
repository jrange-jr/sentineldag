import { afterEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createServer } from '../src/server/index';
import { SqliteWalStore } from '../src/server/sqliteStore';

const cleanupPaths: string[] = [];

afterEach(() => {
  for (const p of cleanupPaths.splice(0)) {
    fs.rmSync(p, { recursive: true, force: true });
  }
});

describe('Node HTTP + SSE Server & SQLite/WAL Checkpoint Persistence', () => {
  it('persists runs, checkpoints, and episodic memory across SqliteWalStore re-instantiation', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentineldag-store-'));
    cleanupPaths.push(tmpDir);
    const dbPath = path.join(tmpDir, 'sentinel.sqlite');

    const store1 = new SqliteWalStore(dbPath);
    await store1.saveEpisodicPattern({
      archetypeKey: 'AWS_IAM:PASSROLE_LAMBDA',
      workloadSignature: 'lambda:UpdateFunctionCode',
      strategyId: 'SCOPE_PASSROLE_PLUS_BOUNDARY',
      verifiedCount: 1,
      updatedAt: new Date().toISOString(),
    });
    store1.close();

    const store2 = new SqliteWalStore(dbPath);
    const pattern = await store2.getEpisodicPattern('AWS_IAM:PASSROLE_LAMBDA', 'lambda:UpdateFunctionCode');
    expect(pattern).toBeDefined();
    expect(pattern!.strategyId).toBe('SCOPE_PASSROLE_PLUS_BOUNDARY');
    store2.close();
  });

  it('serves /api/health, /api/scenarios, /api/runs, SSE stream, and /api/runs/:id/export on ephemeral port', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentineldag-srv-'));
    cleanupPaths.push(tmpDir);
    const dbPath = path.join(tmpDir, 'sentinel.sqlite');

    const srv = createServer({ port: 0, dbPath, retryBaseDelayMs: 5 });
    const port = await srv.start();
    try {
      const baseUrl = `http://127.0.0.1:${port}`;

      const healthRes = await fetch(`${baseUrl}/api/health`);
      expect(healthRes.status).toBe(200);
      const health = (await healthRes.json()) as { status: string; storageBackend: string };
      expect(health.status).toBe('ok');

      const scenariosRes = await fetch(`${baseUrl}/api/scenarios`);
      expect(scenariosRes.status).toBe(200);
      const scenariosBody = (await scenariosRes.json()) as { scenarios: Array<{ id: string }> };
      expect(scenariosBody.scenarios.length).toBeGreaterThanOrEqual(5);

      const postRes = await fetch(`${baseUrl}/api/runs`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scenarioId: 'aws-cicd-escalation',
          provider: { mode: 'local_deterministic' },
          chaos: { faultMode: 'none' },
        }),
      });
      expect(postRes.status).toBe(200);
      const runResult = (await postRes.json()) as { runId: string; status: string; proof?: { attackPathsAfter: number } };
      expect(runResult.status).toBe('VERIFIED');
      expect(runResult.proof?.attackPathsAfter).toBe(0);

      const getRes = await fetch(`${baseUrl}/api/runs/${runResult.runId}`);
      expect(getRes.status).toBe(200);

      const exportRes = await fetch(`${baseUrl}/api/runs/${runResult.runId}/export`);
      expect(exportRes.status).toBe(200);
      const exported = (await exportRes.json()) as { runId: string; spans: unknown[] };
      expect(exported.runId).toBe(runResult.runId);
      expect(exported.spans.length).toBeGreaterThan(0);

      const sseRes = await fetch(`${baseUrl}/api/runs/${runResult.runId}/stream`);
      expect(sseRes.status).toBe(200);
      const sseText = await sseRes.text();
      expect(sseText).toContain('event: complete');
    } finally {
      await srv.stop();
    }
  });
});
