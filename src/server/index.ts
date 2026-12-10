import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { EpisodicPatternCache } from '../core/memory';
import { SentinelOrchestrator } from '../core/orchestrator';
import { getScenarioById, listScenarioMeta } from '../core/scenarios';
import type { ChaosConfig, ProviderConfig } from '../core/types';
import { SqliteWalStore } from './sqliteStore';

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
};

export interface ServerOptions {
  port?: number;
  host?: string;
  dbPath?: string;
  distDir?: string;
  retryBaseDelayMs?: number;
}

function sendJson(res: http.ServerResponse, status: number, body: unknown, extraHeaders: Record<string, string> = {}): void {
  const text = JSON.stringify(body, null, 2);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    ...extraHeaders,
  });
  res.end(text);
}

async function readJsonBody(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > 1_000_000) {
      throw new Error('Request payload exceeds 1MB limit.');
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  return JSON.parse(raw) as Record<string, unknown>;
}

export function createServer(options: ServerOptions = {}) {
  const host = options.host ?? '127.0.0.1';
  const port = options.port ?? Number(process.env.PORT ?? 8787);
  const distDir = options.distDir ?? path.resolve(process.cwd(), 'dist');

  const store = new SqliteWalStore(options.dbPath);
  const cache = new EpisodicPatternCache(store);
  const orchestrator = new SentinelOrchestrator(store, cache, {
    retryBaseDelayMs: options.retryBaseDelayMs ?? 35,
  });

  const server = http.createServer(async (req, res) => {
    try {
      if (req.method === 'OPTIONS') {
        res.writeHead(204, {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type',
        });
        res.end();
        return;
      }

      const urlObj = new URL(req.url ?? '/', `http://${req.headers.host ?? '127.0.0.1'}`);
      const pathname = urlObj.pathname;

      if (req.method === 'GET' && pathname === '/api/health') {
        sendJson(res, 200, {
          status: 'ok',
          service: 'SentinelDAG',
          storageBackend: store.backendName,
          timestamp: new Date().toISOString(),
        });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/scenarios') {
        sendJson(res, 200, { scenarios: listScenarioMeta() });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/memory') {
        const patterns = await cache.listAll();
        sendJson(res, 200, { patterns });
        return;
      }

      if (req.method === 'DELETE' && pathname === '/api/memory') {
        await cache.clear();
        sendJson(res, 200, { cleared: true });
        return;
      }

      if (req.method === 'GET' && pathname === '/api/runs') {
        const runs = await store.listRuns(20);
        sendJson(res, 200, { runs });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/runs') {
        const body = await readJsonBody(req);
        const scenarioId = typeof body.scenarioId === 'string' ? body.scenarioId : undefined;
        const bundle = body.bundle ?? (scenarioId ? getScenarioById(scenarioId) : undefined);
        if (!bundle) {
          sendJson(res, 400, { error: 'Provide either a valid "scenarioId" or a "bundle" payload.' });
          return;
        }
        const provider = (body.provider as ProviderConfig | undefined) ?? { mode: 'local_deterministic' };
        const chaos = (body.chaos as ChaosConfig | undefined) ?? { faultMode: 'none' };
        const autoResumeOnCrash = typeof body.autoResumeOnCrash === 'boolean' ? body.autoResumeOnCrash : true;

        const result = await orchestrator.run({
          bundle,
          provider,
          chaos,
          autoResumeOnCrash,
        });
        sendJson(res, 200, result);
        return;
      }

      const runMatch = pathname.match(/^\/api\/runs\/([^/]+)(\/(stream|export|resume))?$/);
      if (runMatch) {
        const runId = decodeURIComponent(runMatch[1]!);
        const action = runMatch[3];

        if (req.method === 'POST' && action === 'resume') {
          const body = await readJsonBody(req);
          const provider = (body.provider as ProviderConfig | undefined) ?? { mode: 'local_deterministic' };
          const resumed = await orchestrator.resumeFromCheckpoint(runId, { provider });
          sendJson(res, 200, resumed);
          return;
        }

        const run = await store.getRun(runId);
        if (!run) {
          sendJson(res, 404, { error: `Run "${runId}" not found.` });
          return;
        }

        if (req.method === 'GET' && !action) {
          sendJson(res, 200, run);
          return;
        }

        if (req.method === 'GET' && action === 'export') {
          sendJson(res, 200, run, {
            'Content-Disposition': `attachment; filename="sentineldag-trace-${run.runId}.json"`,
          });
          return;
        }

        if (req.method === 'GET' && action === 'stream') {
          res.writeHead(200, {
            'Content-Type': 'text/event-stream',
            'Cache-Control': 'no-cache',
            Connection: 'keep-alive',
            'Access-Control-Allow-Origin': '*',
          });
          for (const span of run.spans) {
            res.write(`event: span\ndata: ${JSON.stringify(span)}\n\n`);
          }
          res.write(
            `event: complete\ndata: ${JSON.stringify({ runId: run.runId, status: run.status, cegarRounds: run.cegarRounds })}\n\n`
          );
          res.end();
          return;
        }
      }

      // Serve built static frontend if dist exists
      if (req.method === 'GET' && fs.existsSync(distDir)) {
        const relPath = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
        const resolved = path.resolve(distDir, relPath);
        if (resolved.startsWith(distDir) && fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
          const ext = path.extname(resolved);
          res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] ?? 'application/octet-stream' });
          fs.createReadStream(resolved).pipe(res);
          return;
        }
        const indexHtml = path.join(distDir, 'index.html');
        if (fs.existsSync(indexHtml)) {
          res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
          fs.createReadStream(indexHtml).pipe(res);
          return;
        }
      }

      sendJson(res, 404, { error: `Route ${pathname} not found.` });
    } catch (err) {
      sendJson(res, 500, { error: err instanceof Error ? err.message : String(err) });
    }
  });

  return {
    server,
    store,
    orchestrator,
    start: () =>
      new Promise<number>((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, host, () => {
          const addr = server.address();
          resolve(typeof addr === 'object' && addr ? addr.port : port);
        });
      }),
    stop: () =>
      new Promise<void>((resolve) => {
        server.close(() => {
          store.close();
          resolve();
        });
      }),
  };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const srv = createServer();
  srv.start().then((listeningPort) => {
    console.log(`SentinelDAG server listening at http://127.0.0.1:${listeningPort} (storage: ${srv.store.backendName})`);
  });
}
