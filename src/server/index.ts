import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createId } from '../core/crypto';
import { EpisodicPatternCache } from '../core/memory';
import { SentinelOrchestrator } from '../core/orchestrator';
import { getScenarioById, listScenarioMeta } from '../core/scenarios';
import type { ChaosConfig, ProviderConfig, RunResult, TraceSpan } from '../core/types';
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

interface ActiveRunState {
  spans: TraceSpan[];
  listeners: Set<http.ServerResponse>;
  done: boolean;
  result?: RunResult;
  error?: string;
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

class BadJsonError extends Error {}

export const RUNTIME_MARKER_META = '<meta name="sentineldag-runtime" content="node" />';

/** Marks index.html as served by the Node backend so the SPA probes /api/health only here. */
export function injectRuntimeMarker(html: string): string {
  if (html.includes(RUNTIME_MARKER_META)) return html;
  return html.replace(/<head(\s[^>]*)?>/i, (m) => `${m}\n    ${RUNTIME_MARKER_META}`);
}

async function readJsonBody(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > 1_000_000) {
      throw new BadJsonError('Request payload exceeds 1MB limit.');
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  try {
    return JSON.parse(raw) as Record<string, unknown>;
  } catch {
    throw new BadJsonError('Request body must be valid JSON.');
  }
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

  const activeRuns = new Map<string, ActiveRunState>();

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

      // Async start endpoint for true live SSE span streaming
      if (req.method === 'POST' && pathname === '/api/runs/start') {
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

        const runId = createId('run');
        const state: ActiveRunState = { spans: [], listeners: new Set(), done: false };
        activeRuns.set(runId, state);

        // Kick off orchestrator asynchronously while SSE subscribers stream spans live
        void orchestrator
          .run({
            runId,
            bundle,
            provider,
            chaos,
            autoResumeOnCrash,
            onSpan: (span) => {
              state.spans.push(span);
              for (const listener of state.listeners) {
                listener.write(`event: span\ndata: ${JSON.stringify(span)}\n\n`);
              }
            },
          })
          .then((result) => {
            state.done = true;
            state.result = result;
            for (const listener of state.listeners) {
              listener.write(
                `event: complete\ndata: ${JSON.stringify({ runId: result.runId, status: result.status, cegarRounds: result.cegarRounds })}\n\n`
              );
              listener.end();
            }
            state.listeners.clear();
            setTimeout(() => activeRuns.delete(runId), 30_000).unref();
          })
          .catch((err) => {
            state.done = true;
            state.error = err instanceof Error ? err.message : String(err);
            for (const listener of state.listeners) {
              listener.write(`event: error\ndata: ${JSON.stringify({ error: state.error })}\n\n`);
              listener.end();
            }
            state.listeners.clear();
            setTimeout(() => activeRuns.delete(runId), 30_000).unref();
          });

        sendJson(res, 202, { runId });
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

        // Live active run SSE streaming before persistence completes
        if (req.method === 'GET' && action === 'stream') {
          const active = activeRuns.get(runId);
          if (active) {
            res.writeHead(200, {
              'Content-Type': 'text/event-stream',
              'Cache-Control': 'no-cache',
              Connection: 'keep-alive',
              'Access-Control-Allow-Origin': '*',
            });
            for (const span of active.spans) {
              res.write(`event: span\ndata: ${JSON.stringify(span)}\n\n`);
            }
            if (active.done) {
              if (active.result) {
                res.write(
                  `event: complete\ndata: ${JSON.stringify({ runId: active.result.runId, status: active.result.status, cegarRounds: active.result.cegarRounds })}\n\n`
                );
              } else if (active.error) {
                res.write(`event: error\ndata: ${JSON.stringify({ error: active.error })}\n\n`);
              }
              res.end();
            } else {
              active.listeners.add(res);
              req.on('close', () => {
                active.listeners.delete(res);
              });
            }
            return;
          }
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
        const indexHtml = path.join(distDir, 'index.html');
        const sendIndex = () => {
          res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
          res.end(injectRuntimeMarker(fs.readFileSync(indexHtml, 'utf8')));
        };
        if (resolved.startsWith(distDir + path.sep) && fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
          if (resolved === indexHtml) {
            sendIndex();
            return;
          }
          const ext = path.extname(resolved);
          res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] ?? 'application/octet-stream' });
          fs.createReadStream(resolved).pipe(res);
          return;
        }
        if (fs.existsSync(indexHtml)) {
          sendIndex();
          return;
        }
      }

      sendJson(res, 404, { error: `Route ${pathname} not found.` });
    } catch (err) {
      const status = err instanceof BadJsonError ? 400 : 500;
      sendJson(res, status, { error: err instanceof Error ? err.message : String(err) });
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
