import { EpisodicPatternCache, type PersistenceStore } from '../core/memory';
import { SentinelOrchestrator } from '../core/orchestrator';
import { getScenarioById } from '../core/scenarios';
import type { ChaosConfig, EpisodicPattern, ProviderConfig, RunResult, TraceSpan } from '../core/types';
import { readRuntimeMarker, shouldProbeBackend } from './backendProbe';
import { IndexedDbStore } from './indexedDbStore';
import { ResilientPersistenceStore } from './resilientStore';

export interface RuntimeInfo {
  runtimeKind: 'node-server' | 'browser-wasm-free';
  storageLabel: string;
}

class RuntimeBridge {
  private backendAvailable: boolean | null = null;
  private storageLabel = 'Detecting...';
  private localStore: PersistenceStore;
  private localCache: EpisodicPatternCache;
  private localOrchestrator: SentinelOrchestrator;

  constructor() {
    this.localStore = new ResilientPersistenceStore(
      typeof indexedDB !== 'undefined' ? new IndexedDbStore() : null
    );
    this.localCache = new EpisodicPatternCache(this.localStore);
    this.localOrchestrator = new SentinelOrchestrator(this.localStore, this.localCache, {
      retryBaseDelayMs: 65,
    });
  }

  async detectRuntime(): Promise<RuntimeInfo> {
    if (this.backendAvailable === null) {
      const probe = shouldProbeBackend({
        devServer: import.meta.env.DEV === true,
        runtimeMarker: readRuntimeMarker(typeof document !== 'undefined' ? document : undefined),
      });
      try {
        if (!probe) throw new Error('Static host: no backend marker, skipping /api/health probe.');
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 500);
        const res = await fetch('/api/health', { signal: controller.signal });
        clearTimeout(timer);
        const contentType = res.headers.get('content-type') ?? '';
        if (res.ok && contentType.includes('application/json')) {
          const data = (await res.json()) as { status?: string; storageBackend?: string };
          if (data.status === 'ok') {
            this.backendAvailable = true;
            this.storageLabel = data.storageBackend ?? 'Node SQLite WAL';
            return { runtimeKind: 'node-server', storageLabel: this.storageLabel };
          }
        }
      } catch {
        // Static deployment fallback (GitHub Pages / Cloudflare Pages / Vercel)
      }
      this.backendAvailable = false;
      this.storageLabel = this.localStore.backendName;
    }

    return {
      runtimeKind: this.backendAvailable ? 'node-server' : 'browser-wasm-free',
      storageLabel: this.backendAvailable ? this.storageLabel : this.localStore.backendName,
    };
  }

  async executeRun(params: {
    scenarioId?: string;
    customBundle?: unknown;
    provider: ProviderConfig;
    chaos: ChaosConfig;
    onSpan?: (span: TraceSpan) => void;
  }): Promise<RunResult> {
    const runtime = await this.detectRuntime();
    if (runtime.runtimeKind === 'node-server') {
      const startRes = await fetch('/api/runs/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scenarioId: params.scenarioId,
          bundle: params.customBundle,
          provider: params.provider,
          chaos: params.chaos,
          autoResumeOnCrash: true,
        }),
      });
      if (!startRes.ok) {
        throw new Error(`Server run failed (${startRes.status})`);
      }
      const { runId } = (await startRes.json()) as { runId: string };

      // Subscribe to real live SSE span stream from Node server
      if (typeof EventSource !== 'undefined') {
        await new Promise<void>((resolve, reject) => {
          const es = new EventSource(`/api/runs/${encodeURIComponent(runId)}/stream`);
          es.addEventListener('span', (ev) => {
            try {
              const span = JSON.parse((ev as MessageEvent<string>).data) as TraceSpan;
              params.onSpan?.(span);
            } catch {
              // Ignore malformed event chunk
            }
          });
          es.addEventListener('complete', () => {
            es.close();
            resolve();
          });
          es.addEventListener('error', () => {
            es.close();
            reject(new Error('Live SSE stream interrupted.'));
          });
        });
      }

      const finalRes = await fetch(`/api/runs/${encodeURIComponent(runId)}`);
      if (!finalRes.ok) {
        throw new Error(`Failed to load completed run ${runId} (${finalRes.status})`);
      }
      return (await finalRes.json()) as RunResult;
    }

    const bundle = params.customBundle ?? (params.scenarioId ? getScenarioById(params.scenarioId) : undefined);
    if (!bundle) {
      throw new Error('Selected scenario or custom bundle could not be loaded.');
    }
    return this.localOrchestrator.run({
      bundle,
      provider: params.provider,
      chaos: params.chaos,
      autoResumeOnCrash: true,
      onSpan: params.onSpan,
    });
  }

  async listMemory(): Promise<EpisodicPattern[]> {
    const runtime = await this.detectRuntime();
    if (runtime.runtimeKind === 'node-server') {
      const res = await fetch('/api/memory');
      const data = (await res.json()) as { patterns: EpisodicPattern[] };
      return data.patterns ?? [];
    }
    return this.localCache.listAll();
  }

  async clearMemory(): Promise<void> {
    const runtime = await this.detectRuntime();
    if (runtime.runtimeKind === 'node-server') {
      await fetch('/api/memory', { method: 'DELETE' });
      return;
    }
    await this.localCache.clear();
  }
}

export const runtimeBridge = new RuntimeBridge();
