import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import type { PersistenceStore } from '../core/memory';
import type { CheckpointRecord, EpisodicPattern, RunResult } from '../core/types';

interface SqliteDbLike {
  exec(sql: string): void;
  prepare(sql: string): {
    run(...args: unknown[]): unknown;
    get(...args: unknown[]): Record<string, unknown> | undefined;
    all(...args: unknown[]): Array<Record<string, unknown>>;
  };
  close(): void;
}

interface WalJsonState {
  checkpoints: Record<string, CheckpointRecord>;
  runs: Record<string, RunResult>;
  patterns: Record<string, EpisodicPattern>;
}

const require = createRequire(import.meta.url);

function tryOpenSqlite(dbPath: string): SqliteDbLike | null {
  try {
    const mod = require('node:sqlite') as { DatabaseSync?: new (p: string) => SqliteDbLike };
    if (typeof mod.DatabaseSync === 'function') {
      const db = new mod.DatabaseSync(dbPath);
      db.exec(`
        PRAGMA journal_mode = WAL;
        CREATE TABLE IF NOT EXISTS checkpoints (
          run_id TEXT PRIMARY KEY,
          payload TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS runs (
          run_id TEXT PRIMARY KEY,
          payload TEXT NOT NULL,
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS episodic_patterns (
          cache_key TEXT PRIMARY KEY,
          archetype_key TEXT NOT NULL,
          workload_signature TEXT NOT NULL,
          strategy_id TEXT NOT NULL,
          verified_count INTEGER NOT NULL,
          updated_at TEXT NOT NULL
        );
      `);
      return db;
    }
  } catch {
    return null;
  }
  return null;
}

export class SqliteWalStore implements PersistenceStore {
  readonly backendName: string;
  private db: SqliteDbLike | null;
  private walPath: string;
  private walState: WalJsonState = { checkpoints: {}, runs: {}, patterns: {} };

  constructor(dbPath = path.resolve(process.cwd(), '.data/sentineldag.sqlite')) {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    this.walPath = `${dbPath}.wal.json`;
    this.db = tryOpenSqlite(dbPath);
    if (this.db) {
      this.backendName = 'node:sqlite (WAL)';
    } else {
      this.backendName = 'atomic-json-wal';
      this.loadWalFallback();
    }
  }

  private loadWalFallback(): void {
    if (fs.existsSync(this.walPath)) {
      try {
        const raw = fs.readFileSync(this.walPath, 'utf8');
        this.walState = JSON.parse(raw) as WalJsonState;
      } catch {
        this.walState = { checkpoints: {}, runs: {}, patterns: {} };
      }
    }
  }

  private flushWalFallback(): void {
    const tmpPath = `${this.walPath}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(this.walState, null, 2), 'utf8');
    fs.renameSync(tmpPath, this.walPath);
  }

  async saveCheckpoint(checkpoint: CheckpointRecord): Promise<void> {
    if (this.db) {
      this.db
        .prepare(
          `INSERT INTO checkpoints (run_id, payload, updated_at) VALUES (?, ?, ?)
           ON CONFLICT(run_id) DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at`
        )
        .run(checkpoint.runId, JSON.stringify(checkpoint), checkpoint.updatedAt);
      return;
    }
    this.walState.checkpoints[checkpoint.runId] = structuredClone(checkpoint);
    this.flushWalFallback();
  }

  async getLatestCheckpoint(runId: string): Promise<CheckpointRecord | undefined> {
    if (this.db) {
      const row = this.db.prepare('SELECT payload FROM checkpoints WHERE run_id = ?').get(runId);
      if (!row || typeof row.payload !== 'string') return undefined;
      return JSON.parse(row.payload) as CheckpointRecord;
    }
    const cp = this.walState.checkpoints[runId];
    return cp ? structuredClone(cp) : undefined;
  }

  async saveRun(run: RunResult): Promise<void> {
    const now = new Date().toISOString();
    if (this.db) {
      this.db
        .prepare(
          `INSERT INTO runs (run_id, payload, created_at) VALUES (?, ?, ?)
           ON CONFLICT(run_id) DO UPDATE SET payload = excluded.payload`
        )
        .run(run.runId, JSON.stringify(run), now);
      return;
    }
    this.walState.runs[run.runId] = structuredClone(run);
    this.flushWalFallback();
  }

  async getRun(runId: string): Promise<RunResult | undefined> {
    if (this.db) {
      const row = this.db.prepare('SELECT payload FROM runs WHERE run_id = ?').get(runId);
      if (!row || typeof row.payload !== 'string') return undefined;
      return JSON.parse(row.payload) as RunResult;
    }
    const r = this.walState.runs[runId];
    return r ? structuredClone(r) : undefined;
  }

  async listRuns(limit = 20): Promise<RunResult[]> {
    if (this.db) {
      const rows = this.db
        .prepare('SELECT payload FROM runs ORDER BY rowid DESC LIMIT ?')
        .all(limit);
      return rows
        .map((r) => (typeof r.payload === 'string' ? (JSON.parse(r.payload) as RunResult) : null))
        .filter((x): x is RunResult => x !== null);
    }
    return Object.values(this.walState.runs).slice(-limit).reverse();
  }

  async saveEpisodicPattern(pattern: EpisodicPattern): Promise<void> {
    const cacheKey = `${pattern.archetypeKey}::${pattern.workloadSignature}`;
    if (this.db) {
      const existing = await this.getEpisodicPattern(pattern.archetypeKey, pattern.workloadSignature);
      const count = (existing?.verifiedCount ?? 0) + 1;
      this.db
        .prepare(
          `INSERT INTO episodic_patterns (cache_key, archetype_key, workload_signature, strategy_id, verified_count, updated_at)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(cache_key) DO UPDATE SET
             strategy_id = excluded.strategy_id,
             verified_count = excluded.verified_count,
             updated_at = excluded.updated_at`
        )
        .run(
          cacheKey,
          pattern.archetypeKey,
          pattern.workloadSignature,
          pattern.strategyId,
          count,
          pattern.updatedAt
        );
      return;
    }
    const prev = this.walState.patterns[cacheKey];
    this.walState.patterns[cacheKey] = {
      ...pattern,
      verifiedCount: (prev?.verifiedCount ?? 0) + 1,
    };
    this.flushWalFallback();
  }

  async getEpisodicPattern(
    archetypeKey: string,
    workloadSignature: string
  ): Promise<EpisodicPattern | undefined> {
    const cacheKey = `${archetypeKey}::${workloadSignature}`;
    if (this.db) {
      const row = this.db
        .prepare(
          'SELECT archetype_key, workload_signature, strategy_id, verified_count, updated_at FROM episodic_patterns WHERE cache_key = ?'
        )
        .get(cacheKey);
      if (!row) return undefined;
      return {
        archetypeKey: String(row.archetype_key),
        workloadSignature: String(row.workload_signature),
        strategyId: String(row.strategy_id),
        verifiedCount: Number(row.verified_count),
        updatedAt: String(row.updated_at),
      };
    }
    return this.walState.patterns[cacheKey];
  }

  async listEpisodicPatterns(): Promise<EpisodicPattern[]> {
    if (this.db) {
      const rows = this.db
        .prepare(
          'SELECT archetype_key, workload_signature, strategy_id, verified_count, updated_at FROM episodic_patterns ORDER BY updated_at DESC'
        )
        .all();
      return rows.map((row) => ({
        archetypeKey: String(row.archetype_key),
        workloadSignature: String(row.workload_signature),
        strategyId: String(row.strategy_id),
        verifiedCount: Number(row.verified_count),
        updatedAt: String(row.updated_at),
      }));
    }
    return Object.values(this.walState.patterns);
  }

  async clearEpisodicPatterns(): Promise<void> {
    if (this.db) {
      this.db.exec('DELETE FROM episodic_patterns');
      return;
    }
    this.walState.patterns = {};
    this.flushWalFallback();
  }

  close(): void {
    if (this.db) {
      this.db.close();
      this.db = null;
    }
  }
}
