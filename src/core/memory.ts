import type { CheckpointRecord, EpisodicPattern, RunResult } from './types';

export interface PersistenceStore {
  readonly backendName: string;
  saveCheckpoint(checkpoint: CheckpointRecord): Promise<void>;
  getLatestCheckpoint(runId: string): Promise<CheckpointRecord | undefined>;
  saveRun(run: RunResult): Promise<void>;
  getRun(runId: string): Promise<RunResult | undefined>;
  listRuns(limit?: number): Promise<RunResult[]>;
  saveEpisodicPattern(pattern: EpisodicPattern): Promise<void>;
  getEpisodicPattern(archetypeKey: string, workloadSignature: string): Promise<EpisodicPattern | undefined>;
  listEpisodicPatterns(): Promise<EpisodicPattern[]>;
  clearEpisodicPatterns(): Promise<void>;
}

export class InMemoryStore implements PersistenceStore {
  readonly backendName = 'in-memory';
  private checkpoints = new Map<string, CheckpointRecord>();
  private runs = new Map<string, RunResult>();
  private patterns = new Map<string, EpisodicPattern>();

  async saveCheckpoint(checkpoint: CheckpointRecord): Promise<void> {
    this.checkpoints.set(checkpoint.runId, structuredClone(checkpoint));
  }

  async getLatestCheckpoint(runId: string): Promise<CheckpointRecord | undefined> {
    const cp = this.checkpoints.get(runId);
    return cp ? structuredClone(cp) : undefined;
  }

  async saveRun(run: RunResult): Promise<void> {
    this.runs.set(run.runId, structuredClone(run));
  }

  async getRun(runId: string): Promise<RunResult | undefined> {
    const r = this.runs.get(runId);
    return r ? structuredClone(r) : undefined;
  }

  async listRuns(limit = 20): Promise<RunResult[]> {
    return Array.from(this.runs.values()).slice(-limit).reverse();
  }

  async saveEpisodicPattern(pattern: EpisodicPattern): Promise<void> {
    const key = `${pattern.archetypeKey}::${pattern.workloadSignature}`;
    const existing = this.patterns.get(key);
    this.patterns.set(key, {
      ...pattern,
      verifiedCount: (existing?.verifiedCount ?? 0) + 1,
    });
  }

  async getEpisodicPattern(archetypeKey: string, workloadSignature: string): Promise<EpisodicPattern | undefined> {
    return this.patterns.get(`${archetypeKey}::${workloadSignature}`);
  }

  async listEpisodicPatterns(): Promise<EpisodicPattern[]> {
    return Array.from(this.patterns.values());
  }

  async clearEpisodicPatterns(): Promise<void> {
    this.patterns.clear();
  }
}

export class EpisodicPatternCache {
  private readonly store: PersistenceStore;

  constructor(store: PersistenceStore) {
    this.store = store;
  }

  async lookup(archetypeKey: string, workloadSignature: string): Promise<EpisodicPattern | undefined> {
    return this.store.getEpisodicPattern(archetypeKey, workloadSignature);
  }

  async recordSuccess(archetypeKey: string, workloadSignature: string, strategyId: string): Promise<void> {
    await this.store.saveEpisodicPattern({
      archetypeKey,
      workloadSignature,
      strategyId,
      verifiedCount: 1,
      updatedAt: new Date().toISOString(),
    });
  }

  async listAll(): Promise<EpisodicPattern[]> {
    return this.store.listEpisodicPatterns();
  }

  async clear(): Promise<void> {
    await this.store.clearEpisodicPatterns();
  }
}
