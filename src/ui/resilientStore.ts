import { InMemoryStore, type PersistenceStore } from '../core/memory';
import type { CheckpointRecord, EpisodicPattern, RunResult } from '../core/types';

/**
 * Wraps a primary browser PersistenceStore (e.g., IndexedDB) and degrades transparently
 * to InMemoryStore if strict Incognito / iframe security policies block storage access.
 */
export class ResilientPersistenceStore implements PersistenceStore {
  private primary: PersistenceStore | null;
  private readonly fallback = new InMemoryStore();

  constructor(primary: PersistenceStore | null) {
    this.primary = primary;
  }

  get backendName(): string {
    return this.primary ? this.primary.backendName : 'In-Memory (Restricted Browser Fallback)';
  }

  private async withFallback<T>(op: (store: PersistenceStore) => Promise<T>): Promise<T> {
    if (this.primary) {
      try {
        return await op(this.primary);
      } catch {
        this.primary = null;
      }
    }
    return op(this.fallback);
  }

  saveCheckpoint(checkpoint: CheckpointRecord): Promise<void> {
    return this.withFallback((s) => s.saveCheckpoint(checkpoint));
  }

  getLatestCheckpoint(runId: string): Promise<CheckpointRecord | undefined> {
    return this.withFallback((s) => s.getLatestCheckpoint(runId));
  }

  saveRun(run: RunResult): Promise<void> {
    return this.withFallback((s) => s.saveRun(run));
  }

  getRun(runId: string): Promise<RunResult | undefined> {
    return this.withFallback((s) => s.getRun(runId));
  }

  listRuns(limit?: number): Promise<RunResult[]> {
    return this.withFallback((s) => s.listRuns(limit));
  }

  saveEpisodicPattern(pattern: EpisodicPattern): Promise<void> {
    return this.withFallback((s) => s.saveEpisodicPattern(pattern));
  }

  getEpisodicPattern(archetypeKey: string, workloadSignature: string): Promise<EpisodicPattern | undefined> {
    return this.withFallback((s) => s.getEpisodicPattern(archetypeKey, workloadSignature));
  }

  listEpisodicPatterns(): Promise<EpisodicPattern[]> {
    return this.withFallback((s) => s.listEpisodicPatterns());
  }

  clearEpisodicPatterns(): Promise<void> {
    return this.withFallback((s) => s.clearEpisodicPatterns());
  }
}
