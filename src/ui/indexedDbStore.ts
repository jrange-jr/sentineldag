import type { PersistenceStore } from '../core/memory';
import type { CheckpointRecord, EpisodicPattern, RunResult } from '../core/types';

const DB_NAME = 'sentineldag_db';
const DB_VERSION = 1;

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains('checkpoints')) {
        db.createObjectStore('checkpoints', { keyPath: 'runId' });
      }
      if (!db.objectStoreNames.contains('runs')) {
        db.createObjectStore('runs', { keyPath: 'runId' });
      }
      if (!db.objectStoreNames.contains('patterns')) {
        db.createObjectStore('patterns', { keyPath: 'cacheKey' });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

export class IndexedDbStore implements PersistenceStore {
  readonly backendName = 'Browser IndexedDB';

  async saveCheckpoint(checkpoint: CheckpointRecord): Promise<void> {
    const db = await openDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction('checkpoints', 'readwrite');
      tx.objectStore('checkpoints').put(structuredClone(checkpoint));
      tx.oncomplete = () => {
        db.close();
        resolve();
      };
      tx.onerror = () => {
        db.close();
        reject(tx.error);
      };
    });
  }

  async getLatestCheckpoint(runId: string): Promise<CheckpointRecord | undefined> {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction('checkpoints', 'readonly');
      const req = tx.objectStore('checkpoints').get(runId);
      req.onsuccess = () => {
        db.close();
        resolve(req.result as CheckpointRecord | undefined);
      };
      req.onerror = () => {
        db.close();
        reject(req.error);
      };
    });
  }

  async saveRun(run: RunResult): Promise<void> {
    const db = await openDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction('runs', 'readwrite');
      tx.objectStore('runs').put(structuredClone(run));
      tx.oncomplete = () => {
        db.close();
        resolve();
      };
      tx.onerror = () => {
        db.close();
        reject(tx.error);
      };
    });
  }

  async getRun(runId: string): Promise<RunResult | undefined> {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction('runs', 'readonly');
      const req = tx.objectStore('runs').get(runId);
      req.onsuccess = () => {
        db.close();
        resolve(req.result as RunResult | undefined);
      };
      req.onerror = () => {
        db.close();
        reject(req.error);
      };
    });
  }

  async listRuns(limit = 20): Promise<RunResult[]> {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction('runs', 'readonly');
      const req = tx.objectStore('runs').getAll();
      req.onsuccess = () => {
        db.close();
        const all = (req.result as RunResult[]) ?? [];
        resolve(all.slice(-limit).reverse());
      };
      req.onerror = () => {
        db.close();
        reject(req.error);
      };
    });
  }

  async saveEpisodicPattern(pattern: EpisodicPattern): Promise<void> {
    const cacheKey = `${pattern.archetypeKey}::${pattern.workloadSignature}`;
    const existing = await this.getEpisodicPattern(pattern.archetypeKey, pattern.workloadSignature);
    const db = await openDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction('patterns', 'readwrite');
      tx.objectStore('patterns').put({
        ...pattern,
        cacheKey,
        verifiedCount: (existing?.verifiedCount ?? 0) + 1,
      });
      tx.oncomplete = () => {
        db.close();
        resolve();
      };
      tx.onerror = () => {
        db.close();
        reject(tx.error);
      };
    });
  }

  async getEpisodicPattern(
    archetypeKey: string,
    workloadSignature: string
  ): Promise<EpisodicPattern | undefined> {
    const cacheKey = `${archetypeKey}::${workloadSignature}`;
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction('patterns', 'readonly');
      const req = tx.objectStore('patterns').get(cacheKey);
      req.onsuccess = () => {
        db.close();
        resolve(req.result as EpisodicPattern | undefined);
      };
      req.onerror = () => {
        db.close();
        reject(req.error);
      };
    });
  }

  async listEpisodicPatterns(): Promise<EpisodicPattern[]> {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction('patterns', 'readonly');
      const req = tx.objectStore('patterns').getAll();
      req.onsuccess = () => {
        db.close();
        resolve((req.result as EpisodicPattern[]) ?? []);
      };
      req.onerror = () => {
        db.close();
        reject(req.error);
      };
    });
  }

  async clearEpisodicPatterns(): Promise<void> {
    const db = await openDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction('patterns', 'readwrite');
      tx.objectStore('patterns').clear();
      tx.oncomplete = () => {
        db.close();
        resolve();
      };
      tx.onerror = () => {
        db.close();
        reject(tx.error);
      };
    });
  }
}
