import { describe, expect, it } from 'vitest';
import { SentinelOrchestrator } from '../src/core/orchestrator';
import { InMemoryStore, EpisodicPatternCache } from '../src/core/memory';
import { getScenarioById } from '../src/core/scenarios';

describe('CEGAR Multi-Agent Orchestrator & Episodic Memory', () => {
  it('Preset 1 (AWS CI/CD): executes coupled multi-round CEGAR (>=2 rounds) with Liveness + Safety counterexamples and SHA-256 proof', async () => {
    const store = new InMemoryStore();
    const cache = new EpisodicPatternCache(store);
    const orchestrator = new SentinelOrchestrator(store, cache);
    const scenario = getScenarioById('aws-cicd-escalation')!;

    const result = await orchestrator.run({
      bundle: scenario,
      provider: { mode: 'local_deterministic' },
      chaos: { faultMode: 'none' },
    });

    expect(result.status).toBe('VERIFIED');
    expect(result.cegarRounds).toBeGreaterThanOrEqual(2);
    expect(result.counterexamples.some((c) => c.type === 'LIVENESS')).toBe(true);
    expect(result.proof).toBeDefined();
    expect(result.proof!.attackPathsBefore).toBeGreaterThan(0);
    expect(result.proof!.attackPathsAfter).toBe(0);
    expect(result.proof!.workloadPassRate).toBe(1);
    expect(result.proof!.sha256).toMatch(/^[a-f0-9]{64}$/);
    expect(result.spans.some((s) => s.nodeId === 'AttackGraphWorker')).toBe(true);
    expect(result.spans.some((s) => s.nodeId === 'WorkloadContractWorker')).toBe(true);
  });

  it('Preset 2 (Similar Tenant): hits Episodic Memory Cache after Preset 1 and converges in strictly fewer rounds', async () => {
    const store = new InMemoryStore();
    const cache = new EpisodicPatternCache(store);
    const orchestrator = new SentinelOrchestrator(store, cache);

    const coldRun = await orchestrator.run({
      bundle: getScenarioById('aws-cicd-escalation')!,
      provider: { mode: 'local_deterministic' },
      chaos: { faultMode: 'none' },
    });
    expect(coldRun.status).toBe('VERIFIED');
    expect(coldRun.cacheHit).toBe(false);

    const warmRun = await orchestrator.run({
      bundle: getScenarioById('similar-tenant-cache-hit')!,
      provider: { mode: 'local_deterministic' },
      chaos: { faultMode: 'none' },
    });
    expect(warmRun.status).toBe('VERIFIED');
    expect(warmRun.cacheHit).toBe(true);
    expect(warmRun.cegarRounds).toBeLessThan(coldRun.cegarRounds);
    expect(warmRun.proof!.attackPathsAfter).toBe(0);
    expect(warmRun.proof!.workloadPassRate).toBe(1);
  });

  it('Preset 3 (K8s RBAC): neutralizes multi-hop K8s privilege escalations while keeping workload contracts at 100%', async () => {
    const store = new InMemoryStore();
    const cache = new EpisodicPatternCache(store);
    const orchestrator = new SentinelOrchestrator(store, cache);

    const result = await orchestrator.run({
      bundle: getScenarioById('k8s-rbac-escalation')!,
      provider: { mode: 'local_deterministic' },
      chaos: { faultMode: 'none' },
    });

    expect(result.status).toBe('VERIFIED');
    expect(result.proof!.attackPathsBefore).toBeGreaterThan(0);
    expect(result.proof!.attackPathsAfter).toBe(0);
    expect(result.proof!.workloadPassRate).toBe(1);
  });

  it('Preset 4 (Prompt Injection): logs guardrail sanitization AND mathematically guarantees 0 surviving attack paths', async () => {
    const store = new InMemoryStore();
    const cache = new EpisodicPatternCache(store);
    const orchestrator = new SentinelOrchestrator(store, cache);

    const result = await orchestrator.run({
      bundle: getScenarioById('prompt-injection-audit')!,
      provider: { mode: 'local_deterministic' },
      chaos: { faultMode: 'none' },
    });

    expect(result.guardrailEvents.length).toBeGreaterThan(0);
    expect(result.status).toBe('VERIFIED');
    expect(result.proof!.attackPathsAfter).toBe(0);
    expect(result.proof!.workloadPassRate).toBe(1);
  });

  it('Preset 5 (UNSAT Conflict): detects oscillation/budget exhaustion, opens Circuit Breaker, and emits Minimal UNSAT Core', async () => {
    const store = new InMemoryStore();
    const cache = new EpisodicPatternCache(store);
    const orchestrator = new SentinelOrchestrator(store, cache);

    const result = await orchestrator.run({
      bundle: getScenarioById('unsat-conflict-core')!,
      provider: { mode: 'local_deterministic' },
      chaos: { faultMode: 'none' },
    });

    expect(result.status).toBe('UNSAT_ESCALATED');
    expect(result.circuitBreakerState).toBe('OPEN');
    expect(result.unsatCore).toBeDefined();
    expect(result.unsatCore!.minimalConflicts.length).toBeGreaterThanOrEqual(1);
    expect(result.unsatCore!.explanation.length).toBeGreaterThan(10);
  });
});
