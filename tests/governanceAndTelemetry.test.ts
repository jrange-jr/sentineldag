import { describe, expect, it } from 'vitest';
import { generateGovernanceReport, formatGovernanceMarkdown } from '../src/core/governanceReport';
import { computeCegarTelemetry } from '../src/core/telemetry';
import { SentinelOrchestrator } from '../src/core/orchestrator';
import { EpisodicPatternCache, InMemoryStore } from '../src/core/memory';
import { getScenarioById } from '../src/core/scenarios';

describe('Executive Governance Report, Formal CEGAR Telemetry & Lambda Pivot Preset', () => {
  it('Preset aws-lambda-pivot (Over-Privileged Lambda Pivot) discovers multi-hop escalation and converges to VERIFIED', async () => {
    const store = new InMemoryStore();
    const orchestrator = new SentinelOrchestrator(store, new EpisodicPatternCache(store));
    const scenario = getScenarioById('aws-lambda-pivot');
    expect(scenario).toBeDefined();

    const result = await orchestrator.run({
      bundle: scenario!,
      provider: { mode: 'local_deterministic' },
      chaos: { faultMode: 'none' },
    });

    expect(result.status).toBe('VERIFIED');
    expect(result.proof).toBeDefined();
    expect(result.proof!.attackPathsBefore).toBeGreaterThan(0);
    expect(result.proof!.attackPathsAfter).toBe(0);
    expect(result.proof!.workloadPassRate).toBe(1);
  });

  it('generateGovernanceReport quantifies crown-jewel reachability reduction and outputs downloadable Markdown with Proof SHA-256', async () => {
    const store = new InMemoryStore();
    const orchestrator = new SentinelOrchestrator(store, new EpisodicPatternCache(store));
    const result = await orchestrator.run({
      bundle: getScenarioById('aws-cicd-escalation')!,
      provider: { mode: 'local_deterministic' },
      chaos: { faultMode: 'none' },
    });

    const report = generateGovernanceReport(result);
    expect(report.attackPathsBefore).toBeGreaterThan(0);
    expect(report.attackPathsAfter).toBe(0);
    expect(report.crownJewelReachabilityBefore).toBeGreaterThanOrEqual(1);
    expect(report.crownJewelReachabilityAfter).toBe(0);
    expect(report.businessCriticalRegressions).toBe(0);
    expect(report.blastRadiusReductionPct).toBe(100);
    expect(report.proofSha256).toBe(result.proof!.sha256);

    const md = formatGovernanceMarkdown(report);
    expect(md).toContain('Least-Privilege & Blast-Radius Reduction Report');
    expect(md).toContain(result.proof!.sha256);
    expect(md).toContain('100%');
  });

  it('computeCegarTelemetry exposes exact per-round counterexample trace diffs and latency histogram summing to total evaluation spans', async () => {
    const store = new InMemoryStore();
    const orchestrator = new SentinelOrchestrator(store, new EpisodicPatternCache(store));
    const result = await orchestrator.run({
      bundle: getScenarioById('aws-cicd-escalation')!,
      provider: { mode: 'local_deterministic' },
      chaos: { faultMode: 'none' },
    });

    const telemetry = computeCegarTelemetry(result);
    expect(telemetry.totalIterations).toBe(result.cegarRounds);
    expect(telemetry.counterexampleDiffs.length).toBeGreaterThanOrEqual(2);
    expect(telemetry.counterexampleDiffs[telemetry.counterexampleDiffs.length - 1]!.attackPathsAfter).toBe(0);

    const histSum = telemetry.latencyHistogram.reduce((acc, b) => acc + b.count, 0);
    expect(histSum).toBe(telemetry.totalMeasuredSpans);
    expect(histSum).toBeGreaterThan(0);
  });
});
