import type { RunResult } from './types';

export interface CounterexampleTraceDiff {
  round: number;
  stageLabel: string;
  attackPathsBefore: number;
  attackPathsAfter: number;
  deltaAttackPaths: number;
  workloadsPassed: number;
  totalWorkloads: number;
  counterexampleType: 'NONE' | 'SAFETY' | 'LIVENESS';
  summary: string;
}

export interface LatencyHistogramBucket {
  label: string;
  minMs: number;
  maxMs: number;
  count: number;
}

export interface CegarTelemetry {
  totalIterations: number;
  totalDurationMs: number;
  totalMeasuredSpans: number;
  meanSpanLatencyMs: number;
  p95SpanLatencyMs: number;
  counterexampleDiffs: CounterexampleTraceDiff[];
  latencyHistogram: LatencyHistogramBucket[];
}

export function computeCegarTelemetry(run: RunResult): CegarTelemetry {
  const diffs: CounterexampleTraceDiff[] = [];
  for (let i = 1; i < run.roundSnapshots.length; i++) {
    const prev = run.roundSnapshots[i - 1]!;
    const curr = run.roundSnapshots[i]!;
    const beforePaths = prev.graphAnalysis.paths.length;
    const afterPaths = curr.graphAnalysis.paths.length;
    const passed = curr.workloadResults.filter((w) => w.passed).length;

    diffs.push({
      round: curr.round,
      stageLabel: curr.stageLabel,
      attackPathsBefore: beforePaths,
      attackPathsAfter: afterPaths,
      deltaAttackPaths: afterPaths - beforePaths,
      workloadsPassed: passed,
      totalWorkloads: curr.workloadResults.length,
      counterexampleType: curr.counterexample?.type ?? 'NONE',
      summary: curr.counterexample?.summary ?? 'Safety (0 paths) & Liveness (100% workloads) satisfied.',
    });
  }

  const durations = run.spans.map((s) => s.durationMs).sort((a, b) => a - b);
  const sum = durations.reduce((acc, v) => acc + v, 0);
  const meanSpanLatencyMs =
    durations.length === 0 ? 0 : Number((sum / durations.length).toFixed(3));
  const p95Idx = Math.min(durations.length - 1, Math.max(0, Math.ceil(0.95 * durations.length) - 1));
  const p95SpanLatencyMs = durations.length === 0 ? 0 : Number((durations[p95Idx] ?? 0).toFixed(3));

  const buckets: LatencyHistogramBucket[] = [
    { label: '< 0.2 ms', minMs: 0, maxMs: 0.2, count: 0 },
    { label: '0.2–1 ms', minMs: 0.2, maxMs: 1, count: 0 },
    { label: '1–5 ms', minMs: 1, maxMs: 5, count: 0 },
    { label: '5–25 ms', minMs: 5, maxMs: 25, count: 0 },
    { label: '> 25 ms', minMs: 25, maxMs: Number.POSITIVE_INFINITY, count: 0 },
  ];

  for (const ms of durations) {
    const bucket = buckets.find((b) => ms >= b.minMs && ms < b.maxMs) ?? buckets[buckets.length - 1]!;
    bucket.count += 1;
  }

  return {
    totalIterations: run.cegarRounds,
    totalDurationMs: run.totalDurationMs,
    totalMeasuredSpans: durations.length,
    meanSpanLatencyMs,
    p95SpanLatencyMs,
    counterexampleDiffs: diffs,
    latencyHistogram: buckets,
  };
}
