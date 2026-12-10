import type { RunResult } from './types';

export interface GovernanceReport {
  reportId: string;
  generatedAt: string;
  scenarioId: string;
  scenarioName: string;
  status: RunResult['status'];
  attackPathsBefore: number;
  attackPathsAfter: number;
  crownJewelReachabilityBefore: number;
  crownJewelReachabilityAfter: number;
  totalWorkloads: number;
  workloadsPassedAfter: number;
  businessCriticalRegressions: number;
  blastRadiusReductionPct: number;
  cegarRounds: number;
  cacheHit: boolean;
  guardrailBlocks: number;
  proofSha256: string | null;
  executiveSummary: string;
}

export function generateGovernanceReport(run: RunResult): GovernanceReport {
  const baseline = run.roundSnapshots[0];
  const finalSnap = run.roundSnapshots[run.roundSnapshots.length - 1];

  const attackPathsBefore = baseline?.graphAnalysis.paths.length ?? 0;
  const attackPathsAfter =
    run.proof?.attackPathsAfter ?? finalSnap?.graphAnalysis.paths.length ?? attackPathsBefore;

  const crownJewelsBefore = new Set((baseline?.graphAnalysis.paths ?? []).map((p) => p.target)).size;
  const crownJewelsAfter =
    run.status === 'FAILED'
      ? crownJewelsBefore
      : attackPathsAfter === 0
        ? 0
        : new Set((finalSnap?.graphAnalysis.paths ?? []).map((p) => p.target)).size;

  const finalWorkloads = finalSnap?.workloadResults ?? [];
  const totalWorkloads = run.proof?.totalWorkloads ?? finalWorkloads.length;
  const workloadsPassedAfter =
    run.proof?.passedWorkloads ?? finalWorkloads.filter((w) => w.passed).length;
  const businessCriticalRegressions = Math.max(0, totalWorkloads - workloadsPassedAfter);

  const blastRadiusReductionPct =
    run.status === 'FAILED' || run.roundSnapshots.length === 0
      ? 0
      : attackPathsBefore === 0
        ? attackPathsAfter === 0
          ? 100
          : 0
        : Number((((attackPathsBefore - attackPathsAfter) / attackPathsBefore) * 100).toFixed(1));

  let executiveSummary: string;
  if (run.status === 'VERIFIED') {
    executiveSummary = `Formal CEGAR verified zero surviving privilege-escalation paths (${attackPathsBefore} -> 0), eliminating 100% of reachable crown-jewel targets (${crownJewelsBefore} -> 0) with 0 business-critical workload regressions (${workloadsPassedAfter}/${totalWorkloads} green) in ${run.cegarRounds} refinement round(s).`;
  } else if (run.status === 'UNSAT_ESCALATED') {
    executiveSummary = `Circuit Breaker halted remediation (${run.status}) because workload contracts conflict irreconcilably with zero-escalation invariants; isolated ${run.unsatCore?.minimalConflicts.length ?? 0} minimal conflict(s) for executive risk sign-off.`;
  } else if (run.status === 'CRASHED_CHECKPOINT_SAVED') {
    executiveSummary = `Execution paused mid-run with WAL checkpoint saved for recovery (${run.spans.length} spans recorded).`;
  } else {
    const failureReason =
      run.guardrailEvents[0]?.detail ??
      run.spans[run.spans.length - 1]?.message ??
      'Input failed schema/guardrail validation or Circuit Breaker failure threshold.';
    executiveSummary = `Execution halted (${run.status}): ${failureReason}`;
  }

  return {
    reportId: `gov_${run.runId}`,
    generatedAt: new Date().toISOString(),
    scenarioId: run.scenarioId,
    scenarioName: run.scenarioName,
    status: run.status,
    attackPathsBefore,
    attackPathsAfter,
    crownJewelReachabilityBefore: crownJewelsBefore,
    crownJewelReachabilityAfter: crownJewelsAfter,
    totalWorkloads,
    workloadsPassedAfter,
    businessCriticalRegressions,
    blastRadiusReductionPct,
    cegarRounds: run.cegarRounds,
    cacheHit: run.cacheHit,
    guardrailBlocks: run.guardrailEvents.length,
    proofSha256: run.proof?.sha256 ?? null,
    executiveSummary,
  };
}

export function formatGovernanceMarkdown(report: GovernanceReport): string {
  const proofStatusLine =
    report.status === 'VERIFIED' && report.proofSha256
      ? `- **Formal Proof Certificate SHA-256**: \`${report.proofSha256}\``
      : report.status === 'UNSAT_ESCALATED'
        ? '- **Status**: Escalated as Minimal UNSAT Core (no unsafe policy emitted).'
        : `- **Status**: Execution Halted / Blocked (${report.status}) — no policy changes emitted.`;

  return [
    '# SentinelDAG — Least-Privilege & Blast-Radius Reduction Report',
    '',
    `- **Report ID**: \`${report.reportId}\``,
    `- **Generated At**: \`${report.generatedAt}\``,
    `- **Scenario**: ${report.scenarioName} (\`${report.scenarioId}\`)`,
    `- **Verification Status**: **${report.status}**`,
    '',
    '## Executive Risk & Continuity Metrics',
    '',
    '| Governance KPI | Baseline (Pre-CEGAR) | Remediated (Post-CEGAR) | Net Impact |',
    '| :--- | :---: | :---: | :---: |',
    `| Multi-Hop Attack Paths | ${report.attackPathsBefore} | ${report.attackPathsAfter} | **-${report.blastRadiusReductionPct}% Blast Radius** |`,
    `| Reachable Crown-Jewel Admin Nodes | ${report.crownJewelReachabilityBefore} | ${report.crownJewelReachabilityAfter} | ${report.status === 'VERIFIED' && report.crownJewelReachabilityAfter === 0 ? 'All Crown Jewels Isolated' : report.status === 'FAILED' ? 'Halted Before Remediation' : 'Escalated to Risk Board'} |`,
    `| Business-Critical Service Regressions | — | ${report.businessCriticalRegressions} | ${report.workloadsPassedAfter}/${report.totalWorkloads} Workloads Green |`,
    `| CEGAR Refinement Rounds | — | ${report.cegarRounds} | ${report.cacheHit ? 'Episodic Memory Cache Hit' : 'Cold Formal Synthesis'} |`,
    `| Security Guardrail Interceptions | — | ${report.guardrailBlocks} | Prompt-Injection / Schema Safe |`,
    '',
    '## Executive Summary',
    '',
    report.executiveSummary,
    '',
    '## Cryptographic Proof Integrity',
    '',
    proofStatusLine,
    '',
  ].join('\n');
}
