import React, { useState } from 'react';
import { Award, AlertTriangle, BarChart3, Check, Copy, Download, FileText, ShieldCheck, ShieldX, Terminal } from 'lucide-react';
import { formatGovernanceMarkdown, generateGovernanceReport } from '../../core/governanceReport';
import {
  buildPortableProof,
  tamperPortableProof,
  verifyPortableProof,
  type ProofVerificationReport,
} from '../../core/proofVerifier';
import { computeCegarTelemetry } from '../../core/telemetry';
import type { RunResult } from '../../core/types';
import { copyTextToClipboard } from '../clipboard';

interface PolicyDiffProofProps {
  runResult: RunResult | null;
}

type PaneTab = 'proof_diff' | 'governance' | 'telemetry';

interface ReVerifyState {
  runId: string;
  mode: 'original' | 'tampered';
  report: ProofVerificationReport;
}

function downloadBlob(content: string, type: string, filename: string): void {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  // Defer revocation so Safari/Firefox finish starting the download
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export const PolicyDiffProof: React.FC<PolicyDiffProofProps> = ({ runResult }) => {
  const [activeTab, setActiveTab] = useState<PaneTab>('proof_diff');
  const [copiedDiff, setCopiedDiff] = useState<'idle' | 'copied' | 'failed'>('idle');
  const [reVerify, setReVerify] = useState<ReVerifyState | null>(null);
  const [reVerifying, setReVerifying] = useState(false);

  if (!runResult) {
    return (
      <section className="pane" aria-label="Policy Diff and Verification Proof">
        <div className="pane-header">
          <div className="pane-title">
            <Award size={16} className="text-emerald" />
            <span>Policy Diff, Governance &amp; Telemetry</span>
          </div>
          <span className="badge badge-muted">Baseline Ready</span>
        </div>
        <div className="empty-state">
          Click <strong>Neutralize Attack Path</strong> to generate the least-privilege policy diff, SHA-256 Proof Certificate, Executive Governance Report, and CEGAR Convergence Telemetry.
        </div>
      </section>
    );
  }

  const governance = generateGovernanceReport(runResult);
  const telemetry = computeCegarTelemetry(runResult);
  const maxHistCount = Math.max(1, ...telemetry.latencyHistogram.map((b) => b.count));

  const handleExportProof = () => {
    // VERIFIED runs export a self-contained portable proof anyone can re-verify offline
    const payload = buildPortableProof(runResult) ?? runResult.unsatCore ?? runResult;
    downloadBlob(JSON.stringify(payload, null, 2), 'application/json', `sentineldag-proof-${runResult.runId}.json`);
  };

  const handleReVerify = async (mode: 'original' | 'tampered') => {
    const portable = buildPortableProof(runResult);
    if (!portable) return;
    setReVerifying(true);
    try {
      // JSON round-trip = exactly what a downloaded file contains
      const fileContents = JSON.parse(
        JSON.stringify(mode === 'tampered' ? tamperPortableProof(portable) : portable)
      ) as unknown;
      const report = await verifyPortableProof(fileContents);
      setReVerify({ runId: runResult.runId, mode, report });
    } finally {
      setReVerifying(false);
    }
  };

  const activeReVerify = reVerify && reVerify.runId === runResult.runId ? reVerify : null;

  const handleDownloadGovernance = () => {
    const md = formatGovernanceMarkdown(governance);
    downloadBlob(md, 'text/markdown', `sentineldag-governance-report-${runResult.runId}.md`);
  };

  const handleCopyPatchedDiff = async () => {
    const header = `# SentinelDAG Least-Privilege Policy Diff (${runResult.scenarioName} | ${runResult.status})`;
    const body = runResult.diffLines
      .map((line) => `${line.type === 'added' ? '+' : line.type === 'removed' ? '-' : ' '} ${line.text}`)
      .join('\n');
    const fullDiff = `${header}\n${body}`;
    const ok = await copyTextToClipboard(fullDiff);
    setCopiedDiff(ok ? 'copied' : 'failed');
    setTimeout(() => setCopiedDiff('idle'), 2000);
  };

  return (
    <section className="pane" aria-label="Policy Diff and Verification Proof">
      <div className="pane-header">
        <div className="pane-title">
          {runResult.status === 'VERIFIED' ? (
            <Award size={16} className="text-emerald shrink-0" />
          ) : (
            <AlertTriangle size={16} className="text-amber shrink-0" />
          )}
          <span>Policy Diff, Governance &amp; Telemetry</span>
        </div>
        <div className="header-actions">
          <button type="button" className="btn-secondary btn-sm" onClick={handleExportProof}>
            <Download size={13} />
            Export Proof
          </button>
        </div>
      </div>

      <div className="pane-tabs" role="tablist" aria-label="Result Views">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'proof_diff'}
          className={`pane-tab ${activeTab === 'proof_diff' ? 'active' : ''}`}
          onClick={() => setActiveTab('proof_diff')}
        >
          <Award size={13} /> Proof &amp; Diff
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'governance'}
          className={`pane-tab ${activeTab === 'governance' ? 'active' : ''}`}
          onClick={() => setActiveTab('governance')}
        >
          <FileText size={13} /> Governance Report
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'telemetry'}
          className={`pane-tab ${activeTab === 'telemetry' ? 'active' : ''}`}
          onClick={() => setActiveTab('telemetry')}
        >
          <BarChart3 size={13} /> CEGAR Telemetry
        </button>
      </div>

      {activeTab === 'proof_diff' && (
        <>
          {runResult.proof && (
            <div className="proof-card">
              <div className="proof-header">
                <span className="badge badge-emerald">FORMALLY VERIFIED</span>
                <span className="muted-xs mono-sm">{runResult.proof.certificateId}</span>
              </div>
              <div className="metrics-grid">
                <div className="metric-box">
                  <div className="metric-label">Attack Paths</div>
                  <div className="metric-val">
                    {runResult.proof.attackPathsBefore} &rarr;{' '}
                    <span className="text-emerald">{runResult.proof.attackPathsAfter}</span>
                  </div>
                </div>
                <div className="metric-box">
                  <div className="metric-label">Workload Liveness</div>
                  <div className="metric-val text-emerald">
                    {Math.round(runResult.proof.workloadPassRate * 100)}% ({runResult.proof.passedWorkloads}/
                    {runResult.proof.totalWorkloads})
                  </div>
                </div>
                <div className="metric-box">
                  <div className="metric-label">CEGAR Rounds</div>
                  <div className="metric-val">
                    {runResult.proof.cegarRounds}
                    {runResult.cacheHit ? ' (Cache Hit)' : ''}
                  </div>
                </div>
                <div className="metric-box">
                  <div className="metric-label">Measured Time</div>
                  <div className="metric-val">{runResult.totalDurationMs.toFixed(1)} ms</div>
                </div>
              </div>
              <div className="sha-row">
                <span className="muted-xs">SHA-256 Proof:</span>
                <code className="mono-xs">{runResult.proof.sha256}</code>
              </div>
              <div className="cli-row">
                <Terminal size={12} className="text-cyan shrink-0" />
                <code className="mono-xs">{runResult.proof.cliVerifyCommand}</code>
              </div>
              <div className="reverify-actions">
                <button
                  type="button"
                  className="btn-secondary btn-sm"
                  disabled={reVerifying}
                  onClick={() => handleReVerify('original')}
                  title="Re-check this proof from scratch: recompute SHA-256 and re-run the attack-graph and workload checks"
                >
                  <ShieldCheck size={13} className="text-emerald" />
                  Re-Verify Proof
                </button>
                <button
                  type="button"
                  className="btn-secondary btn-sm"
                  disabled={reVerifying}
                  onClick={() => handleReVerify('tampered')}
                  title="Simulate an attacker editing the verified policy (strip boundary + wildcard grant) and re-verify"
                >
                  <ShieldX size={13} className="text-crimson" />
                  Tamper Test
                </button>
              </div>
              {activeReVerify && (
                <div
                  className={`reverify-panel ${activeReVerify.report.valid ? 'reverify-valid' : 'reverify-invalid'}`}
                  data-testid="reverify-panel"
                >
                  <div className="reverify-head">
                    <span className={`badge ${activeReVerify.report.valid ? 'badge-emerald' : 'badge-crimson'}`}>
                      {activeReVerify.report.valid ? 'INDEPENDENTLY RE-VERIFIED' : 'PROOF REJECTED'}
                    </span>
                    <span className="muted-xs">
                      {activeReVerify.mode === 'tampered' ? 'Tampered copy' : 'Exported proof'} ·{' '}
                      {activeReVerify.report.durationMs.toFixed(1)} ms measured
                    </span>
                  </div>
                  <ul className="compact-list">
                    {activeReVerify.report.checks.map((c) => (
                      <li key={c.id} className="reverify-check">
                        {c.passed ? (
                          <Check size={13} className="text-emerald shrink-0" />
                        ) : (
                          <AlertTriangle size={13} className="text-crimson shrink-0" />
                        )}
                        <div>
                          <div className="workload-name">{c.label}</div>
                          <div className="muted-xs">{c.detail}</div>
                        </div>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}

          {runResult.status === 'FAILED' && (
            <div className="unsat-card">
              <div className="proof-header">
                <span className="badge badge-crimson">EXECUTION HALTED — FAILED</span>
                <span className="muted-xs">{runResult.circuitBreakerState} Breaker</span>
              </div>
              <p className="unsat-desc">
                {runResult.guardrailEvents[0]?.detail ??
                  runResult.spans[runResult.spans.length - 1]?.message ??
                  'Run halted before policy remediation.'}
              </p>
              {runResult.guardrailEvents.length > 0 && (
                <ul className="compact-list">
                  {runResult.guardrailEvents.map((ev) => (
                    <li key={ev.id} className="callout callout-crimson">
                      <strong>[{ev.category}]</strong> {ev.detail}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}

          {runResult.unsatCore && (
            <div className="unsat-card">
              <div className="proof-header">
                <span className="badge badge-crimson">CIRCUIT BREAKER OPEN — UNSAT</span>
                <span className="muted-xs">{runResult.cegarRounds} rounds</span>
              </div>
              <p className="unsat-desc">{runResult.unsatCore.explanation}</p>
              <div className="subpanel-title">Minimal Conflict Set (UNSAT Core)</div>
              <ul className="compact-list">
                {runResult.unsatCore.minimalConflicts.map((c) => (
                  <li key={c.workloadContractId} className="callout callout-amber">
                    <strong>{c.workloadContractId}</strong> &harr;{' '}
                    <span className="text-crimson">{c.escalationRuleId}</span>
                    <div className="muted-xs">{c.reason}</div>
                  </li>
                ))}
              </ul>
              <div className="muted-xs">
                <strong>Remediation Escalation:</strong> {runResult.unsatCore.recommendedEscalation}
              </div>
            </div>
          )}

          <div className="diff-container">
            <div className="diff-header-row">
              <div className="subpanel-title" style={{ marginBottom: 0 }}>
                Least-Privilege Policy Diff ({runResult.diffLines.filter((d) => d.type === 'added').length}+ /{' '}
                {runResult.diffLines.filter((d) => d.type === 'removed').length}-)
              </div>
              <button
                type="button"
                className="btn-secondary btn-sm"
                onClick={handleCopyPatchedDiff}
                disabled={runResult.diffLines.length === 0}
              >
                {copiedDiff === 'copied' ? (
                  <Check size={13} className="text-emerald" />
                ) : copiedDiff === 'failed' ? (
                  <AlertTriangle size={13} className="text-amber" />
                ) : (
                  <Copy size={13} />
                )}
                {copiedDiff === 'copied'
                  ? 'Copied!'
                  : copiedDiff === 'failed'
                    ? 'Copy blocked by browser'
                    : 'Copy Patched Policy Diff'}
              </button>
            </div>
            <div className="diff-scroll">
              {runResult.diffLines.map((line, i) => (
                <div key={i} className={`diff-line diff-${line.type}`}>
                  <span className="diff-gutter">
                    {line.type === 'added' ? '+' : line.type === 'removed' ? '-' : ' '}
                  </span>
                  <span className="diff-text">{line.text}</span>
                </div>
              ))}
            </div>
          </div>
        </>
      )}

      {activeTab === 'governance' && (
        <div className="proof-card">
          <div className="proof-header">
            <span className="badge badge-cyan">EXECUTIVE GOVERNANCE SUMMARY</span>
            <button type="button" className="btn-secondary btn-sm" onClick={handleDownloadGovernance}>
              <Download size={12} /> Download Report (.md)
            </button>
          </div>
          <div className="metrics-grid">
            <div className="metric-box">
              <div className="metric-label">Crown-Jewel Reachability</div>
              <div className="metric-val">
                {governance.crownJewelReachabilityBefore} &rarr;{' '}
                <span className={governance.crownJewelReachabilityAfter === 0 ? 'text-emerald' : 'text-amber'}>
                  {governance.crownJewelReachabilityAfter}
                </span>
              </div>
            </div>
            <div className="metric-box">
              <div className="metric-label">Blast-Radius Reduction</div>
              <div className={`metric-val ${governance.blastRadiusReductionPct === 100 && governance.status === 'VERIFIED' ? 'text-emerald' : 'text-amber'}`}>
                {governance.blastRadiusReductionPct}%
              </div>
            </div>
            <div className="metric-box">
              <div className="metric-label">Service Regressions</div>
              <div className={`metric-val ${governance.businessCriticalRegressions === 0 && governance.status === 'VERIFIED' ? 'text-emerald' : 'text-crimson'}`}>
                {governance.businessCriticalRegressions} ({governance.workloadsPassedAfter}/{governance.totalWorkloads} green)
              </div>
            </div>
            <div className="metric-box">
              <div className="metric-label">Guardrail Interceptions</div>
              <div className="metric-val">{governance.guardrailBlocks}</div>
            </div>
          </div>
          <div className="stage-banner">{governance.executiveSummary}</div>
          {governance.proofSha256 && (
            <div className="sha-row">
              <span className="muted-xs">Audit Hash:</span>
              <code className="mono-xs">{governance.proofSha256}</code>
            </div>
          )}
        </div>
      )}

      {activeTab === 'telemetry' && (
        <div className="proof-card">
          <div className="proof-header">
            <span className="badge badge-cyan">FORMAL CEGAR CONVERGENCE TELEMETRY</span>
            <span className="muted-xs">
              {telemetry.totalIterations} round(s) · {telemetry.totalDurationMs.toFixed(2)} ms
            </span>
          </div>

          <div className="subpanel-title">Counterexample Trace Diffs (Per Round)</div>
          <ul className="compact-list">
            {telemetry.counterexampleDiffs.map((d) => (
              <li key={d.round} className="workload-item">
                <span className="pill-cyan">R{d.round}</span>
                <div>
                  <div className="workload-name">
                    Paths: {d.attackPathsBefore} &rarr; {d.attackPathsAfter} ({d.deltaAttackPaths >= 0 ? `+${d.deltaAttackPaths}` : d.deltaAttackPaths}) · Workloads: {d.workloadsPassed}/{d.totalWorkloads}
                  </div>
                  <div className="muted-xs">
                    <strong>{d.counterexampleType}:</strong> {d.summary}
                  </div>
                </div>
              </li>
            ))}
          </ul>

          <div className="subpanel-title">
            Policy-Evaluation Latency Histogram ({telemetry.totalMeasuredSpans} measured spans · mean {telemetry.meanSpanLatencyMs} ms · p95 {telemetry.p95SpanLatencyMs} ms)
          </div>
          <div className="hist-list">
            {telemetry.latencyHistogram.map((bucket) => (
              <div key={bucket.label} className="hist-row">
                <span className="hist-label">{bucket.label}</span>
                <div className="hist-track">
                  <div
                    className="hist-fill"
                    style={{ width: `${Math.round((bucket.count / maxHistCount) * 100)}%` }}
                  />
                </div>
                <span className="hist-count">{bucket.count}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
};
