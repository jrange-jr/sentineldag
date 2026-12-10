import React, { useState } from 'react';
import { Activity, Download, ShieldAlert } from 'lucide-react';
import type { DagNodeId, GuardrailEvent, RunResult, TraceSpan } from '../../core/types';

interface DagTraceInspectorProps {
  runResult: RunResult | null;
  liveSpans: TraceSpan[];
  running: boolean;
}

const DAG_LAYOUT: Array<{ id: DagNodeId; label: string; x: number; y: number }> = [
  { id: 'InputGuardrail', label: 'Guardrail', x: 55, y: 38 },
  { id: 'Planner', label: 'Planner', x: 170, y: 38 },
  { id: 'AttackGraphWorker', label: 'AttackGraph', x: 290, y: 18 },
  { id: 'WorkloadContractWorker', label: 'WorkloadCheck', x: 290, y: 58 },
  { id: 'PolicySynthesizer', label: 'Synthesizer', x: 410, y: 38 },
  { id: 'FormalVerifier', label: 'FormalVerifier', x: 410, y: 108 },
  { id: 'CircuitBreaker', label: 'CircuitBreaker', x: 170, y: 108 },
  { id: 'UnsatCoreAnalyzer', label: 'UNSAT Core', x: 55, y: 108 },
  { id: 'ProofEmitter', label: 'ProofEmitter', x: 290, y: 108 },
];

const DAG_LINKS: Array<[DagNodeId, DagNodeId]> = [
  ['InputGuardrail', 'Planner'],
  ['Planner', 'AttackGraphWorker'],
  ['Planner', 'WorkloadContractWorker'],
  ['AttackGraphWorker', 'PolicySynthesizer'],
  ['WorkloadContractWorker', 'PolicySynthesizer'],
  ['PolicySynthesizer', 'FormalVerifier'],
  ['FormalVerifier', 'ProofEmitter'],
  ['FormalVerifier', 'CircuitBreaker'],
  ['CircuitBreaker', 'Planner'],
  ['CircuitBreaker', 'UnsatCoreAnalyzer'],
];

export const DagTraceInspector: React.FC<DagTraceInspectorProps> = ({
  runResult,
  liveSpans,
  running,
}) => {
  const [selectedSpanId, setSelectedSpanId] = useState<string | null>(null);
  const spans = runResult?.spans ?? liveSpans;
  const guardrailEvents: GuardrailEvent[] = runResult?.guardrailEvents ?? [];
  const activeSpan =
    (selectedSpanId ? spans.find((s) => s.spanId === selectedSpanId) : undefined) ??
    spans[spans.length - 1] ??
    null;

  const nodeStatusMap = new Map<DagNodeId, string>();
  for (const sp of spans) {
    nodeStatusMap.set(sp.nodeId, sp.status);
  }

  const handleExportTrace = () => {
    if (!runResult) return;
    const blob = new Blob([JSON.stringify(runResult, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentineldag-trace-${runResult.runId}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const statusLabel = running
    ? 'Thinking...'
    : runResult?.status === 'VERIFIED'
      ? 'Verified'
      : runResult?.status === 'UNSAT_ESCALATED'
        ? 'UNSAT'
        : runResult?.status === 'FAILED'
          ? 'Halted'
          : runResult?.status === 'CRASHED_CHECKPOINT_SAVED'
            ? 'Paused'
            : 'Idle';

  const statusBadgeClass = running
    ? 'badge-amber'
    : runResult?.status === 'VERIFIED'
      ? 'badge-emerald'
      : runResult?.status === 'UNSAT_ESCALATED' || runResult?.status === 'FAILED'
        ? 'badge-crimson'
        : 'badge-muted';

  return (
    <section className="pane" aria-label="Execution Trace Inspector">
      <div className="pane-header">
        <div className="pane-title">
          <Activity size={16} className="text-cyan shrink-0" />
          <span>DAG State-Graph &amp; Trace Inspector</span>
        </div>
        <div className="header-actions">
          <span className={`badge ${statusBadgeClass}`} data-testid="trace-status-pill">
            {statusLabel}
          </span>
          {runResult && (
            <button type="button" className="btn-secondary btn-sm" onClick={handleExportTrace}>
              <Download size={13} />
              Trace JSON
            </button>
          )}
        </div>
      </div>

      <div className="dag-canvas">
        <svg viewBox="0 0 470 140" className="dag-svg" role="img" aria-label="Multi-agent DAG topology">
          {DAG_LINKS.map(([fromId, toId]) => {
            const a = DAG_LAYOUT.find((n) => n.id === fromId)!;
            const b = DAG_LAYOUT.find((n) => n.id === toId)!;
            const visited = nodeStatusMap.has(fromId) && nodeStatusMap.has(toId);
            return (
              <line
                key={`${fromId}->${toId}`}
                x1={a.x}
                y1={a.y}
                x2={b.x}
                y2={b.y}
                stroke={visited ? '#38bdf8' : '#2c3952'}
                strokeWidth={visited ? 1.8 : 1.2}
                strokeDasharray={fromId === 'CircuitBreaker' && toId === 'Planner' ? '4 3' : undefined}
              />
            );
          })}

          {DAG_LAYOUT.map((node) => {
            const st = nodeStatusMap.get(node.id);
            const cls =
              st === 'BLOCKED' || st === 'FAILED'
                ? 'dag-node-red'
                : st === 'RETRIED' || st === 'FALLBACK' || st === 'WARN' || st === 'RESUMED'
                  ? 'dag-node-amber'
                  : st === 'OK'
                    ? 'dag-node-ok'
                    : 'dag-node-idle';
            return (
              <g key={node.id} transform={`translate(${node.x - 44}, ${node.y - 13})`}>
                <rect width="88" height="26" rx="6" className={`dag-node ${cls}`} />
                <text x="44" y="16" textAnchor="middle" className="dag-node-text">
                  {node.label}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {guardrailEvents.length > 0 && (
        <div className="callout callout-crimson">
          <div className="callout-title">
            <ShieldAlert size={14} />
            <span>Guardrail Triggered ({guardrailEvents.length})</span>
          </div>
          {guardrailEvents.map((ev) => (
            <div key={ev.id} className="muted-xs">
              <strong>[{ev.category}]</strong> {ev.detail}
            </div>
          ))}
        </div>
      )}

      <div className="trace-list" aria-label="Execution Spans">
        {spans.length === 0 ? (
          <div className="empty-state">
            {running ? 'Executing DAG...' : 'No trace spans recorded yet.'}
          </div>
        ) : (
          spans.map((span) => (
            <button
              key={span.spanId}
              type="button"
              className={`trace-row ${activeSpan?.spanId === span.spanId ? 'selected' : ''}`}
              onClick={() => setSelectedSpanId(span.spanId)}
            >
              <div className="trace-row-top">
                <span className={`status-pill status-${span.status.toLowerCase()}`}>{span.status}</span>
                <span className="trace-node">{span.nodeId}</span>
                <span className="trace-round">R{span.round}</span>
                {span.cacheHit && <span className="pill-cyan">CACHE HIT</span>}
                <span className="trace-ms">{span.durationMs.toFixed(2)} ms</span>
              </div>
              <div className="trace-msg">{span.message}</div>
            </button>
          ))
        )}
      </div>

      {activeSpan && (
        <div className="span-detail">
          <div className="subpanel-title">
            Span Payload — {activeSpan.nodeId} ({activeSpan.spanId})
          </div>
          <pre className="json-box">
            {JSON.stringify(
              {
                round: activeSpan.round,
                status: activeSpan.status,
                durationMs: activeSpan.durationMs,
                checkpointId: activeSpan.checkpointId ?? null,
                spanHash: activeSpan.spanHash.slice(0, 20) + '...',
                input: activeSpan.inputSummary,
                output: activeSpan.outputSummary,
              },
              null,
              2
            )}
          </pre>
        </div>
      )}
    </section>
  );
};
