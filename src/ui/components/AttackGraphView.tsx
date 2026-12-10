import React from 'react';
import { ShieldAlert, ShieldCheck, ArrowRight, CheckCircle2, XCircle, Ban } from 'lucide-react';
import type { GraphEdge, RoundSnapshot, RunResult } from '../../core/types';

interface AttackGraphViewProps {
  snapshots: RoundSnapshot[];
  selectedRoundIdx: number;
  onSelectRound: (idx: number) => void;
  runStatus?: RunResult['status'];
}

function buildEdgeCurve(
  from: { x: number; y: number },
  to: { x: number; y: number },
  pairIndex: number,
  pairTotal: number,
  hasMidColumn: boolean
): { d: string; labelX: number; labelY: number } {
  const sameColumn = Math.abs(from.x - to.x) < 10;
  if (sameColumn) {
    // Route same-column hops out to the right margin smoothly
    const startX = from.x + 68;
    const endX = to.x + 68;
    const bulge = 46 + pairIndex * 22;
    const cx = Math.max(startX, endX) + bulge;
    const cy = (from.y + to.y) / 2;
    return {
      d: `M ${startX} ${from.y} Q ${cx} ${cy} ${endX} ${to.y}`,
      labelX: (startX + 2 * cx + endX) / 4,
      labelY: (from.y + 2 * cy + to.y) / 4,
    };
  }

  const forward = to.x > from.x;
  const startX = forward ? from.x + 68 : from.x - 68;
  const endX = forward ? to.x - 70 : to.x + 70;
  const midX = (startX + endX) / 2;

  // Spread parallel edges symmetrically + arch long Entry->Admin edges clear of mid-column nodes
  const centeredOffset = (pairIndex - (pairTotal - 1) / 2) * 34;
  const spansMid = hasMidColumn && Math.abs(to.x - from.x) > 250;
  const archOffset = spansMid && pairTotal === 1 ? -46 : spansMid ? centeredOffset - 28 : centeredOffset;

  const cx = midX;
  const cy = (from.y + to.y) / 2 + archOffset;

  return {
    d: `M ${startX} ${from.y} Q ${cx} ${cy} ${endX} ${to.y}`,
    labelX: (startX + 2 * cx + endX) / 4,
    labelY: (from.y + 2 * cy + to.y) / 4 - 4,
  };
}

export const AttackGraphView: React.FC<AttackGraphViewProps> = ({
  snapshots,
  selectedRoundIdx,
  onSelectRound,
  runStatus,
}) => {
  const snapshot = snapshots[selectedRoundIdx];

  if (!snapshot) {
    const isFailed = runStatus === 'FAILED';
    return (
      <section className="pane" aria-label="Attack Path Graph">
        <div className="pane-header">
          <div className="pane-title">
            {isFailed ? (
              <Ban size={16} className="text-crimson shrink-0" />
            ) : (
              <ShieldAlert size={16} className="text-cyan shrink-0" />
            )}
            <span>Attack-Path &amp; Workload Graph</span>
          </div>
          <div className="header-actions">
            <span className={`badge ${isFailed ? 'badge-crimson' : 'badge-muted'}`}>
              {isFailed ? 'Blocked by Guardrail' : 'Ready'}
            </span>
          </div>
        </div>
        <div className="empty-state">
          {isFailed
            ? 'InputGuardrail blocked this malformed payload before graph construction. Fix the JSON structure or switch back to a stress-test preset.'
            : 'Select a preset or edit Custom Policy JSON, then click Neutralize Attack Path to trace multi-hop escalation chains.'}
        </div>
      </section>
    );
  }

  const { graphAnalysis, workloadResults, counterexample } = snapshot;
  const attackEdges = graphAnalysis.edges.filter((e) => e.severity !== 'WORKLOAD');
  const workloadEdges = graphAnalysis.edges.filter((e) => e.severity === 'WORKLOAD');

  const entryNodes = graphAnalysis.nodes.filter((n) => n.kind === 'ENTRY');
  const midNodes = graphAnalysis.nodes.filter((n) => n.kind === 'INTERMEDIATE');
  const targetNodes = graphAnalysis.nodes.filter(
    (n) => n.kind === 'TARGET_ADMIN' || n.kind === 'WORKLOAD'
  );

  const coords = new Map<string, { x: number; y: number }>();
  const placeColumn = (list: typeof graphAnalysis.nodes, x: number, height: number) => {
    const count = Math.max(1, list.length);
    list.forEach((n, idx) => {
      const y = ((idx + 1) / (count + 1)) * height;
      coords.set(n.id, { x, y });
    });
  };
  const svgHeight = Math.max(270, Math.max(entryNodes.length, midNodes.length, targetNodes.length) * 68);
  placeColumn(entryNodes, 76, svgHeight);
  placeColumn(midNodes, 280, svgHeight);
  placeColumn(targetNodes, 484, svgHeight);

  // Group parallel edges per (from, to) pair for clean quadratic Bezier separation
  const edgeGroups = new Map<string, GraphEdge[]>();
  for (const e of [...attackEdges, ...workloadEdges]) {
    const key = `${e.from}::${e.to}`;
    const arr = edgeGroups.get(key) ?? [];
    arr.push(e);
    edgeGroups.set(key, arr);
  }

  const isVerifiedRound = graphAnalysis.paths.length === 0 && workloadResults.every((w) => w.passed);

  return (
    <section className="pane" aria-label="Attack Path Graph">
      <div className="pane-header">
        <div className="pane-title">
          {isVerifiedRound ? (
            <ShieldCheck size={16} className="text-emerald shrink-0" />
          ) : (
            <ShieldAlert size={16} className="text-crimson shrink-0" />
          )}
          <span>Attack-Path &amp; Workload Graph</span>
        </div>
        <div className="header-actions">
          <span className={`badge ${isVerifiedRound ? 'badge-emerald' : 'badge-crimson'}`}>
            {graphAnalysis.paths.length} Attack Path{graphAnalysis.paths.length === 1 ? '' : 's'}
          </span>
        </div>
      </div>

      <div className="round-scrubber" role="tablist" aria-label="CEGAR Rounds">
        {snapshots.map((snap, idx) => (
          <button
            key={snap.round}
            type="button"
            role="tab"
            aria-selected={idx === selectedRoundIdx}
            className={`round-pill ${idx === selectedRoundIdx ? 'active' : ''}`}
            onClick={() => onSelectRound(idx)}
          >
            R{snap.round}
            {snap.graphAnalysis.paths.length === 0 && snap.workloadResults.every((w) => w.passed)
              ? ' ✓'
              : snap.counterexample
                ? ` (${snap.counterexample.type === 'LIVENESS' ? 'Liv' : 'Sec'})`
                : ''}
          </button>
        ))}
      </div>

      <div className="stage-banner">
        <strong>{snapshot.stageLabel}</strong>
      </div>

      <div className="svg-frame">
        <svg viewBox={`0 0 560 ${svgHeight}`} className="graph-svg" role="img" aria-label="Privilege escalation graph">
          <defs>
            <marker id="arrow-red" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#ef4444" />
            </marker>
            <marker id="arrow-green" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#10b981" />
            </marker>
            <marker id="arrow-amber" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#f59e0b" />
            </marker>
          </defs>

          {attackEdges.map((edge) => {
            const from = coords.get(edge.from);
            const to = coords.get(edge.to);
            if (!from || !to) return null;
            const group = edgeGroups.get(`${edge.from}::${edge.to}`) ?? [edge];
            const pairIndex = group.indexOf(edge);
            const curve = buildEdgeCurve(from, to, pairIndex, group.length, midNodes.length > 0);
            return (
              <g key={edge.id}>
                <title>{`${edge.from} -> ${edge.action} -> ${edge.to}`}</title>
                <path
                  d={curve.d}
                  fill="none"
                  stroke="#ef4444"
                  strokeWidth={2}
                  strokeDasharray="6 3"
                  markerEnd="url(#arrow-red)"
                />
                <text x={curve.labelX} y={curve.labelY} textAnchor="middle" className="edge-label edge-label-red">
                  {edge.label.length > 22 ? `${edge.label.slice(0, 21)}…` : edge.label}
                </text>
              </g>
            );
          })}

          {workloadEdges.map((edge) => {
            const from = coords.get(edge.from);
            const to = coords.get(edge.to);
            if (!from || !to) return null;
            const wcId = edge.id.replace(/^wc-edge-/, '');
            const wcResult = workloadResults.find((w) => w.contractId === wcId);
            const passed = wcResult ? wcResult.passed : true;
            const stroke = passed ? '#10b981' : '#f59e0b';
            const group = edgeGroups.get(`${edge.from}::${edge.to}`) ?? [edge];
            const pairIndex = group.indexOf(edge);
            const curve = buildEdgeCurve(from, to, pairIndex, group.length, midNodes.length > 0);
            return (
              <g key={edge.id}>
                <title>{`Workload: ${edge.action} on ${edge.resource}`}</title>
                <path
                  d={curve.d}
                  fill="none"
                  stroke={stroke}
                  strokeWidth={1.7}
                  strokeDasharray={passed ? undefined : '4 4'}
                  markerEnd={passed ? 'url(#arrow-green)' : 'url(#arrow-amber)'}
                />
              </g>
            );
          })}

          {graphAnalysis.nodes.map((node) => {
            const pos = coords.get(node.id);
            if (!pos) return null;
            const nodeClass =
              node.kind === 'TARGET_ADMIN'
                ? 'node-admin'
                : node.kind === 'ENTRY'
                  ? 'node-entry'
                  : node.kind === 'WORKLOAD'
                    ? 'node-workload'
                    : 'node-mid';
            return (
              <g key={node.id} transform={`translate(${pos.x - 68}, ${pos.y - 17})`}>
                <title>{node.id}</title>
                <rect width="136" height="34" rx="6" className={`graph-node ${nodeClass}`} />
                <text x="68" y="21" textAnchor="middle" className="node-text">
                  {node.label.length > 20 ? `${node.label.slice(0, 19)}…` : node.label}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {counterexample && (
        <div className={`callout ${counterexample.type === 'LIVENESS' ? 'callout-amber' : 'callout-crimson'}`}>
          <strong>{counterexample.type} Counterexample:</strong> {counterexample.summary}
        </div>
      )}

      {graphAnalysis.paths.length > 0 && (
        <div className="subpanel">
          <div className="subpanel-title">Active Multi-Hop Attack Chains</div>
          <ul className="compact-list">
            {graphAnalysis.paths.slice(0, 4).map((p) => (
              <li key={p.id} className="path-item">
                <span className="pill-crimson">{p.severity}</span>
                <span className="mono-sm">
                  {p.hops.map((h, i) => (
                    <React.Fragment key={`${p.id}-${i}`}>
                      {i === 0 && <span>{h.from}</span>}
                      <ArrowRight size={11} className="inline-icon" />
                      <span className="text-amber">{h.escalationRuleId}</span>
                      <ArrowRight size={11} className="inline-icon" />
                      <span>{h.to}</span>
                    </React.Fragment>
                  ))}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="subpanel">
        <div className="subpanel-title">
          Workload Liveness Contracts ({workloadResults.filter((w) => w.passed).length}/{workloadResults.length})
        </div>
        <ul className="compact-list">
          {workloadResults.map((w) => (
            <li key={w.contractId} className="workload-item">
              {w.passed ? (
                <CheckCircle2 size={14} className="text-emerald shrink-0" />
              ) : (
                <XCircle size={14} className="text-amber shrink-0" />
              )}
              <div>
                <div className="workload-name">{w.description}</div>
                <div className="muted-xs">{w.reason}</div>
              </div>
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
};
