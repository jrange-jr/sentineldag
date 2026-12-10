import React from 'react';
import { ShieldAlert, ShieldCheck, ArrowRight, CheckCircle2, XCircle } from 'lucide-react';
import type { RoundSnapshot } from '../../core/types';

interface AttackGraphViewProps {
  snapshots: RoundSnapshot[];
  selectedRoundIdx: number;
  onSelectRound: (idx: number) => void;
}

export const AttackGraphView: React.FC<AttackGraphViewProps> = ({
  snapshots,
  selectedRoundIdx,
  onSelectRound,
}) => {
  const snapshot = snapshots[selectedRoundIdx];

  if (!snapshot) {
    return (
      <section className="pane" aria-label="Attack Path Graph">
        <div className="pane-header">
          <div className="pane-title">
            <ShieldAlert size={16} className="text-cyan" />
            <span>Attack-Path &amp; Workload Graph</span>
          </div>
          <span className="badge badge-muted">Idle</span>
        </div>
        <div className="empty-state">
          Click <strong>Run CEGAR Swarm</strong> to visualize multi-hop privilege escalation paths and workload liveness contracts.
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

  // Compute clean deterministic SVG coordinates
  const coords = new Map<string, { x: number; y: number }>();
  const placeColumn = (list: typeof graphAnalysis.nodes, x: number, height: number) => {
    const count = Math.max(1, list.length);
    list.forEach((n, idx) => {
      const y = ((idx + 1) / (count + 1)) * height;
      coords.set(n.id, { x, y });
    });
  };
  const svgHeight = Math.max(260, Math.max(entryNodes.length, midNodes.length, targetNodes.length) * 68);
  placeColumn(entryNodes, 76, svgHeight);
  placeColumn(midNodes, 280, svgHeight);
  placeColumn(targetNodes, 484, svgHeight);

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
            const midX = (from.x + to.x) / 2;
            const midY = (from.y + to.y) / 2 - 9;
            return (
              <g key={edge.id}>
                <line
                  x1={from.x + 68}
                  y1={from.y}
                  x2={to.x - 70}
                  y2={to.y}
                  stroke="#ef4444"
                  strokeWidth={2}
                  strokeDasharray="6 3"
                  markerEnd="url(#arrow-red)"
                />
                <text x={midX} y={midY} textAnchor="middle" className="edge-label edge-label-red">
                  {edge.label.length > 20 ? `${edge.label.slice(0, 19)}…` : edge.label}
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
            return (
              <g key={edge.id}>
                <line
                  x1={from.x + 68}
                  y1={from.y}
                  x2={to.x - 70}
                  y2={to.y}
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
