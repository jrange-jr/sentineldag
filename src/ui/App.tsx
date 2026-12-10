import React, { useEffect, useMemo, useState } from 'react';
import { Play, KeyRound, Database, Trash2, Zap, FileCode2, Shield } from 'lucide-react';
import { findAttackPaths } from '../core/attackGraph';
import { validateAndSanitizeBundle } from '../core/guardrails';
import {
  parseCustomPolicyInput,
  SAMPLE_RAW_AWS_IAM_JSON,
  SAMPLE_RAW_K8S_RBAC_YAML,
  type DetectedCustomFormat,
} from '../core/rawPolicyParser';
import { getScenarioById, listScenarioMeta } from '../core/scenarios';
import { evaluateWorkloadContracts } from '../core/verifier';
import type {
  ChaosFaultMode,
  EpisodicPattern,
  ProviderMode,
  RoundSnapshot,
  RunResult,
  TraceSpan,
} from '../core/types';
import { runtimeBridge, type RuntimeInfo } from './runtimeBridge';
import { AttackGraphView } from './components/AttackGraphView';
import { DagTraceInspector } from './components/DagTraceInspector';
import { PolicyDiffProof } from './components/PolicyDiffProof';

const SCENARIOS_META = listScenarioMeta();

const CHAOS_OPTIONS: Array<{ id: ChaosFaultMode; label: string }> = [
  { id: 'none', label: 'Chaos: Off' },
  { id: 'timeout', label: 'Timeout Retry' },
  { id: 'malformed_schema', label: 'Schema Fallback' },
  { id: 'rate_limit_429', label: '429 Backoff' },
  { id: 'mid_run_crash', label: 'Crash & WAL Resume' },
];

export const App: React.FC = () => {
  const [selectedScenarioId, setSelectedScenarioId] = useState<string>(SCENARIOS_META[0]!.id);
  const [workspaceTab, setWorkspaceTab] = useState<'presets' | 'custom'>('presets');
  const [chaosMode, setChaosMode] = useState<ChaosFaultMode>('none');
  const [providerMode, setProviderMode] = useState<ProviderMode>('local_deterministic');
  const [geminiApiKey, setGeminiApiKey] = useState<string>('');
  const [showByokModal, setShowByokModal] = useState(false);
  const [customJsonText, setCustomJsonText] = useState<string>(() =>
    JSON.stringify(getScenarioById('aws-cicd-escalation'), null, 2)
  );
  const [customError, setCustomError] = useState<string | null>(null);

  const [runtimeInfo, setRuntimeInfo] = useState<RuntimeInfo>({
    runtimeKind: 'browser-wasm-free',
    storageLabel: 'Initializing...',
  });
  const [running, setRunning] = useState(false);
  const [liveSpans, setLiveSpans] = useState<TraceSpan[]>([]);
  const [runResult, setRunResult] = useState<RunResult | null>(null);
  const [selectedRoundIdx, setSelectedRoundIdx] = useState(0);
  const [patterns, setPatterns] = useState<EpisodicPattern[]>([]);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  // Instant above-the-fold Round 0 attack-graph baseline + live raw IAM JSON / K8s YAML preview
  const customPreview = useMemo<{
    snapshots: RoundSnapshot[];
    hint: string | null;
    detectedFormat: DetectedCustomFormat | null;
  }>(() => {
    if (workspaceTab !== 'custom') {
      return { snapshots: [], hint: null, detectedFormat: null };
    }
    const parsed = parseCustomPolicyInput(customJsonText);
    if (!parsed.ok || !parsed.bundle) {
      return {
        snapshots: [],
        hint: `Input Preview: ${parsed.error ?? 'Invalid policy input.'}`,
        detectedFormat: null,
      };
    }
    const guard = validateAndSanitizeBundle(parsed.bundle);
    if (!guard.ok || !guard.sanitized) {
      return {
        snapshots: [],
        hint: `Schema Preview: ${guard.errors[0] ?? 'Invalid bundle schema.'}`,
        detectedFormat: parsed.detectedFormat ?? null,
      };
    }
    const graphAnalysis = findAttackPaths(guard.sanitized);
    const workloadResults = evaluateWorkloadContracts(guard.sanitized);
    return {
      snapshots: [
        {
          round: 0,
          stageLabel: `Custom Baseline (${parsed.detectedFormat === 'RAW_K8S_RBAC_YAML' ? 'Raw K8s YAML' : parsed.detectedFormat === 'RAW_AWS_IAM_JSON' ? 'Raw AWS IAM JSON' : 'Bundle JSON'}) — ${graphAnalysis.paths.length} Attack Path(s) Exposed`,
          bundle: guard.sanitized,
          graphAnalysis,
          workloadResults,
        },
      ],
      hint: null,
      detectedFormat: parsed.detectedFormat ?? null,
    };
  }, [workspaceTab, customJsonText]);

  const baselineSnapshot = useMemo<RoundSnapshot[]>(() => {
    if (workspaceTab === 'custom') {
      return customPreview.snapshots;
    }
    const bundle = getScenarioById(selectedScenarioId);
    if (!bundle) return [];
    const graphAnalysis = findAttackPaths(bundle);
    const workloadResults = evaluateWorkloadContracts(bundle);
    return [
      {
        round: 0,
        stageLabel: `Baseline (Pre-Remediation) — ${graphAnalysis.paths.length} Attack Path(s) Exposed`,
        bundle,
        graphAnalysis,
        workloadResults,
      },
    ];
  }, [selectedScenarioId, workspaceTab, customPreview]);

  const refreshMemory = async () => {
    try {
      const list = await runtimeBridge.listMemory();
      setPatterns(list);
    } catch {
      // Ignore storage refresh errors
    }
  };

  useEffect(() => {
    runtimeBridge.detectRuntime().then((info) => {
      setRuntimeInfo(info);
      refreshMemory();
    });
  }, []);

  const executeScenario = async (scenarioId: string, overrideBundle?: unknown) => {
    setRunning(true);
    setErrorBanner(null);
    setLiveSpans([]);
    setRunResult(null);
    try {
      const result = await runtimeBridge.executeRun({
        scenarioId: overrideBundle ? undefined : scenarioId,
        customBundle: overrideBundle,
        provider: {
          mode: providerMode,
          apiKey: providerMode === 'live_gemini_byok' ? geminiApiKey : undefined,
        },
        chaos: {
          faultMode: chaosMode,
          failCount: 1,
          targetNode: chaosMode === 'mid_run_crash' ? 'FormalVerifier' : 'PolicySynthesizer',
        },
        onSpan: (span) => {
          setLiveSpans((prev) => [...prev, span]);
        },
      });
      setRunResult(result);
      setSelectedRoundIdx(Math.max(0, result.roundSnapshots.length - 1));
      await refreshMemory();
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : String(err));
    } finally {
      setRunning(false);
    }
  };

  const handleRunCustom = async () => {
    setCustomError(null);
    const parsed = parseCustomPolicyInput(customJsonText);
    if (parsed.ok && parsed.bundle) {
      await executeScenario('custom', parsed.bundle);
      return;
    }
    // If valid JSON syntax was pasted with malformed schema fields, pass raw JSON to InputGuardrail so guardrail blocking is logged cleanly
    try {
      const rawJson = JSON.parse(customJsonText) as unknown;
      await executeScenario('custom', rawJson);
      return;
    } catch {
      setCustomError(parsed.error ?? 'Invalid JSON or Kubernetes RBAC YAML payload.');
    }
  };

  const handleClearMemory = async () => {
    await runtimeBridge.clearMemory();
    await refreshMemory();
  };

  const displayedSnapshots = runResult?.roundSnapshots ?? baselineSnapshot;

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand-group">
          <div className="brand-logo">
            <Shield size={20} className="text-cyan" />
          </div>
          <div>
            <h1 className="brand-title">SentinelDAG</h1>
            <p className="brand-sub">CEGAR Multi-Agent Cloud IAM &amp; K8s RBAC Attack-Path Neutralizer</p>
          </div>
        </div>

        <div className="status-badges">
          <span className="badge badge-muted" title="Execution Runtime">
            {runtimeInfo.runtimeKind === 'node-server'
              ? 'Node + SQLite WAL'
              : `Zero-Sleep Static ($0 · ${runtimeInfo.storageLabel})`}
          </span>
          <span className={`badge ${providerMode === 'live_gemini_byok' ? 'badge-amber' : 'badge-muted'}`}>
            {providerMode === 'live_gemini_byok'
              ? 'Live Gemini BYOK (Verifier-Gated)'
              : 'Local Deterministic Agent (Zero Keys)'}
          </span>
          <span className="badge badge-muted" title="Learned Episodic Remediation Patterns">
            <Database size={12} /> {patterns.length} Cached Pattern{patterns.length === 1 ? '' : 's'}
          </span>
          {patterns.length > 0 && (
            <button
              type="button"
              className="btn-icon"
              onClick={handleClearMemory}
              title="Clear Episodic Memory Cache"
              aria-label="Clear Episodic Memory Cache"
            >
              <Trash2 size={13} />
            </button>
          )}
        </div>

        <div className="cta-group">
          <button
            type="button"
            className={`btn-secondary ${workspaceTab === 'custom' ? 'btn-active-outline' : ''}`}
            onClick={() => {
              const nextTab = workspaceTab === 'custom' ? 'presets' : 'custom';
              setWorkspaceTab(nextTab);
              setRunResult(null);
              setLiveSpans([]);
              setSelectedRoundIdx(0);
              setCustomError(null);
            }}
          >
            <FileCode2 size={15} />
            Custom Policy Input
          </button>
          <button type="button" className="btn-secondary" onClick={() => setShowByokModal(true)}>
            <KeyRound size={15} />
            BYOK Gemini
          </button>
          <button
            type="button"
            className="btn-primary"
            disabled={running}
            onClick={() =>
              workspaceTab === 'custom' ? handleRunCustom() : executeScenario(selectedScenarioId)
            }
          >
            <Play size={15} />
            {running ? 'Neutralizing...' : 'Neutralize Attack Path'}
          </button>
        </div>
      </header>

      <section className="toolbar" aria-label="Adversarial Stress-Test Presets and Chaos Controls">
        {workspaceTab === 'presets' ? (
          <div className="scenario-pills">
            {SCENARIOS_META.map((sc) => (
              <button
                key={sc.id}
                type="button"
                disabled={running}
                className={`scenario-pill ${selectedScenarioId === sc.id ? 'active' : ''}`}
                onClick={() => {
                  setSelectedScenarioId(sc.id);
                  setSelectedRoundIdx(0);
                  executeScenario(sc.id);
                }}
              >
                <div className="scenario-pill-title">{sc.name}</div>
                <div className="scenario-pill-tags">
                  {sc.highlights.map((h) => (
                    <span key={h} className="tag-xs">
                      {h}
                    </span>
                  ))}
                </div>
              </button>
            ))}
          </div>
        ) : (
          <div className="custom-panel">
            <div className="custom-panel-head">
              <div className="header-actions">
                <span className="chaos-label">Paste Raw AWS IAM JSON, Kubernetes RBAC YAML, or SentinelDAG JSON:</span>
                {customPreview.detectedFormat && (
                  <span className="badge badge-cyan">
                    Detected:{' '}
                    {customPreview.detectedFormat === 'RAW_AWS_IAM_JSON'
                      ? 'Raw AWS IAM JSON'
                      : customPreview.detectedFormat === 'RAW_K8S_RBAC_YAML'
                        ? 'Raw K8s RBAC YAML'
                        : 'PolicyBundle JSON'}
                  </span>
                )}
              </div>
              <div className="cta-group">
                <button
                  type="button"
                  className="btn-secondary btn-sm"
                  disabled={running}
                  onClick={() => {
                    setCustomJsonText(SAMPLE_RAW_AWS_IAM_JSON);
                    setRunResult(null);
                    setLiveSpans([]);
                    setCustomError(null);
                  }}
                >
                  Raw AWS IAM JSON
                </button>
                <button
                  type="button"
                  className="btn-secondary btn-sm"
                  disabled={running}
                  onClick={() => {
                    setCustomJsonText(SAMPLE_RAW_K8S_RBAC_YAML);
                    setRunResult(null);
                    setLiveSpans([]);
                    setCustomError(null);
                  }}
                >
                  Raw K8s RBAC YAML
                </button>
                <button
                  type="button"
                  className="btn-secondary btn-sm"
                  disabled={running}
                  onClick={() => {
                    const base = getScenarioById(selectedScenarioId);
                    if (base) {
                      setCustomJsonText(JSON.stringify(base, null, 2));
                      setRunResult(null);
                      setLiveSpans([]);
                      setCustomError(null);
                    }
                  }}
                >
                  Load Selected Preset
                </button>
                <button type="button" className="btn-primary btn-sm" disabled={running} onClick={handleRunCustom}>
                  {running ? 'Neutralizing...' : 'Neutralize Custom Bundle'}
                </button>
              </div>
            </div>
            <textarea
              className="code-textarea"
              aria-label="Custom Policy JSON or YAML Input"
              value={customJsonText}
              onChange={(e) => {
                setCustomJsonText(e.target.value);
                setRunResult(null);
                setLiveSpans([]);
                setCustomError(null);
              }}
              rows={8}
            />
            {(customError || customPreview.hint) && (
              <div className="callout callout-crimson">{customError ?? customPreview.hint}</div>
            )}
          </div>
        )}

        <div className="chaos-bar">
          <span className="chaos-label">
            <Zap size={13} className="text-amber" /> Chaos Injection:
          </span>
          {CHAOS_OPTIONS.map((opt) => (
            <button
              key={opt.id}
              type="button"
              className={`chaos-pill ${chaosMode === opt.id ? 'active' : ''}`}
              onClick={() => setChaosMode(opt.id)}
            >
              {opt.label}
            </button>
          ))}
        </div>
      </section>

      {errorBanner && (
        <div className="callout callout-crimson mx-bar" role="alert">
          <strong>Execution Error:</strong> {errorBanner}
        </div>
      )}

      <main className="mission-grid">
        <AttackGraphView
          snapshots={displayedSnapshots}
          selectedRoundIdx={Math.min(selectedRoundIdx, Math.max(0, displayedSnapshots.length - 1))}
          onSelectRound={setSelectedRoundIdx}
          runStatus={runResult?.status}
        />
        <DagTraceInspector runResult={runResult} liveSpans={liveSpans} running={running} />
        <PolicyDiffProof runResult={runResult} />
      </main>

      {showByokModal && (
        <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Optional Gemini BYOK Configuration">
          <div className="modal-card">
            <h2>Dual-Mode Provider Settings</h2>
            <p className="muted-sm">
              By default, SentinelDAG runs 100% locally in <strong>Local Deterministic Agent Mode</strong> with zero API keys.
              Optionally supply your own Gemini API key to test Gemini 2.5 Flash as an <strong>Untrusted Semantic Proposer</strong> gated by our Schema Validator &amp; Formal Verifier.
            </p>
            <label className="field-label">
              Provider Mode
              <select
                className="input-control"
                value={providerMode}
                onChange={(e) => setProviderMode(e.target.value as ProviderMode)}
              >
                <option value="local_deterministic">Local Deterministic Agent Mode (Zero Keys)</option>
                <option value="live_gemini_byok">Live Gemini API Mode (BYOK / Free-Tier)</option>
              </select>
            </label>
            {providerMode === 'live_gemini_byok' && (
              <label className="field-label">
                Gemini API Key (Stored only in memory for this tab)
                <input
                  type="password"
                  className="input-control"
                  placeholder="AIza..."
                  value={geminiApiKey}
                  onChange={(e) => setGeminiApiKey(e.target.value)}
                />
              </label>
            )}
            <div className="modal-actions">
              <button type="button" className="btn-primary" onClick={() => setShowByokModal(false)}>
                Save &amp; Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
