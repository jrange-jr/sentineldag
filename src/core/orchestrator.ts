import { findAttackPaths } from './attackGraph';
import { CircuitBreaker } from './circuitBreaker';
import { canonicalStringify, createId, sha256Hex } from './crypto';
import { computePolicyDiff } from './diff';
import { validateAndSanitizeBundle } from './guardrails';
import type { EpisodicPatternCache, PersistenceStore } from './memory';
import { LiveGeminiProposer, LocalDeterministicProposer, type PolicyProposer } from './providers';
import { computeBundleArchetype, computeWorkloadSignature } from './synthesizer';
import type {
  ChaosConfig,
  CheckpointRecord,
  Counterexample,
  DagNodeId,
  GuardrailEvent,
  PolicyBundle,
  ProofCertificate,
  ProviderConfig,
  RoundSnapshot,
  RunResult,
  SpanStatus,
  TraceSpan,
} from './types';
import { computeUnsatCore, evaluateWorkloadContracts, verifyPolicyBundle } from './verifier';

export interface OrchestratorConfig {
  retryBaseDelayMs?: number;
  maxCegarRounds?: number;
  customProposer?: PolicyProposer;
}

export interface RunOptions {
  runId?: string;
  bundle: unknown;
  provider: ProviderConfig;
  chaos?: ChaosConfig;
  autoResumeOnCrash?: boolean;
  onSpan?: (span: TraceSpan) => void;
}

export interface ResumeOptions {
  provider: ProviderConfig;
  onSpan?: (span: TraceSpan) => void;
}

export class SentinelOrchestrator {
  private readonly store: PersistenceStore;
  private readonly cache: EpisodicPatternCache;
  private readonly retryBaseDelayMs: number;
  private readonly maxCegarRounds: number;
  private readonly customProposer?: PolicyProposer;

  constructor(store: PersistenceStore, cache: EpisodicPatternCache, config: OrchestratorConfig = {}) {
    this.store = store;
    this.cache = cache;
    this.retryBaseDelayMs = config.retryBaseDelayMs ?? 35;
    this.maxCegarRounds = config.maxCegarRounds ?? 5;
    this.customProposer = config.customProposer;
  }

  private resolveProposer(provider: ProviderConfig): PolicyProposer {
    if (this.customProposer) {
      return this.customProposer;
    }
    if (provider.mode === 'live_gemini_byok' && provider.apiKey && provider.apiKey.trim().length > 0) {
      return new LiveGeminiProposer(provider.apiKey.trim(), provider.model ?? 'gemini-2.5-flash');
    }
    return new LocalDeterministicProposer();
  }

  private async emitSpan(
    spans: TraceSpan[],
    runId: string,
    round: number,
    nodeId: DagNodeId,
    status: SpanStatus,
    startedAtMs: number,
    message: string,
    inputSummary: unknown,
    outputSummary: unknown,
    onSpan?: (span: TraceSpan) => void,
    extras?: { checkpointId?: string; cacheHit?: boolean }
  ): Promise<TraceSpan> {
    const durationMs = Math.max(0.01, Number((performance.now() - startedAtMs).toFixed(3)));
    const prevHash = spans.length > 0 ? spans[spans.length - 1]!.spanHash : '0'.repeat(64);
    const spanBody = {
      spanId: createId('spn'),
      runId,
      round,
      nodeId,
      status,
      startedAt: new Date().toISOString(),
      durationMs,
      message,
      inputSummary,
      outputSummary,
      checkpointId: extras?.checkpointId,
      cacheHit: extras?.cacheHit,
      prevHash,
    };
    const spanHash = await sha256Hex(canonicalStringify(spanBody));
    const span: TraceSpan = { ...spanBody, spanHash };
    spans.push(span);
    onSpan?.(span);
    return span;
  }

  private async persistCheckpoint(params: {
    runId: string;
    round: number;
    nodeCursor: DagNodeId;
    bundle: PolicyBundle;
    originalBundle: PolicyBundle;
    initialAttackPathsCount: number;
    roundSnapshots: RoundSnapshot[];
    counterexamples: Counterexample[];
    guardrailEvents: GuardrailEvent[];
    spans: TraceSpan[];
    stateHistory: string[];
    breaker: CircuitBreaker;
    cacheHit: boolean;
    providerMode: ProviderConfig['mode'];
    faultsTriggered: number;
  }): Promise<string> {
    const checkpointId = createId('chk');
    const record: CheckpointRecord = {
      checkpointId,
      runId: params.runId,
      round: params.round,
      nodeCursor: params.nodeCursor,
      bundle: structuredClone(params.bundle),
      originalBundle: structuredClone(params.originalBundle),
      initialAttackPathsCount: params.initialAttackPathsCount,
      roundSnapshots: structuredClone(params.roundSnapshots),
      counterexamples: structuredClone(params.counterexamples),
      guardrailEvents: structuredClone(params.guardrailEvents),
      spans: structuredClone(params.spans),
      stateHistory: [...params.stateHistory],
      circuitBreakerState: params.breaker.getState(),
      cacheHit: params.cacheHit,
      providerMode: params.providerMode,
      chaosState: { faultsTriggered: params.faultsTriggered },
      updatedAt: new Date().toISOString(),
    };
    await this.store.saveCheckpoint(record);
    return checkpointId;
  }

  async run(options: RunOptions): Promise<RunResult> {
    const runStartMs = performance.now();
    const runId = options.runId ?? createId('run');
    const spans: TraceSpan[] = [];
    const chaos = options.chaos ?? { faultMode: 'none' };

    // 1. InputGuardrail Node
    const grdStart = performance.now();
    const guardrailResult = validateAndSanitizeBundle(options.bundle);
    if (!guardrailResult.ok || !guardrailResult.sanitized) {
      await this.emitSpan(
        spans,
        runId,
        0,
        'InputGuardrail',
        'BLOCKED',
        grdStart,
        `Input bundle rejected by Schema/Bounds Guardrail: ${guardrailResult.errors.join('; ')}`,
        { rawType: typeof options.bundle },
        { errors: guardrailResult.errors },
        options.onSpan
      );
      const fallbackBundle: PolicyBundle = {
        id: 'invalid-input',
        name: 'Rejected Input Bundle',
        kind: 'AWS_IAM',
        workloadContracts: [],
      };
      const failedResult: RunResult = {
        runId,
        scenarioId: 'invalid-input',
        scenarioName: 'Rejected Input Bundle',
        status: 'FAILED',
        providerMode: options.provider.mode,
        cegarRounds: 0,
        cacheHit: false,
        circuitBreakerState: 'CLOSED',
        totalDurationMs: Number((performance.now() - runStartMs).toFixed(3)),
        originalBundle: fallbackBundle,
        finalBundle: fallbackBundle,
        roundSnapshots: [],
        counterexamples: [],
        guardrailEvents: guardrailResult.events,
        spans,
        diffLines: [],
      };
      await this.store.saveRun(failedResult);
      return failedResult;
    }

    const sanitizedBundle = guardrailResult.sanitized;
    const originalBundle = structuredClone(sanitizedBundle);
    const guardrailEvents: GuardrailEvent[] = [...guardrailResult.events];

    await this.emitSpan(
      spans,
      runId,
      0,
      'InputGuardrail',
      guardrailEvents.length > 0 ? 'WARN' : 'OK',
      grdStart,
      guardrailEvents.length > 0
        ? `Guardrail sanitized ${guardrailEvents.length} adversarial payload(s) before DAG execution.`
        : 'Schema, depth bounds, and prompt-injection scan passed cleanly.',
      { bundleId: sanitizedBundle.id, kind: sanitizedBundle.kind },
      { sanitized: true, guardrailEventsCount: guardrailEvents.length },
      options.onSpan
    );

    // 2. Parallel Worker Fan-Out (Round 0 Baseline): AttackGraphWorker || WorkloadContractWorker
    const fanStart = performance.now();
    const [initialGraph, initialWorkloads] = await Promise.all([
      Promise.resolve().then(() => findAttackPaths(sanitizedBundle)),
      Promise.resolve().then(() => evaluateWorkloadContracts(sanitizedBundle)),
    ]);

    await this.emitSpan(
      spans,
      runId,
      0,
      'AttackGraphWorker',
      initialGraph.paths.length > 0 ? 'WARN' : 'OK',
      fanStart,
      `AttackGraphWorker discovered ${initialGraph.paths.length} multi-hop escalation path(s).`,
      { principalsOrRoles: sanitizedBundle.iam?.principals.length ?? sanitizedBundle.k8s?.roles.length ?? 0 },
      { attackPathsCount: initialGraph.paths.length, samplePaths: initialGraph.paths.map((p) => p.summary) },
      options.onSpan
    );

    await this.emitSpan(
      spans,
      runId,
      0,
      'WorkloadContractWorker',
      'OK',
      fanStart,
      `WorkloadContractWorker verified ${initialWorkloads.filter((w) => w.passed).length}/${initialWorkloads.length} baseline workload contracts.`,
      { contractsCount: sanitizedBundle.workloadContracts.length },
      { passed: initialWorkloads.filter((w) => w.passed).length, total: initialWorkloads.length },
      options.onSpan
    );

    const roundSnapshots: RoundSnapshot[] = [
      {
        round: 0,
        stageLabel: 'Baseline (Pre-Remediation)',
        bundle: structuredClone(sanitizedBundle),
        graphAnalysis: initialGraph,
        workloadResults: initialWorkloads,
      },
    ];

    const breaker = new CircuitBreaker({
      failureThreshold: 3,
      maxCegarRounds: this.maxCegarRounds,
      baseDelayMs: this.retryBaseDelayMs,
    });

    return this.executeCegarLoop({
      runId,
      runStartMs,
      originalBundle,
      currentBundle: sanitizedBundle,
      initialAttackPathsCount: initialGraph.paths.length,
      roundSnapshots,
      counterexamples: [],
      guardrailEvents,
      spans,
      stateHistory: [],
      breaker,
      startRound: 1,
      cacheHit: false,
      provider: options.provider,
      chaos,
      faultsTriggered: 0,
      autoResumeOnCrash: options.autoResumeOnCrash ?? true,
      onSpan: options.onSpan,
      archetypeKey: computeBundleArchetype(sanitizedBundle, initialGraph),
      workloadSig: computeWorkloadSignature(sanitizedBundle.workloadContracts),
    });
  }

  async resumeFromCheckpoint(runId: string, options: ResumeOptions): Promise<RunResult> {
    const cp = await this.store.getLatestCheckpoint(runId);
    if (!cp) {
      throw new Error(`No checkpoint found for runId=${runId}`);
    }
    const runStartMs = performance.now();
    const spans = structuredClone(cp.spans);
    const breaker = new CircuitBreaker({
      failureThreshold: 3,
      maxCegarRounds: this.maxCegarRounds,
      baseDelayMs: this.retryBaseDelayMs,
    });
    breaker.setState(cp.circuitBreakerState);
    breaker.hydrateSeenDigests(cp.stateHistory);

    const resumeStart = performance.now();
    await this.emitSpan(
      spans,
      runId,
      cp.round,
      cp.nodeCursor,
      'RESUMED',
      resumeStart,
      `Resumed from checkpoint ${cp.checkpointId} at node ${cp.nodeCursor} (round ${cp.round}).`,
      { checkpointId: cp.checkpointId, savedRound: cp.round },
      { resumedNodeCursor: cp.nodeCursor },
      options.onSpan,
      { checkpointId: cp.checkpointId }
    );

    const initialGraph = cp.roundSnapshots[0]?.graphAnalysis ?? findAttackPaths(cp.originalBundle);
    return this.executeCegarLoop({
      runId,
      runStartMs,
      originalBundle: cp.originalBundle,
      currentBundle: cp.bundle,
      initialAttackPathsCount: cp.initialAttackPathsCount,
      roundSnapshots: cp.roundSnapshots,
      counterexamples: cp.counterexamples,
      guardrailEvents: cp.guardrailEvents,
      spans,
      stateHistory: cp.stateHistory,
      breaker,
      startRound: cp.round,
      cacheHit: cp.cacheHit,
      provider: options.provider,
      chaos: { faultMode: 'none' },
      faultsTriggered: cp.chaosState.faultsTriggered,
      autoResumeOnCrash: false,
      onSpan: options.onSpan,
      archetypeKey: computeBundleArchetype(cp.originalBundle, initialGraph),
      workloadSig: computeWorkloadSignature(cp.originalBundle.workloadContracts),
      skipSynthesisInStartRound: cp.nodeCursor === 'FormalVerifier',
    });
  }

  private async executeCegarLoop(ctx: {
    runId: string;
    runStartMs: number;
    originalBundle: PolicyBundle;
    currentBundle: PolicyBundle;
    initialAttackPathsCount: number;
    roundSnapshots: RoundSnapshot[];
    counterexamples: Counterexample[];
    guardrailEvents: GuardrailEvent[];
    spans: TraceSpan[];
    stateHistory: string[];
    breaker: CircuitBreaker;
    startRound: number;
    cacheHit: boolean;
    provider: ProviderConfig;
    chaos: ChaosConfig;
    faultsTriggered: number;
    autoResumeOnCrash: boolean;
    onSpan?: (span: TraceSpan) => void;
    archetypeKey: string;
    workloadSig: string;
    skipSynthesisInStartRound?: boolean;
  }): Promise<RunResult> {
    const proposer = this.resolveProposer(ctx.provider);
    let currentBundle = ctx.currentBundle;
    let cacheHit = ctx.cacheHit;
    let faultsTriggered = ctx.faultsTriggered;
    let lastStrategy = '';
    const maxFaults = ctx.chaos.failCount ?? 1;

    for (let round = ctx.startRound; round <= this.maxCegarRounds; round++) {
      const skipSynth = Boolean(ctx.skipSynthesisInStartRound && round === ctx.startRound);

      if (!skipSynth) {
        // Planner Node + Episodic Memory Lookup
        const plannerStart = performance.now();
        let strategyOverride: string | undefined;
        if (round === 1) {
          const cached = await this.cache.lookup(ctx.archetypeKey, ctx.workloadSig);
          if (cached) {
            cacheHit = true;
            strategyOverride = cached.strategyId;
          }
        }

        const planCpId = await this.persistCheckpoint({
          runId: ctx.runId,
          round,
          nodeCursor: 'Planner',
          bundle: currentBundle,
          originalBundle: ctx.originalBundle,
          initialAttackPathsCount: ctx.initialAttackPathsCount,
          roundSnapshots: ctx.roundSnapshots,
          counterexamples: ctx.counterexamples,
          guardrailEvents: ctx.guardrailEvents,
          spans: ctx.spans,
          stateHistory: ctx.stateHistory,
          breaker: ctx.breaker,
          cacheHit,
          providerMode: proposer.mode,
          faultsTriggered,
        });

        await this.emitSpan(
          ctx.spans,
          ctx.runId,
          round,
          'Planner',
          'OK',
          plannerStart,
          cacheHit && round === 1
            ? `Episodic Memory HIT (${ctx.archetypeKey}): fast-tracking proven strategy ${strategyOverride}.`
            : `Planned CEGAR Round ${round} (${ctx.counterexamples.length > 0 ? `responding to ${ctx.counterexamples[ctx.counterexamples.length - 1]!.type} counterexample` : 'initial least-privilege synthesis'}).`,
          { round, archetypeKey: ctx.archetypeKey },
          { cacheHit: cacheHit && round === 1, strategyOverride: strategyOverride ?? 'ITERATIVE_CEGAR' },
          ctx.onSpan,
          { checkpointId: planCpId, cacheHit: cacheHit && round === 1 }
        );

        // PolicySynthesizer Node with real Chaos Fault Injection & Circuit-Breaker Recovery
        let synthCompleted = false;
        let attempt = 0;
        while (!synthCompleted) {
          attempt += 1;
          const synthStart = performance.now();
          const targetNode = ctx.chaos.targetNode ?? 'PolicySynthesizer';

          if (
            ctx.chaos.faultMode !== 'none' &&
            ctx.chaos.faultMode !== 'mid_run_crash' &&
            targetNode === 'PolicySynthesizer' &&
            faultsTriggered < maxFaults
          ) {
            faultsTriggered += 1;
            if (ctx.chaos.faultMode === 'malformed_schema') {
              await this.emitSpan(
                ctx.spans,
                ctx.runId,
                round,
                'PolicySynthesizer',
                'FALLBACK',
                synthStart,
                `Injected Malformed Schema fault caught by Schema Validator; falling back to Algebraic Synthesizer.`,
                { chaosMode: ctx.chaos.faultMode, attempt },
                { recovered: true, fallback: 'LocalDeterministicProposer' },
                ctx.onSpan
              );
              const fallbackRes = await new LocalDeterministicProposer().propose({
                currentBundle,
                round,
                counterexamples: ctx.counterexamples,
                strategyOverride,
              });
              currentBundle = fallbackRes.synthesis.candidate;
              lastStrategy = fallbackRes.synthesis.strategyUsed;
              synthCompleted = true;
              continue;
            }

            // Timeout or 429 rate-limit -> track failure threshold + bounded exponential backoff retry
            const nextState = ctx.breaker.recordFailure();
            if (nextState === 'OPEN') {
              await this.emitSpan(
                ctx.spans,
                ctx.runId,
                round,
                'CircuitBreaker',
                'BLOCKED',
                synthStart,
                `Circuit Breaker tripped OPEN after ${attempt} consecutive ${ctx.chaos.faultMode} failures in PolicySynthesizer.`,
                { chaosMode: ctx.chaos.faultMode, attempt },
                { circuitBreakerState: 'OPEN' },
                ctx.onSpan
              );
              const failedResult: RunResult = {
                runId: ctx.runId,
                scenarioId: ctx.originalBundle.id,
                scenarioName: ctx.originalBundle.name,
                status: 'FAILED',
                providerMode: proposer.mode,
                cegarRounds: round,
                cacheHit,
                circuitBreakerState: 'OPEN',
                totalDurationMs: Number((performance.now() - ctx.runStartMs).toFixed(3)),
                originalBundle: ctx.originalBundle,
                finalBundle: currentBundle,
                roundSnapshots: ctx.roundSnapshots,
                counterexamples: ctx.counterexamples,
                guardrailEvents: ctx.guardrailEvents,
                spans: ctx.spans,
                diffLines: computePolicyDiff(ctx.originalBundle, currentBundle),
              };
              await this.store.saveRun(failedResult);
              return failedResult;
            }

            const backoffMs = await ctx.breaker.waitBackoff(attempt);
            await this.emitSpan(
              ctx.spans,
              ctx.runId,
              round,
              'PolicySynthesizer',
              'RETRIED',
              synthStart,
              `Chaos fault (${ctx.chaos.faultMode}) on attempt ${attempt}; retried after ${backoffMs}ms exponential backoff.`,
              { chaosMode: ctx.chaos.faultMode, attempt },
              { backoffMs, circuitBreakerState: ctx.breaker.getState() },
              ctx.onSpan
            );
            continue;
          }

          const propRes = await proposer.propose({
            currentBundle,
            round,
            counterexamples: ctx.counterexamples,
            strategyOverride,
          });
          if (propRes.blockedEvents.length > 0) {
            ctx.guardrailEvents.push(...propRes.blockedEvents);
          }
          currentBundle = propRes.synthesis.candidate;
          lastStrategy = propRes.synthesis.strategyUsed;
          ctx.breaker.recordSuccess();

          const synthCpId = await this.persistCheckpoint({
            runId: ctx.runId,
            round,
            nodeCursor: 'FormalVerifier',
            bundle: currentBundle,
            originalBundle: ctx.originalBundle,
            initialAttackPathsCount: ctx.initialAttackPathsCount,
            roundSnapshots: ctx.roundSnapshots,
            counterexamples: ctx.counterexamples,
            guardrailEvents: ctx.guardrailEvents,
            spans: ctx.spans,
            stateHistory: ctx.stateHistory,
            breaker: ctx.breaker,
            cacheHit,
            providerMode: proposer.mode,
            faultsTriggered,
          });

          await this.emitSpan(
            ctx.spans,
            ctx.runId,
            round,
            'PolicySynthesizer',
            propRes.usedFallback ? 'FALLBACK' : 'OK',
            synthStart,
            propRes.note,
            { round, providerMode: proposer.mode },
            { strategyUsed: lastStrategy },
            ctx.onSpan,
            { checkpointId: synthCpId }
          );
          synthCompleted = true;
        }
      }

      // Simulated Mid-Run Crash BEFORE FormalVerifier (Checkpoint WAL Resume Demo)
      if (
        ctx.chaos.faultMode === 'mid_run_crash' &&
        faultsTriggered < maxFaults
      ) {
        faultsTriggered += 1;
        const crashStart = performance.now();
        const crashCpId = await this.persistCheckpoint({
          runId: ctx.runId,
          round,
          nodeCursor: 'FormalVerifier',
          bundle: currentBundle,
          originalBundle: ctx.originalBundle,
          initialAttackPathsCount: ctx.initialAttackPathsCount,
          roundSnapshots: ctx.roundSnapshots,
          counterexamples: ctx.counterexamples,
          guardrailEvents: ctx.guardrailEvents,
          spans: ctx.spans,
          stateHistory: ctx.stateHistory,
          breaker: ctx.breaker,
          cacheHit,
          providerMode: proposer.mode,
          faultsTriggered,
        });
        await this.emitSpan(
          ctx.spans,
          ctx.runId,
          round,
          'FormalVerifier',
          'FAILED',
          crashStart,
          `Simulated worker crash mid-run! Saved WAL checkpoint ${crashCpId} at node FormalVerifier.`,
          { round, chaosMode: 'mid_run_crash' },
          { checkpointId: crashCpId },
          ctx.onSpan,
          { checkpointId: crashCpId }
        );

        if (!ctx.autoResumeOnCrash) {
          const crashResult: RunResult = {
            runId: ctx.runId,
            scenarioId: ctx.originalBundle.id,
            scenarioName: ctx.originalBundle.name,
            status: 'CRASHED_CHECKPOINT_SAVED',
            providerMode: proposer.mode,
            cegarRounds: round,
            cacheHit,
            circuitBreakerState: ctx.breaker.getState(),
            totalDurationMs: Number((performance.now() - ctx.runStartMs).toFixed(3)),
            originalBundle: ctx.originalBundle,
            finalBundle: currentBundle,
            roundSnapshots: ctx.roundSnapshots,
            counterexamples: ctx.counterexamples,
            guardrailEvents: ctx.guardrailEvents,
            spans: ctx.spans,
            diffLines: computePolicyDiff(ctx.originalBundle, currentBundle),
          };
          await this.store.saveRun(crashResult);
          return crashResult;
        }

        // Auto-resume in interactive UI Chaos mode to demonstrate live self-healing
        await ctx.breaker.waitBackoff(1);
        const resStart = performance.now();
        await this.emitSpan(
          ctx.spans,
          ctx.runId,
          round,
          'FormalVerifier',
          'RESUMED',
          resStart,
          `Resumed from checkpoint ${crashCpId} at node FormalVerifier (round ${round}) without restarting DAG.`,
          { checkpointId: crashCpId },
          { resumed: true },
          ctx.onSpan,
          { checkpointId: crashCpId }
        );
      }

      // FormalVerifier Node (Independent Oracle)
      const verStart = performance.now();
      const verification = verifyPolicyBundle(currentBundle, round);

      if (verification.passed) {
        ctx.roundSnapshots.push({
          round,
          stageLabel: `Round ${round} — Formally Verified (${lastStrategy || 'Verified'})`,
          bundle: structuredClone(currentBundle),
          graphAnalysis: verification.graphAnalysis,
          workloadResults: verification.workloadResults,
        });

        await this.emitSpan(
          ctx.spans,
          ctx.runId,
          round,
          'FormalVerifier',
          'OK',
          verStart,
          `Formal Verifier PASSED: 0 attack paths & ${verification.workloadResults.length}/${verification.workloadResults.length} workload contracts satisfied.`,
          { round },
          { attackPathsAfter: 0, workloadPassRate: 1 },
          ctx.onSpan
        );

        // Save only recognized deterministic strategies into Episodic Pattern Memory
        const cacheableStrategies = new Set([
          'SCOPE_WORKLOAD_PLUS_PERMISSION_BOUNDARY',
          'K8S_NAMESPACE_SCOPED_WORKLOAD_RBAC',
          'K8S_STRIP_ESCALATION_VERBS',
          'NAIVE_HIGH_RISK_STRIP',
          'CONDITIONED_WORKLOAD_RESTORE',
        ]);
        if (lastStrategy && cacheableStrategies.has(lastStrategy)) {
          await this.cache.recordSuccess(ctx.archetypeKey, ctx.workloadSig, lastStrategy);
        }

        // ProofEmitter Node
        const proofStart = performance.now();
        const totalWorkloads = verification.workloadResults.length;
        const passedWorkloads = verification.workloadResults.filter((w) => w.passed).length;
        const proofPayload = {
          runId: ctx.runId,
          bundleId: ctx.originalBundle.id,
          attackPathsBefore: ctx.initialAttackPathsCount,
          attackPathsAfter: 0,
          workloadPassRate: totalWorkloads === 0 ? 1 : passedWorkloads / totalWorkloads,
          cegarRounds: round,
          finalPolicyCanonical: canonicalStringify(currentBundle.iam ?? currentBundle.k8s),
        };
        const proofHash = await sha256Hex(canonicalStringify(proofPayload));
        const proof: ProofCertificate = {
          certificateId: createId('prf'),
          runId: ctx.runId,
          bundleId: ctx.originalBundle.id,
          timestamp: new Date().toISOString(),
          attackPathsBefore: ctx.initialAttackPathsCount,
          attackPathsAfter: 0,
          workloadPassRate: proofPayload.workloadPassRate,
          totalWorkloads,
          passedWorkloads,
          cegarRounds: round,
          cacheHit,
          providerMode: proposer.mode,
          sha256: proofHash,
          cliVerifyCommand: `npx tsx scripts/bench.ts --scenario ${ctx.originalBundle.id}`,
        };

        await this.emitSpan(
          ctx.spans,
          ctx.runId,
          round,
          'ProofEmitter',
          'OK',
          proofStart,
          `Emitted Proof Certificate ${proof.certificateId} (SHA-256: ${proofHash.slice(0, 12)}...).`,
          { cegarRounds: round },
          { certificateId: proof.certificateId, sha256: proofHash },
          ctx.onSpan
        );

        const verifiedResult: RunResult = {
          runId: ctx.runId,
          scenarioId: ctx.originalBundle.id,
          scenarioName: ctx.originalBundle.name,
          status: 'VERIFIED',
          providerMode: proposer.mode,
          cegarRounds: round,
          cacheHit,
          circuitBreakerState: ctx.breaker.getState(),
          totalDurationMs: Number((performance.now() - ctx.runStartMs).toFixed(3)),
          originalBundle: ctx.originalBundle,
          finalBundle: currentBundle,
          roundSnapshots: ctx.roundSnapshots,
          counterexamples: ctx.counterexamples,
          guardrailEvents: ctx.guardrailEvents,
          spans: ctx.spans,
          diffLines: computePolicyDiff(ctx.originalBundle, currentBundle),
          proof,
        };
        await this.store.saveRun(verifiedResult);
        return verifiedResult;
      }

      // Verification failed -> record Counterexample and check CircuitBreaker / Oscillation
      const cx = verification.counterexample!;
      ctx.counterexamples.push(cx);
      ctx.roundSnapshots.push({
        round,
        stageLabel: `Round ${round} — ${cx.type} Counterexample`,
        bundle: structuredClone(currentBundle),
        graphAnalysis: verification.graphAnalysis,
        workloadResults: verification.workloadResults,
        counterexample: cx,
      });

      await this.emitSpan(
        ctx.spans,
        ctx.runId,
        round,
        'FormalVerifier',
        'WARN',
        verStart,
        cx.summary,
        { round },
        { counterexampleType: cx.type, remainingAttackPaths: verification.graphAnalysis.paths.length },
        ctx.onSpan
      );

      // Oscillation / Budget check
      const stateDigest = await sha256Hex(
        canonicalStringify({
          policy: currentBundle.iam ?? currentBundle.k8s,
          cxType: cx.type,
          cxContract: cx.violatedContractId ?? cx.survivingPath?.summary ?? '',
        })
      );
      const { oscillationDetected } = ctx.breaker.recordStateDigest(stateDigest);
      ctx.stateHistory.push(stateDigest);
      const exhausted = ctx.breaker.hasExhaustedRounds(round);

      if (oscillationDetected || exhausted) {
        const cbStart = performance.now();
        ctx.breaker.forceOpen();
        await this.emitSpan(
          ctx.spans,
          ctx.runId,
          round,
          'CircuitBreaker',
          'BLOCKED',
          cbStart,
          oscillationDetected
            ? `Circuit Breaker tripped OPEN: state-hash oscillation detected in Round ${round}.`
            : `Circuit Breaker tripped OPEN: CEGAR round budget (${this.maxCegarRounds}) exhausted.`,
          { round, stateDigest: stateDigest.slice(0, 12) },
          { circuitBreakerState: 'OPEN', oscillationDetected },
          ctx.onSpan
        );

        const unsatStart = performance.now();
        const unsatCore = computeUnsatCore(ctx.originalBundle, oscillationDetected);
        await this.emitSpan(
          ctx.spans,
          ctx.runId,
          round,
          'UnsatCoreAnalyzer',
          'WARN',
          unsatStart,
          `Isolated ${unsatCore.minimalConflicts.length} Minimal Conflict Set pair(s) (UNSAT Core).`,
          { contractsCount: ctx.originalBundle.workloadContracts.length },
          { unsatCore },
          ctx.onSpan
        );

        const unsatResult: RunResult = {
          runId: ctx.runId,
          scenarioId: ctx.originalBundle.id,
          scenarioName: ctx.originalBundle.name,
          status: 'UNSAT_ESCALATED',
          providerMode: proposer.mode,
          cegarRounds: round,
          cacheHit,
          circuitBreakerState: 'OPEN',
          totalDurationMs: Number((performance.now() - ctx.runStartMs).toFixed(3)),
          originalBundle: ctx.originalBundle,
          finalBundle: currentBundle,
          roundSnapshots: ctx.roundSnapshots,
          counterexamples: ctx.counterexamples,
          guardrailEvents: ctx.guardrailEvents,
          spans: ctx.spans,
          diffLines: computePolicyDiff(ctx.originalBundle, currentBundle),
          unsatCore,
        };
        await this.store.saveRun(unsatResult);
        return unsatResult;
      }
    }

    // Defensive fallback if loop exits
    const unsatCore = computeUnsatCore(ctx.originalBundle, false);
    const fallbackUnsat: RunResult = {
      runId: ctx.runId,
      scenarioId: ctx.originalBundle.id,
      scenarioName: ctx.originalBundle.name,
      status: 'UNSAT_ESCALATED',
      providerMode: proposer.mode,
      cegarRounds: this.maxCegarRounds,
      cacheHit,
      circuitBreakerState: 'OPEN',
      totalDurationMs: Number((performance.now() - ctx.runStartMs).toFixed(3)),
      originalBundle: ctx.originalBundle,
      finalBundle: currentBundle,
      roundSnapshots: ctx.roundSnapshots,
      counterexamples: ctx.counterexamples,
      guardrailEvents: ctx.guardrailEvents,
      spans: ctx.spans,
      diffLines: computePolicyDiff(ctx.originalBundle, currentBundle),
      unsatCore,
    };
    await this.store.saveRun(fallbackUnsat);
    return fallbackUnsat;
  }
}
