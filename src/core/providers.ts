import { validateUntrustedProposal } from './guardrails';
import type { UntrustedProposal } from './schemas';
import { synthesizeCandidatePolicy, type SynthesisOutput } from './synthesizer';
import type { Counterexample, GuardrailEvent, PolicyBundle, ProviderMode } from './types';

export interface ProposerResponse {
  synthesis: SynthesisOutput;
  usedFallback: boolean;
  blockedEvents: GuardrailEvent[];
  note: string;
}

export interface PolicyProposer {
  readonly mode: ProviderMode;
  propose(params: {
    currentBundle: PolicyBundle;
    round: number;
    counterexamples: Counterexample[];
    strategyOverride?: string;
  }): Promise<ProposerResponse>;
}

export class LocalDeterministicProposer implements PolicyProposer {
  readonly mode: ProviderMode = 'local_deterministic';

  async propose(params: {
    currentBundle: PolicyBundle;
    round: number;
    counterexamples: Counterexample[];
    strategyOverride?: string;
  }): Promise<ProposerResponse> {
    const synthesis = synthesizeCandidatePolicy({
      currentBundle: params.currentBundle,
      round: params.round,
      counterexamples: params.counterexamples,
      strategyOverride: params.strategyOverride,
    });
    return {
      synthesis,
      usedFallback: false,
      blockedEvents: [],
      note: `Deterministic algebraic synthesizer applied strategy ${synthesis.strategyUsed}.`,
    };
  }
}

export class LiveGeminiProposer implements PolicyProposer {
  readonly mode: ProviderMode = 'live_gemini_byok';
  private readonly apiKey: string;
  private readonly model: string;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;

  constructor(
    apiKey: string,
    model = 'gemini-2.5-flash',
    fetchImpl: typeof fetch = globalThis.fetch,
    timeoutMs = 10_000
  ) {
    this.apiKey = apiKey;
    this.model = model;
    this.fetchImpl = fetchImpl;
    this.timeoutMs = timeoutMs;
  }

  async propose(params: {
    currentBundle: PolicyBundle;
    round: number;
    counterexamples: Counterexample[];
    strategyOverride?: string;
  }): Promise<ProposerResponse> {
    const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(this.model)}:generateContent?key=${encodeURIComponent(this.apiKey)}`;
    const prompt = [
      'You are an Untrusted IAM Remediation Proposer inside SentinelDAG CEGAR.',
      'Return ONLY valid JSON matching { "rationale": string, "strategyId": string, "patches": [{ "principalId": string, "statementSid": string, "action": string, "resource": string }] }.',
      'Never grant Action:* or iam:* on Resource:*.',
      `Round: ${params.round}`,
      `Counterexamples: ${JSON.stringify(params.counterexamples.slice(-2))}`,
      `WorkloadContracts: ${JSON.stringify(params.currentBundle.workloadContracts)}`,
    ].join('\n');

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const response = await this.fetchImpl(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          contents: [{ parts: [{ text: prompt }] }],
          generationConfig: { responseMimeType: 'application/json', temperature: 0.1 },
        }),
      });

      if (!response.ok) {
        const fallback = synthesizeCandidatePolicy(params);
        return {
          synthesis: fallback,
          usedFallback: true,
          blockedEvents: [],
          note: `Gemini API returned HTTP ${response.status}; Circuit Breaker fell back to Deterministic Synthesizer (${fallback.strategyUsed}).`,
        };
      }

      const data = (await response.json()) as {
        candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
      };
      const rawText = data.candidates?.[0]?.content?.parts?.[0]?.text ?? '';
      const parsed = JSON.parse(rawText) as UntrustedProposal;

      const guardrail = validateUntrustedProposal(parsed);
      if (!guardrail.ok) {
        const fallback = synthesizeCandidatePolicy(params);
        return {
          synthesis: fallback,
          usedFallback: true,
          blockedEvents: guardrail.events,
          note: `Untrusted Gemini proposal rejected by Guardrail Gate (${guardrail.reasons.join('; ')}); fell back to Deterministic Synthesizer (${fallback.strategyUsed}).`,
        };
      }

      const synthesis = synthesizeCandidatePolicy({
        ...params,
        untrustedProposal: parsed,
      });
      return {
        synthesis,
        usedFallback: false,
        blockedEvents: [],
        note: `Gemini BYOK proposal validated by Schema & Guardrail gates (${parsed.strategyId ?? synthesis.strategyUsed}).`,
      };
    } catch (err) {
      const fallback = synthesizeCandidatePolicy(params);
      return {
        synthesis: fallback,
        usedFallback: true,
        blockedEvents: [],
        note: `Gemini BYOK call failed (${err instanceof Error ? err.message : String(err)}); fell back to Deterministic Synthesizer (${fallback.strategyUsed}).`,
      };
    } finally {
      clearTimeout(timer);
    }
  }
}
