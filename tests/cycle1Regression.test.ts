import { describe, expect, it } from 'vitest';
import { findAttackPaths } from '../src/core/attackGraph';
import { validateAndSanitizeBundle } from '../src/core/guardrails';
import { wildcardMatch } from '../src/core/iamEvaluator';
import { EpisodicPatternCache, InMemoryStore } from '../src/core/memory';
import { SentinelOrchestrator } from '../src/core/orchestrator';
import { LiveGeminiProposer } from '../src/core/providers';
import { getScenarioById } from '../src/core/scenarios';
import type { PolicyBundle } from '../src/core/types';

describe('Cycle 1 Regression Suite — Generalization, Guardrails, ReDoS & Circuit Breaker', () => {
  it('discovers and neutralizes multi-hop escalation on arbitrary non-demo AWS account IDs (998877665544)', async () => {
    const customAcctBundle: PolicyBundle = {
      id: 'custom-acct-9988',
      name: 'Custom Account 998877665544',
      kind: 'AWS_IAM',
      workloadContracts: [
        {
          id: 'wc-custom-s3',
          description: 'Read custom tenant bucket',
          kind: 'AWS_IAM',
          expectedAllowed: true,
          iamRequest: {
            principalId: 'role:app-ci',
            action: 's3:GetObject',
            resource: 'arn:aws:s3:::tenant-9988-artifacts/*',
            context: {},
          },
        },
      ],
      iam: {
        scps: [],
        resourcePolicies: [],
        principals: [
          {
            id: 'role:app-ci',
            arn: 'arn:aws:iam::998877665544:role/app-ci',
            type: 'Role',
            isEntryPoint: true,
            tags: {},
            identityPolicies: [
              {
                id: 'ci-wide',
                Version: '2012-10-17',
                Statement: [
                  {
                    Sid: 'Overbroad',
                    Effect: 'Allow',
                    Action: ['s3:GetObject', 'sts:AssumeRole', 'iam:PassRole', 'lambda:CreateFunction'],
                    Resource: '*',
                  },
                ],
              },
            ],
          },
          {
            id: 'role:helper-ops',
            arn: 'arn:aws:iam::998877665544:role/helper-ops',
            type: 'Role',
            tags: {},
            identityPolicies: [
              {
                id: 'helper-iam',
                Version: '2012-10-17',
                Statement: [
                  { Sid: 'Mutate', Effect: 'Allow', Action: ['iam:CreatePolicyVersion'], Resource: '*' },
                ],
              },
            ],
            trustPolicy: {
              id: 'helper-trust',
              Version: '2012-10-17',
              Statement: [
                {
                  Sid: 'TrustAppCi',
                  Effect: 'Allow',
                  Action: 'sts:AssumeRole',
                  Principal: 'arn:aws:iam::998877665544:role/app-ci',
                  Resource: 'arn:aws:iam::998877665544:role/helper-ops',
                },
              ],
            },
          },
          {
            id: 'role:root-sec-admin',
            arn: 'arn:aws:iam::998877665544:role/root-sec-admin',
            type: 'Role',
            isAdminTarget: true,
            tags: {},
            identityPolicies: [
              {
                id: 'admin-all',
                Version: '2012-10-17',
                Statement: [{ Sid: 'All', Effect: 'Allow', Action: '*', Resource: '*' }],
              },
            ],
          },
        ],
      },
    };

    const baseline = findAttackPaths(customAcctBundle);
    expect(baseline.paths.length).toBeGreaterThanOrEqual(1);

    const store = new InMemoryStore();
    const orchestrator = new SentinelOrchestrator(store, new EpisodicPatternCache(store));
    const res = await orchestrator.run({
      bundle: customAcctBundle,
      provider: { mode: 'local_deterministic' },
    });
    expect(res.status).toBe('VERIFIED');
    expect(res.proof!.attackPathsBefore).toBeGreaterThanOrEqual(1);
    expect(res.proof!.attackPathsAfter).toBe(0);
    expect(res.proof!.workloadPassRate).toBe(1);
  });

  it('preserves User and Group K8s subject kinds during least-privilege synthesis', async () => {
    const k8sUserBundle: PolicyBundle = {
      id: 'k8s-user-subject',
      name: 'K8s User Subject Test',
      kind: 'K8S_RBAC',
      workloadContracts: [
        {
          id: 'wc-user-pods',
          description: 'Developer user lists pods in dev',
          kind: 'K8S_RBAC',
          expectedAllowed: true,
          k8sRequest: {
            subject: 'user:alice',
            namespace: 'dev',
            apiGroup: '',
            resource: 'pods',
            verb: 'get',
          },
        },
      ],
      k8s: {
        roles: [
          {
            kind: 'ClusterRole',
            name: 'dev-broad',
            rules: [
              { apiGroups: [''], resources: ['pods'], verbs: ['get'] },
              { apiGroups: [''], resources: ['users'], verbs: ['impersonate'] },
            ],
          },
          { kind: 'ClusterRole', name: 'cluster-admin', rules: [{ apiGroups: ['*'], resources: ['*'], verbs: ['*'] }] },
        ],
        bindings: [
          {
            kind: 'ClusterRoleBinding',
            name: 'bind-alice',
            subjects: [{ kind: 'User', name: 'alice', isEntryPoint: true }],
            roleRef: { kind: 'ClusterRole', name: 'dev-broad' },
          },
        ],
      },
    };

    const store = new InMemoryStore();
    const res = await new SentinelOrchestrator(store, new EpisodicPatternCache(store)).run({
      bundle: k8sUserBundle,
      provider: { mode: 'local_deterministic' },
    });
    expect(res.status).toBe('VERIFIED');
    expect(res.proof!.attackPathsAfter).toBe(0);
    expect(res.proof!.workloadPassRate).toBe(1);
    expect(res.finalBundle.k8s!.bindings.some((b) => b.subjects.some((s) => s.kind === 'User' && s.name === 'alice'))).toBe(true);
  });

  it('materializes valid LiveGeminiProposer patches onto candidate AST and catches unsafe schema-valid LLM patches at FormalVerifier', async () => {
    const store = new InMemoryStore();
    let callNum = 0;
    const geminiMockFetch: typeof fetch = async () => {
      callNum += 1;
      // Call 1: schema-valid patch that STILL leaves iam:AttachRolePolicy escalation (caught by FormalVerifier, NOT blindly trusted)
      // Call 2+: schema-valid least-privilege patch for ci-runner
      const payload =
        callNum === 1
          ? {
              rationale: 'Attempt 1: allow s3:GetObject plus iam:AttachRolePolicy',
              strategyId: 'LLM_ATTEMPT_UNSAFE',
              patches: [
                {
                  principalId: 'role:ci-runner',
                  statementSid: 'LlmUnsafePatch',
                  action: ['s3:GetObject', 'iam:AttachRolePolicy'],
                  resource: '*',
                },
              ],
            }
          : {
              rationale: 'Attempt 2: strict least-privilege patch',
              strategyId: 'LLM_SAFE_PATCH',
              patches: [
                {
                  principalId: 'role:ci-runner',
                  statementSid: 'LlmSafeS3',
                  action: 's3:GetObject',
                  resource: 'arn:aws:s3:::alpha-deploy-artifacts/release.zip',
                },
              ],
            };
      return new Response(
        JSON.stringify({ candidates: [{ content: { parts: [{ text: JSON.stringify(payload) }] } }] }),
        { status: 200 }
      );
    };

    const orchestrator = new SentinelOrchestrator(store, new EpisodicPatternCache(store), {
      retryBaseDelayMs: 2,
      customProposer: new LiveGeminiProposer('test-key', 'gemini-2.5-flash', geminiMockFetch),
    });

    const result = await orchestrator.run({
      bundle: getScenarioById('aws-cicd-escalation')!,
      provider: { mode: 'live_gemini_byok', apiKey: 'test-key' },
    });

    // Round 1 applied LLM_ATTEMPT_UNSAFE and FormalVerifier rejected it with a LIVENESS or SAFETY counterexample;
    // subsequent CEGAR rounds converged safely with 0 attack paths and 100% workload liveness!
    expect(result.status).toBe('VERIFIED');
    expect(result.proof!.attackPathsAfter).toBe(0);
    expect(result.proof!.workloadPassRate).toBe(1);
    expect(result.roundSnapshots[1]?.bundle.iam?.principals[0]?.identityPolicies[0]?.Statement.some((s) => s.Sid === 'LlmUnsafePatch')).toBe(true);
  });

  it('trips CircuitBreaker OPEN cleanly when consecutive chaos faults exceed failureThreshold (>=3)', async () => {
    const store = new InMemoryStore();
    const orchestrator = new SentinelOrchestrator(store, new EpisodicPatternCache(store), {
      retryBaseDelayMs: 2,
    });

    const res = await orchestrator.run({
      bundle: getScenarioById('aws-cicd-escalation')!,
      provider: { mode: 'local_deterministic' },
      chaos: { faultMode: 'timeout', failCount: 5, targetNode: 'PolicySynthesizer' },
    });

    expect(res.status).toBe('FAILED');
    expect(res.circuitBreakerState).toBe('OPEN');
    expect(res.spans.some((s) => s.nodeId === 'CircuitBreaker' && s.status === 'BLOCKED')).toBe(true);
  });

  it('rejects nested malformed K8s/IAM/WorkloadContract schemas at InputGuardrail and resists ReDoS glob matching', () => {
    const badK8s = {
      id: 'bad-k8s',
      name: 'Malformed K8s',
      kind: 'K8S_RBAC',
      workloadContracts: [],
      k8s: { roles: [null], bindings: [{ subjects: 'not-an-array' }] },
    };
    const k8sCheck = validateAndSanitizeBundle(badK8s);
    expect(k8sCheck.ok).toBe(false);
    expect(k8sCheck.events.some((e) => e.category === 'SCHEMA_VIOLATION')).toBe(true);

    const badWc = {
      id: 'bad-wc',
      name: 'Malformed Workload Contract',
      kind: 'AWS_IAM',
      workloadContracts: [{ id: 123, kind: 'AWS_IAM' }],
      iam: { principals: [], scps: [null], resourcePolicies: [] },
    };
    const wcCheck = validateAndSanitizeBundle(badWc);
    expect(wcCheck.ok).toBe(false);

    // ReDoS stress test on wildcardMatch: must complete in < 20ms
    const t0 = performance.now();
    const matched = wildcardMatch('a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b', 'a'.repeat(60));
    const elapsed = performance.now() - t0;
    expect(matched).toBe(false);
    expect(elapsed).toBeLessThan(20);
  });
});
