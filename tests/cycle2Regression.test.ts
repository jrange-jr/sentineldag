import { afterEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { evaluateIamAccess } from '../src/core/iamEvaluator';
import { generateGovernanceReport, formatGovernanceMarkdown } from '../src/core/governanceReport';
import { validateAndSanitizeBundle, validateUntrustedProposal } from '../src/core/guardrails';
import { EpisodicPatternCache, InMemoryStore } from '../src/core/memory';
import { SentinelOrchestrator } from '../src/core/orchestrator';
import { computeUnsatCore } from '../src/core/verifier';
import { getScenarioById } from '../src/core/scenarios';
import { createServer } from '../src/server/index';
import type { IAMBundle } from '../src/core/types';

const cleanupPaths: string[] = [];

afterEach(() => {
  for (const p of cleanupPaths.splice(0)) {
    fs.rmSync(p, { recursive: true, force: true });
  }
});

describe('Cycle 2 Regression Suite — Resource Explicit Deny, Truthful FAILED Governance, UNSAT Conditioning & Live SSE', () => {
  it('enforces Explicit Deny in resourcePolicies even when identityPolicies allows the action', () => {
    const iam: IAMBundle = {
      principals: [
        {
          id: 'role:dev',
          arn: 'arn:aws:iam::111122223333:role/dev',
          type: 'Role',
          tags: {},
          identityPolicies: [
            {
              id: 'dev-allow-s3',
              Version: '2012-10-17',
              Statement: [{ Sid: 'AllowS3', Effect: 'Allow', Action: 's3:*', Resource: '*' }],
            },
          ],
        },
      ],
      scps: [],
      resourcePolicies: [
        {
          id: 'bucket-deny',
          Version: '2012-10-17',
          Statement: [
            {
              Sid: 'DenyUnencryptedOrDev',
              Effect: 'Deny',
              Principal: 'arn:aws:iam::111122223333:role/dev',
              Action: 's3:GetObject',
              Resource: 'arn:aws:s3:::prod-vault/*',
            },
          ],
        },
      ],
    };

    const res = evaluateIamAccess(iam, {
      principalId: 'role:dev',
      action: 's3:GetObject',
      resource: 'arn:aws:s3:::prod-vault/secret.txt',
      context: {},
    });
    expect(res.allowed).toBe(false);
    expect(res.decision).toBe('EXPLICIT_DENY');
  });

  it('reports 0% blast-radius reduction and accurate FAILED summary (never UNSAT/100%) when InputGuardrail rejects a run', async () => {
    const store = new InMemoryStore();
    const orchestrator = new SentinelOrchestrator(store, new EpisodicPatternCache(store));
    const failedRun = await orchestrator.run({
      bundle: { id: 'bad', name: 'bad', kind: 'K8S_RBAC', workloadContracts: [], k8s: { roles: [null], bindings: [] } },
      provider: { mode: 'local_deterministic' },
    });

    expect(failedRun.status).toBe('FAILED');
    const gov = generateGovernanceReport(failedRun);
    expect(gov.blastRadiusReductionPct).toBe(0);
    expect(gov.executiveSummary).not.toContain('UNSAT');
    expect(gov.executiveSummary.toLowerCase()).toContain('halted');

    const md = formatGovernanceMarkdown(gov);
    expect(md).not.toContain('Minimal UNSAT Core');
    expect(md).toContain('FAILED');
  });

  it('does not falsely flag a conditioned safe workload as an UNSAT conflict in computeUnsatCore', () => {
    const scenario = getScenarioById('aws-cicd-escalation')!;
    const unsat = computeUnsatCore(scenario, false);
    // wc-ci-passrole-lambda is conditioned to iam:PassedToService=lambda.amazonaws.com on non-admin lambda-exec-safe
    expect(unsat.minimalConflicts.length).toBe(0);
  });

  it('validates principal tags, iamRequest.context, and untrusted patch.resource ARN syntax', () => {
    const badTagsBundle = {
      id: 'bad-tags',
      name: 'Bad Tags',
      kind: 'AWS_IAM',
      workloadContracts: [],
      iam: {
        scps: [],
        resourcePolicies: [],
        principals: [
          {
            id: 'role:a',
            arn: 'arn:aws:iam::123456789012:role/a',
            type: 'Role',
            tags: 'not-an-object',
            identityPolicies: [],
          },
        ],
      },
    };
    expect(validateAndSanitizeBundle(badTagsBundle).ok).toBe(false);

    const badPatchResource = {
      rationale: 'valid rationale',
      patches: [{ principalId: 'role:ci', action: 's3:GetObject', resource: 'not an arn!!' }],
    };
    expect(validateUntrustedProposal(badPatchResource).ok).toBe(false);
  });

  it('streams live spans over /api/runs/:id/stream when started asynchronously via POST /api/runs/start', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentineldag-sse-'));
    cleanupPaths.push(tmpDir);
    const srv = createServer({ port: 0, dbPath: path.join(tmpDir, 'sse.sqlite'), retryBaseDelayMs: 5 });
    const port = await srv.start();

    try {
      const base = `http://127.0.0.1:${port}`;
      const startRes = await fetch(`${base}/api/runs/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenarioId: 'aws-cicd-escalation', provider: { mode: 'local_deterministic' } }),
      });
      expect(startRes.status).toBe(202);
      const { runId } = (await startRes.json()) as { runId: string };
      expect(runId).toBeTruthy();

      const streamRes = await fetch(`${base}/api/runs/${runId}/stream`);
      expect(streamRes.status).toBe(200);
      const bodyText = await streamRes.text();
      expect(bodyText).toContain('event: span');
      expect(bodyText).toContain('event: complete');

      const finalRunRes = await fetch(`${base}/api/runs/${runId}`);
      expect(finalRunRes.status).toBe(200);
      const finalRun = (await finalRunRes.json()) as { status: string; proof?: { attackPathsAfter: number } };
      expect(finalRun.status).toBe('VERIFIED');
      expect(finalRun.proof?.attackPathsAfter).toBe(0);
    } finally {
      await srv.stop();
    }
  });
});
