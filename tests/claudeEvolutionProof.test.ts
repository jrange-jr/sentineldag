import { describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { EpisodicPatternCache, InMemoryStore } from '../src/core/memory';
import { SentinelOrchestrator } from '../src/core/orchestrator';
import {
  buildPortableProof,
  computeProofHash,
  PORTABLE_PROOF_FORMAT,
  tamperPortableProof,
  verifyPortableProof,
} from '../src/core/proofVerifier';
import { getScenarioById, SCENARIOS } from '../src/core/scenarios';
import type { RunResult } from '../src/core/types';

async function runScenario(id: string): Promise<RunResult> {
  const store = new InMemoryStore();
  const orchestrator = new SentinelOrchestrator(store, new EpisodicPatternCache(store), { retryBaseDelayMs: 1 });
  return orchestrator.run({
    bundle: structuredClone(getScenarioById(id)!),
    provider: { mode: 'local_deterministic' },
    chaos: { faultMode: 'none' },
  });
}

describe('Claude Opus 5.5 Evolution — Independently Re-Verifiable Portable Proof Certificates', () => {
  it('orchestrator certificate hash is reproducible from the exported portable proof alone', async () => {
    const run = await runScenario('aws-cicd-escalation');
    const portable = buildPortableProof(run)!;
    expect(portable.format).toBe(PORTABLE_PROOF_FORMAT);
    expect(portable.finalBundle).toEqual(run.finalBundle);
    const recomputed = await computeProofHash({
      runId: portable.certificate.runId,
      bundleId: portable.certificate.bundleId,
      attackPathsBefore: portable.certificate.attackPathsBefore,
      workloadPassRate: portable.certificate.workloadPassRate,
      cegarRounds: portable.certificate.cegarRounds,
      finalBundle: portable.finalBundle,
    });
    expect(recomputed).toBe(run.proof!.sha256);
  });

  it('every VERIFIED stress-test preset produces a proof that independently re-verifies (hash, schema, safety, liveness, baseline)', async () => {
    let verifiedCount = 0;
    for (const sc of SCENARIOS) {
      const run = await runScenario(sc.id);
      if (run.status !== 'VERIFIED') {
        expect(buildPortableProof(run)).toBeNull();
        continue;
      }
      verifiedCount += 1;
      // Simulate real export: JSON round-trip like a downloaded file
      const exported = JSON.parse(JSON.stringify(buildPortableProof(run)));
      const report = await verifyPortableProof(exported);
      expect(report.valid, `${sc.id}: ${JSON.stringify(report.checks.filter((c) => !c.passed))}`).toBe(true);
      expect(report.checks.map((c) => c.id)).toEqual(['FORMAT', 'SCHEMA', 'HASH', 'SAFETY', 'LIVENESS', 'BASELINE']);
      expect(report.checks.every((c) => c.passed)).toBe(true);
      expect(report.recomputedSha256).toBe(run.proof!.sha256);
    }
    expect(verifiedCount).toBeGreaterThanOrEqual(5);
  });

  it('tampered final policy (boundary stripped + wildcard grant) is rejected: hash mismatch AND a real surviving attack path', async () => {
    for (const id of ['aws-cicd-escalation', 'k8s-rbac-escalation']) {
      const run = await runScenario(id);
      const tampered = tamperPortableProof(buildPortableProof(run)!);
      const report = await verifyPortableProof(tampered);
      expect(report.valid).toBe(false);
      expect(report.checks.find((c) => c.id === 'HASH')!.passed).toBe(false);
      const safety = report.checks.find((c) => c.id === 'SAFETY')!;
      expect(safety.passed, `${id} safety should fail after tamper`).toBe(false);
      expect(safety.detail).toMatch(/attack path/i);
    }
  });

  it('forged certificate numbers (inflated attackPathsBefore) are rejected by hash and baseline re-computation', async () => {
    const run = await runScenario('aws-lambda-pivot');
    const forged = buildPortableProof(run)!;
    forged.certificate.attackPathsBefore = 99;
    const report = await verifyPortableProof(forged);
    expect(report.valid).toBe(false);
    expect(report.checks.find((c) => c.id === 'HASH')!.passed).toBe(false);
    expect(report.checks.find((c) => c.id === 'BASELINE')!.passed).toBe(false);
  });

  it('rejects garbage / wrong-format / schema-invalid input without throwing', async () => {
    for (const bad of [null, 42, 'x', {}, { format: 'other' }, { format: PORTABLE_PROOF_FORMAT, certificate: {}, finalBundle: { id: 1 } }]) {
      const report = await verifyPortableProof(bad);
      expect(report.valid).toBe(false);
      expect(report.checks.some((c) => !c.passed)).toBe(true);
    }
  });

  it('certificate advertises a real CLI command, and that CLI verifies a valid file (exit 0) and rejects a tampered one (exit 1)', async () => {
    const run = await runScenario('aws-cicd-escalation');
    expect(run.proof!.cliVerifyCommand).toBe(`npm run verify-proof -- sentineldag-proof-${run.runId}.json`);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentineldag-proof-'));
    try {
      const goodPath = path.join(tmpDir, 'good.json');
      const badPath = path.join(tmpDir, 'bad.json');
      const portable = buildPortableProof(run)!;
      fs.writeFileSync(goodPath, JSON.stringify(portable, null, 2));
      fs.writeFileSync(badPath, JSON.stringify(tamperPortableProof(portable), null, 2));
      const tsxBin = path.resolve('node_modules', '.bin', 'tsx');
      const out = execFileSync(tsxBin, ['scripts/verifyProof.ts', goodPath], { encoding: 'utf8' });
      expect(out).toContain('VALID');
      let exitCode = 0;
      let badOut = '';
      try {
        execFileSync(tsxBin, ['scripts/verifyProof.ts', badPath], { encoding: 'utf8' });
      } catch (err) {
        const e = err as { status: number; stdout: string };
        exitCode = e.status;
        badOut = e.stdout;
      }
      expect(exitCode).toBe(1);
      expect(badOut).toContain('INVALID');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
