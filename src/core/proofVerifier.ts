/**
 * Independently Re-Verifiable Portable Proof Certificates.
 *
 * A portable proof bundles the certificate together with the exact original and final
 * policy bundles, so anyone can re-derive every claim without trusting the run that
 * produced it:
 *   FORMAT   -> recognized file format & certificate fields
 *   SCHEMA   -> final + original bundles pass the same InputGuardrail schema checks
 *   HASH     -> SHA-256 recomputed over the canonical payload matches the certificate
 *   SAFETY   -> attack-graph solver re-run on the final policy finds 0 escalation paths
 *   LIVENESS -> every workload contract re-evaluates as satisfied
 *   BASELINE -> attack-graph solver re-run on the original policy matches attackPathsBefore
 *
 * Pure & isomorphic: runs identically in the browser (Re-Verify button) and Node (CLI).
 */
import { findAttackPaths } from './attackGraph';
import { canonicalStringify, sha256Hex } from './crypto';
import { validateAndSanitizeBundle } from './guardrails';
import type { PolicyBundle, ProofCertificate, RunResult } from './types';
import { evaluateWorkloadContracts } from './verifier';

export const PORTABLE_PROOF_FORMAT = 'sentineldag-portable-proof/v1';

export interface ProofHashInput {
  runId: string;
  bundleId: string;
  attackPathsBefore: number;
  workloadPassRate: number;
  cegarRounds: number;
  finalBundle: PolicyBundle;
}

/** Single source of truth for the certificate hash payload (used by the orchestrator AND verifier). */
export function buildProofHashPayload(input: ProofHashInput) {
  return {
    runId: input.runId,
    bundleId: input.bundleId,
    attackPathsBefore: input.attackPathsBefore,
    attackPathsAfter: 0,
    workloadPassRate: input.workloadPassRate,
    cegarRounds: input.cegarRounds,
    finalPolicyCanonical: canonicalStringify(input.finalBundle.iam ?? input.finalBundle.k8s),
  };
}

export async function computeProofHash(input: ProofHashInput): Promise<string> {
  return sha256Hex(canonicalStringify(buildProofHashPayload(input)));
}

export function proofCliCommand(runId: string): string {
  return `npm run verify-proof -- sentineldag-proof-${runId}.json`;
}

export interface PortableProof {
  format: typeof PORTABLE_PROOF_FORMAT;
  certificate: ProofCertificate;
  originalBundle: PolicyBundle;
  finalBundle: PolicyBundle;
}

export function buildPortableProof(run: RunResult): PortableProof | null {
  if (run.status !== 'VERIFIED' || !run.proof) return null;
  return {
    format: PORTABLE_PROOF_FORMAT,
    certificate: structuredClone(run.proof),
    originalBundle: structuredClone(run.originalBundle),
    finalBundle: structuredClone(run.finalBundle),
  };
}

export type ProofCheckId = 'FORMAT' | 'SCHEMA' | 'HASH' | 'SAFETY' | 'LIVENESS' | 'BASELINE';

export interface ProofCheck {
  id: ProofCheckId;
  label: string;
  passed: boolean;
  detail: string;
}

export interface ProofVerificationReport {
  valid: boolean;
  checks: ProofCheck[];
  recomputedSha256: string | null;
  durationMs: number;
}

const CHECK_LABELS: Record<ProofCheckId, string> = {
  FORMAT: 'File format & certificate fields',
  SCHEMA: 'Policy schema guardrail',
  HASH: 'SHA-256 recomputed',
  SAFETY: 'Safety: 0 attack paths',
  LIVENESS: 'Liveness: workloads intact',
  BASELINE: 'Baseline attack paths reproduced',
};

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function hasCertificateFields(c: unknown): c is ProofCertificate {
  if (!isRecord(c)) return false;
  return (
    typeof c.runId === 'string' &&
    typeof c.bundleId === 'string' &&
    typeof c.sha256 === 'string' &&
    typeof c.attackPathsBefore === 'number' &&
    typeof c.attackPathsAfter === 'number' &&
    typeof c.workloadPassRate === 'number' &&
    typeof c.cegarRounds === 'number' &&
    typeof c.totalWorkloads === 'number' &&
    typeof c.passedWorkloads === 'number'
  );
}

export async function verifyPortableProof(input: unknown): Promise<ProofVerificationReport> {
  const t0 = performance.now();
  const checks: ProofCheck[] = [];
  const push = (id: ProofCheckId, passed: boolean, detail: string) =>
    checks.push({ id, label: CHECK_LABELS[id], passed, detail });
  const finish = (recomputedSha256: string | null): ProofVerificationReport => ({
    valid: checks.length === 6 && checks.every((c) => c.passed),
    checks,
    recomputedSha256,
    durationMs: Number((performance.now() - t0).toFixed(3)),
  });

  // FORMAT
  if (!isRecord(input) || input.format !== PORTABLE_PROOF_FORMAT || !hasCertificateFields(input.certificate)) {
    push('FORMAT', false, `Not a ${PORTABLE_PROOF_FORMAT} file with a complete certificate.`);
    return finish(null);
  }
  const cert = input.certificate;
  push('FORMAT', true, `${PORTABLE_PROOF_FORMAT} · certificate ${String(cert.certificateId ?? '?')}`);

  // SCHEMA (untrusted file -> same InputGuardrail used on live inputs)
  const finalGuard = validateAndSanitizeBundle(input.finalBundle);
  const originalGuard = validateAndSanitizeBundle(input.originalBundle);
  if (!finalGuard.ok || !finalGuard.sanitized || !originalGuard.ok || !originalGuard.sanitized) {
    const errs = [...finalGuard.errors, ...originalGuard.errors].slice(0, 2).join(' | ');
    push('SCHEMA', false, `Bundle rejected by guardrail: ${errs || 'invalid bundle'}`);
    return finish(null);
  }
  push('SCHEMA', true, 'Original and final bundles pass schema, depth, and size guardrails.');
  const finalBundle = input.finalBundle as PolicyBundle;
  const finalSafe = finalGuard.sanitized;
  const originalSafe = originalGuard.sanitized;

  // HASH (over the file's final policy exactly as exported)
  const recomputed = await computeProofHash({
    runId: cert.runId,
    bundleId: cert.bundleId,
    attackPathsBefore: cert.attackPathsBefore,
    workloadPassRate: cert.workloadPassRate,
    cegarRounds: cert.cegarRounds,
    finalBundle,
  });
  const hashOk = recomputed === cert.sha256 && cert.attackPathsAfter === 0;
  push(
    'HASH',
    hashOk,
    hashOk
      ? `Match ${recomputed.slice(0, 16)}…`
      : `Mismatch: certificate ${cert.sha256.slice(0, 12)}… vs recomputed ${recomputed.slice(0, 12)}… (policy or numbers were altered)`
  );

  // SAFETY
  const finalGraph = findAttackPaths(finalSafe);
  const safetyOk = finalGraph.paths.length === 0;
  push(
    'SAFETY',
    safetyOk,
    safetyOk
      ? 'Attack-graph solver re-run: 0 attack paths remain.'
      : `${finalGraph.paths.length} attack path(s) found, e.g. ${finalGraph.paths[0]!.summary}`
  );

  // LIVENESS
  const workloads = evaluateWorkloadContracts(finalSafe);
  const passed = workloads.filter((w) => w.passed).length;
  const livenessOk =
    passed === workloads.length && passed === cert.passedWorkloads && workloads.length === cert.totalWorkloads;
  push(
    'LIVENESS',
    livenessOk,
    livenessOk
      ? `${passed}/${workloads.length} workload contracts satisfied.`
      : `${passed}/${workloads.length} satisfied (certificate claims ${cert.passedWorkloads}/${cert.totalWorkloads}).`
  );

  // BASELINE
  const baselinePaths = findAttackPaths(originalSafe).paths.length;
  const baselineOk = baselinePaths === cert.attackPathsBefore;
  push(
    'BASELINE',
    baselineOk,
    baselineOk
      ? `Original policy re-analyzed: ${baselinePaths} attack path(s), as certified.`
      : `Original policy has ${baselinePaths} attack path(s) but certificate claims ${cert.attackPathsBefore}.`
  );

  return finish(recomputed);
}

/**
 * Demo / test helper that simulates an attacker editing the "verified" policy after the fact:
 * strips the entry principal's permission boundary and grants a wildcard (IAM), or binds an
 * entry subject to a wildcard ClusterRole (K8s). Hash and safety re-checks must both catch it.
 */
export function tamperPortableProof(proof: PortableProof): PortableProof {
  const forged = structuredClone(proof);
  const fb = forged.finalBundle;
  if (fb.iam) {
    const entry = fb.iam.principals.find((p) => p.isEntryPoint && !p.isAdminTarget) ??
      fb.iam.principals.find((p) => !p.isAdminTarget);
    if (entry) {
      entry.permissionBoundary = undefined;
      entry.identityPolicies.push({
        id: 'tampered-wildcard',
        Version: '2012-10-17',
        Statement: [{ Sid: 'TamperedWildcardGrant', Effect: 'Allow', Action: '*', Resource: '*' }],
      });
    }
  } else if (fb.k8s) {
    const allBindings = [...(proof.originalBundle.k8s?.bindings ?? []), ...fb.k8s.bindings];
    const entrySubject =
      allBindings.flatMap((b) => b.subjects).find((s) => s.isEntryPoint) ?? allBindings[0]?.subjects[0];
    if (entrySubject) {
      fb.k8s.roles.push({
        kind: 'ClusterRole',
        name: 'tampered-wildcard',
        rules: [{ apiGroups: ['*'], resources: ['*'], verbs: ['*'] }],
      });
      fb.k8s.bindings.push({
        kind: 'ClusterRoleBinding',
        name: 'tampered-wildcard-binding',
        subjects: [structuredClone(entrySubject)],
        roleRef: { kind: 'ClusterRole', name: 'tampered-wildcard' },
      });
    }
  }
  return forged;
}
