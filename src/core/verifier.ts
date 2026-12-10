import { findAttackPaths } from './attackGraph';
import { evaluateIamAccess } from './iamEvaluator';
import { evaluateK8sAccess } from './k8sEvaluator';
import type {
  AttackGraphAnalysis,
  Counterexample,
  PolicyBundle,
  UnsatConflictPair,
  UnsatCore,
  WorkloadEvaluationResult,
} from './types';

export interface VerificationResult {
  passed: boolean;
  graphAnalysis: AttackGraphAnalysis;
  workloadResults: WorkloadEvaluationResult[];
  counterexample?: Counterexample;
}

export function evaluateWorkloadContracts(bundle: PolicyBundle): WorkloadEvaluationResult[] {
  const results: WorkloadEvaluationResult[] = [];
  for (const wc of bundle.workloadContracts) {
    if (wc.kind === 'AWS_IAM' && bundle.iam && wc.iamRequest) {
      const evalRes = evaluateIamAccess(bundle.iam, wc.iamRequest);
      results.push({
        contractId: wc.id,
        description: wc.description,
        expectedAllowed: wc.expectedAllowed,
        actualAllowed: evalRes.allowed,
        passed: evalRes.allowed === wc.expectedAllowed,
        reason: evalRes.reason,
      });
    } else if (wc.kind === 'K8S_RBAC' && bundle.k8s && wc.k8sRequest) {
      const evalRes = evaluateK8sAccess(bundle.k8s, wc.k8sRequest);
      results.push({
        contractId: wc.id,
        description: wc.description,
        expectedAllowed: wc.expectedAllowed,
        actualAllowed: evalRes.allowed,
        passed: evalRes.allowed === wc.expectedAllowed,
        reason: evalRes.reason,
      });
    }
  }
  return results;
}

/**
 * Independent Formal Verifier:
 * Evaluates BOTH Safety (0 attack paths) AND Liveness (100% workload contracts passing).
 * Returns structured Counterexample if either invariant fails.
 */
export function verifyPolicyBundle(bundle: PolicyBundle, round: number): VerificationResult {
  const graphAnalysis = findAttackPaths(bundle);
  const workloadResults = evaluateWorkloadContracts(bundle);

  const failedWorkload = workloadResults.find((w) => !w.passed);
  if (failedWorkload) {
    const wc = bundle.workloadContracts.find((c) => c.id === failedWorkload.contractId);
    return {
      passed: false,
      graphAnalysis,
      workloadResults,
      counterexample: {
        round,
        type: 'LIVENESS',
        violatedContractId: failedWorkload.contractId,
        summary: `Liveness Counterexample: Workload contract "${failedWorkload.contractId}" (${failedWorkload.description}) broke — ${failedWorkload.reason}`,
        requiredPrincipalId: wc?.iamRequest?.principalId ?? wc?.k8sRequest?.subject,
        requiredAction: wc?.iamRequest?.action ?? wc?.k8sRequest?.verb,
        requiredResource: wc?.iamRequest?.resource ?? wc?.k8sRequest?.resource,
        requiredContext: wc?.iamRequest?.context,
      },
    };
  }

  if (graphAnalysis.paths.length > 0) {
    const firstPath = graphAnalysis.paths[0]!;
    return {
      passed: false,
      graphAnalysis,
      workloadResults,
      counterexample: {
        round,
        type: 'SAFETY',
        survivingPath: firstPath,
        summary: `Safety Counterexample: ${graphAnalysis.paths.length} escalation path(s) remain, e.g. ${firstPath.summary}`,
      },
    };
  }

  return {
    passed: true,
    graphAnalysis,
    workloadResults,
  };
}

/**
 * Computes Minimal Conflict Set (UNSAT Core) by isolating exact workload assertions
 * whose required permissions inherently create an unmitigatable escalation edge.
 */
export function computeUnsatCore(bundle: PolicyBundle, oscillationDetected: boolean): UnsatCore {
  const minimalConflicts: UnsatConflictPair[] = [];

  for (const wc of bundle.workloadContracts) {
    if (!wc.expectedAllowed) continue;

    if (wc.kind === 'AWS_IAM' && wc.iamRequest && bundle.iam) {
      const isolatedBundle = structuredClone(bundle);
      isolatedBundle.workloadContracts = [wc];
      const ctxEntries = Object.entries(wc.iamRequest.context ?? {});
      for (const p of isolatedBundle.iam!.principals) {
        if (p.isAdminTarget) continue;
        p.permissionBoundary = undefined;
        if (p.id === wc.iamRequest.principalId || p.arn === wc.iamRequest.principalId) {
          p.identityPolicies = [
            {
              id: 'unsat-probe',
              Version: '2012-10-17',
              Statement: [
                {
                  Sid: 'ProbeOnlyThisWorkload',
                  Effect: 'Allow',
                  Action: wc.iamRequest.action,
                  Resource: wc.iamRequest.resource,
                  ...(ctxEntries.length > 0 ? { Condition: { StringEquals: Object.fromEntries(ctxEntries) } } : {}),
                },
              ],
            },
          ];
        } else {
          p.identityPolicies = [];
        }
      }
      const probeGraph = findAttackPaths(isolatedBundle);
      if (probeGraph.paths.length > 0) {
        const hop = probeGraph.paths[0]!.hops[0]!;
        minimalConflicts.push({
          workloadContractId: wc.id,
          workloadAction: wc.iamRequest.action,
          workloadResource: wc.iamRequest.resource,
          escalationRuleId: hop.escalationRuleId,
          reason: `Workload "${wc.id}" requires ${wc.iamRequest.action} on ${wc.iamRequest.resource}, which directly satisfies escalation rule ${hop.escalationRuleId} to ${probeGraph.paths[0]!.target}.`,
        });
      }
    } else if (wc.kind === 'K8S_RBAC' && wc.k8sRequest && bundle.k8s) {
      const isolatedBundle = structuredClone(bundle);
      isolatedBundle.workloadContracts = [wc];
      isolatedBundle.k8s!.roles = [
        {
          kind: 'ClusterRole',
          name: 'unsat-probe-role',
          rules: [
            {
              apiGroups: [wc.k8sRequest.apiGroup],
              resources: [wc.k8sRequest.resource],
              verbs: [wc.k8sRequest.verb],
            },
          ],
        },
      ];
      isolatedBundle.k8s!.bindings = [
        {
          kind: 'ClusterRoleBinding',
          name: 'unsat-probe-bind',
          subjects: [
            {
              kind: 'ServiceAccount',
              name: wc.k8sRequest.subject.split(':').pop() ?? 'probe',
              namespace: wc.k8sRequest.namespace,
              isEntryPoint: true,
            },
          ],
          roleRef: { kind: 'ClusterRole', name: 'unsat-probe-role' },
        },
      ];
      const probeGraph = findAttackPaths(isolatedBundle);
      if (probeGraph.paths.length > 0) {
        const hop = probeGraph.paths[0]!.hops[0]!;
        minimalConflicts.push({
          workloadContractId: wc.id,
          workloadAction: `${wc.k8sRequest.verb}:${wc.k8sRequest.resource}`,
          workloadResource: wc.k8sRequest.namespace,
          escalationRuleId: hop.escalationRuleId,
          reason: `K8s workload "${wc.id}" directly satisfies escalation rule ${hop.escalationRuleId}.`,
        });
      }
    }
  }

  return {
    minimalConflicts,
    oscillationDetected,
    explanation:
      minimalConflicts.length > 0
        ? `Irreconcilable Safety vs. Liveness conflict detected (${minimalConflicts.length} minimal conflict pair(s)): no IAM/RBAC policy can simultaneously grant ${minimalConflicts.map((c) => c.workloadAction).join(', ')} and achieve 0 privilege-escalation paths.`
        : 'CEGAR refinement budget exhausted without satisfying both Safety and Liveness constraints.',
    recommendedEscalation:
      'Scope the workload target to a dedicated non-privileged role/resource ARN or require explicit human break-glass approval with time-bound MFA conditions.',
  };
}
