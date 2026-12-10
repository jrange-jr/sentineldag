import { canonicalStringify } from './crypto';
import type { UntrustedProposal } from './schemas';
import type {
  AttackGraphAnalysis,
  Counterexample,
  IAMPolicy,
  IAMStatement,
  PolicyBundle,
  WorkloadContract,
} from './types';

export interface SynthesisOutput {
  candidate: PolicyBundle;
  strategyUsed: string;
  appliedProposalRationale?: string;
}

const HIGH_RISK_AWS_ACTIONS = new Set([
  'iam:passrole',
  'lambda:createfunction',
  'ec2:runinstances',
  'iam:attachrolepolicy',
  'iam:putrolepolicy',
  'iam:createpolicyversion',
  'sts:assumerole',
  '*',
  'iam:*',
]);

export function computeBundleArchetype(bundle: PolicyBundle, graph: AttackGraphAnalysis): string {
  const ruleIds = Array.from(
    new Set(graph.paths.flatMap((p) => p.hops.map((h) => h.escalationRuleId)))
  ).sort();
  return `${bundle.kind}:${ruleIds.join('+') || 'CLEAN'}`;
}

export function computeWorkloadSignature(contracts: WorkloadContract[]): string {
  const sigs = contracts
    .filter((c) => c.expectedAllowed)
    .map((c) => {
      if (c.iamRequest) return `${c.iamRequest.action}@${Object.keys(c.iamRequest.context).sort().join(',')}`;
      if (c.k8sRequest) return `${c.k8sRequest.verb}:${c.k8sRequest.resource}`;
      return c.id;
    })
    .sort();
  return canonicalStringify(sigs);
}

function buildConditionedStatementsFromContracts(
  principalId: string,
  principalArn: string,
  contracts: WorkloadContract[]
): IAMStatement[] {
  const stmts: IAMStatement[] = [];
  let idx = 1;
  for (const wc of contracts) {
    if (!wc.expectedAllowed || !wc.iamRequest) continue;
    if (wc.iamRequest.principalId !== principalId && wc.iamRequest.principalId !== principalArn) continue;

    const stmt: IAMStatement = {
      Sid: `ScopedWorkload${idx++}`,
      Effect: 'Allow',
      Action: wc.iamRequest.action,
      Resource: wc.iamRequest.resource,
    };
    const ctxEntries = Object.entries(wc.iamRequest.context ?? {});
    if (ctxEntries.length > 0) {
      stmt.Condition = {
        StringEquals: Object.fromEntries(ctxEntries),
      };
    }
    stmts.push(stmt);
  }
  return stmts;
}

function extractAccountId(arn: string): string {
  const parts = arn.split(':');
  return parts[4] && /^\d{12}$/.test(parts[4]) ? parts[4] : '123456789012';
}

function applyUntrustedPatches(
  bundle: PolicyBundle,
  untrustedProposal: UntrustedProposal
): boolean {
  if (!bundle.iam || !untrustedProposal.patches || untrustedProposal.patches.length === 0) {
    return false;
  }
  let appliedAny = false;
  for (const patch of untrustedProposal.patches) {
    if (!patch.principalId || !patch.action) continue;
    const principal = bundle.iam.principals.find(
      (p) => (p.id === patch.principalId || p.arn === patch.principalId) && !p.isAdminTarget
    );
    if (!principal) continue;
    const stmt: IAMStatement = {
      Sid: patch.statementSid ?? 'GeminiProposedPatch',
      Effect: 'Allow',
      Action: patch.action,
      Resource: patch.resource ?? '*',
    };
    principal.identityPolicies = [
      {
        id: 'gemini-proposed-identity',
        Version: '2012-10-17',
        Statement: [stmt],
      },
    ];
    appliedAny = true;
  }
  return appliedAny;
}

function synthesizeAwsRound(
  current: PolicyBundle,
  round: number,
  counterexamples: Counterexample[],
  strategyOverride?: string,
  untrustedProposal?: UntrustedProposal
): SynthesisOutput {
  const next = structuredClone(current);
  const iam = next.iam!;
  const hasLivenessCx = counterexamples.some((c) => c.type === 'LIVENESS');
  const hasSafetyOnlyCx = !hasLivenessCx && counterexamples.some((c) => c.type === 'SAFETY');
  const hasSecondarySafetyCx =
    hasLivenessCx && counterexamples.some((c) => c.type === 'SAFETY' && c.round >= 2);

  // If an untrusted Gemini BYOK proposal contains concrete patches on Round 1 (or when no Boundary override yet),
  // materialize the proposal directly onto the candidate AST so the FormalVerifier can verify or reject it!
  if (
    untrustedProposal?.patches &&
    untrustedProposal.patches.length > 0 &&
    round === 1 &&
    strategyOverride !== 'SCOPE_WORKLOAD_PLUS_PERMISSION_BOUNDARY'
  ) {
    const applied = applyUntrustedPatches(next, untrustedProposal);
    if (applied) {
      return {
        candidate: next,
        strategyUsed: untrustedProposal.strategyId ?? 'GEMINI_PROPOSED_PATCH',
        appliedProposalRationale: untrustedProposal.rationale,
      };
    }
  }

  // Warm cache hit, Safety-only refinement at round>=2, or Round 3+: Full Permission Boundary + Scoped Identity + Intermediate Remediation
  if (
    strategyOverride === 'SCOPE_WORKLOAD_PLUS_PERMISSION_BOUNDARY' ||
    hasSecondarySafetyCx ||
    (hasSafetyOnlyCx && round >= 2) ||
    round >= 3
  ) {
    for (const p of iam.principals) {
      if (p.isAdminTarget) continue;
      const scopedStmts = buildConditionedStatementsFromContracts(p.id, p.arn, next.workloadContracts);

      if (p.isEntryPoint || scopedStmts.length > 0) {
        const requiredActionsLower = new Set(
          scopedStmts.flatMap((s) => (Array.isArray(s.Action) ? s.Action : [s.Action]).map((a) => a.toLowerCase()))
        );
        const alwaysDeniedMutations = ['iam:AttachRolePolicy', 'iam:PutRolePolicy', 'iam:CreatePolicyVersion'];
        const conditionalDenies = ['lambda:CreateFunction', 'ec2:RunInstances', 'sts:AssumeRole'].filter(
          (act) => !requiredActionsLower.has(act.toLowerCase())
        );
        const denyActions = [...alwaysDeniedMutations, ...conditionalDenies];

        const boundaryPolicy: IAMPolicy = {
          id: `${p.id.replace(/[^a-z0-9-]/gi, '-')}-boundary`,
          Version: '2012-10-17',
          Statement: [
            ...(scopedStmts.length > 0
              ? scopedStmts
              : [
                  {
                    Sid: 'BoundaryReadOnlyBaseline',
                    Effect: 'Allow' as const,
                    Action: ['s3:GetObject'],
                    Resource: '*',
                  },
                ]),
            {
              Sid: 'ExplicitDenyEscalationPrimitives',
              Effect: 'Deny',
              Action: denyActions,
              Resource: '*',
            },
          ],
        };
        p.identityPolicies = [
          {
            id: 'least-privilege-identity',
            Version: '2012-10-17',
            Statement:
              scopedStmts.length > 0
                ? scopedStmts
                : [{ Sid: 'NoPrivileges', Effect: 'Deny', Action: '*', Resource: '*' }],
          },
        ];
        p.permissionBoundary = boundaryPolicy;
      } else {
        // Intermediate roles without direct workload contracts: strip escalation primitives
        for (const pol of p.identityPolicies) {
          pol.Statement = pol.Statement.map((stmt) => {
            if (stmt.Effect === 'Deny') return stmt;
            const actions = Array.isArray(stmt.Action) ? stmt.Action : [stmt.Action];
            const filtered = actions.filter((a) => !HIGH_RISK_AWS_ACTIONS.has(a.toLowerCase()));
            return {
              ...stmt,
              Action: filtered.length > 0 ? filtered : ['s3:GetObject'],
            };
          });
        }
      }
    }

    return {
      candidate: next,
      strategyUsed: 'SCOPE_WORKLOAD_PLUS_PERMISSION_BOUNDARY',
      appliedProposalRationale: untrustedProposal?.rationale,
    };
  }

  // Round 2 (after Round 1 Liveness Counterexample):
  // Restore workload-required actions with Condition keys on any principal needing them, while leaving
  // intermediate trust/AssumeRole edges to be audited by FormalVerifier.
  if (hasLivenessCx) {
    for (const p of iam.principals) {
      if (p.isAdminTarget) continue;
      const scopedStmts = buildConditionedStatementsFromContracts(p.id, p.arn, next.workloadContracts);
      if (!p.isEntryPoint && scopedStmts.length === 0) continue;

      const acct = extractAccountId(p.arn);
      const existingAssume = p.identityPolicies.some((pol) =>
        pol.Statement.some((s) => {
          const acts = Array.isArray(s.Action) ? s.Action : [s.Action];
          return s.Effect === 'Allow' && acts.some((a) => a.toLowerCase() === 'sts:assumerole');
        })
      );
      if (existingAssume) {
        scopedStmts.push({
          Sid: 'ResidualAssumeRoleNeedsBoundary',
          Effect: 'Allow',
          Action: 'sts:AssumeRole',
          Resource: `arn:aws:iam::${acct}:role/*`,
        });
      }
      p.identityPolicies = [
        {
          id: 'round2-conditioned-identity',
          Version: '2012-10-17',
          Statement: scopedStmts,
        },
      ];
    }

    return {
      candidate: next,
      strategyUsed: 'CONDITIONED_WORKLOAD_RESTORE',
      appliedProposalRationale: untrustedProposal?.rationale,
    };
  }

  // Cold Round 1: Naive least-privilege stripping of high-risk escalation actions on entry point
  // (intentionally preserves non-PassRole/non-CreateFunction actions like sts:AssumeRole or strips PassRole so Liveness tension is exposed)
  for (const p of iam.principals) {
    if (!p.isEntryPoint) continue;
    for (const pol of p.identityPolicies) {
      pol.Statement = pol.Statement.map((stmt) => {
        if (stmt.Effect === 'Deny') return stmt;
        const actions = Array.isArray(stmt.Action) ? stmt.Action : [stmt.Action];
        const safeActions = actions.filter((a) => {
          const low = a.toLowerCase();
          return (
            low !== 'iam:passrole' &&
            low !== 'lambda:createfunction' &&
            low !== 'ec2:runinstances' &&
            low !== 'iam:attachrolepolicy' &&
            low !== 'iam:putrolepolicy' &&
            low !== 'iam:createpolicyversion' &&
            low !== '*' &&
            low !== 'iam:*'
          );
        });
        return {
          ...stmt,
          Action: safeActions.length > 0 ? safeActions : ['sts:GetCallerIdentity'],
        };
      });
    }
  }

  return {
    candidate: next,
    strategyUsed: 'NAIVE_HIGH_RISK_STRIP',
    appliedProposalRationale: untrustedProposal?.rationale,
  };
}

function synthesizeK8sRound(
  current: PolicyBundle,
  round: number,
  counterexamples: Counterexample[],
  strategyOverride?: string
): SynthesisOutput {
  const next = structuredClone(current);
  const k8s = next.k8s!;
  const hasLivenessCx = counterexamples.some((c) => c.type === 'LIVENESS');

  if (strategyOverride === 'K8S_NAMESPACE_SCOPED_WORKLOAD_RBAC' || hasLivenessCx || round >= 2) {
    // Reconstruct exact least-privilege namespaced roles matching workload contracts
    const newRoles = k8s.roles.filter((r) => r.name === 'cluster-admin');
    const newBindings = k8s.bindings.filter((b) => b.roleRef.name === 'cluster-admin' && !b.subjects.some((s) => s.isEntryPoint));

    let idx = 1;
    for (const wc of next.workloadContracts) {
      if (!wc.expectedAllowed || !wc.k8sRequest) continue;
      const roleName = `least-priv-role-${idx}`;
      const rawSub = wc.k8sRequest.subject;
      let subjectObj: { kind: 'ServiceAccount' | 'User' | 'Group'; name: string; namespace?: string; isEntryPoint: boolean };
      if (rawSub.startsWith('system:serviceaccount:')) {
        const subParts = rawSub.split(':');
        subjectObj = {
          kind: 'ServiceAccount',
          name: subParts[3] ?? 'ci-bot',
          namespace: subParts[2] ?? wc.k8sRequest.namespace,
          isEntryPoint: true,
        };
      } else if (rawSub.startsWith('group:')) {
        subjectObj = { kind: 'Group', name: rawSub.slice('group:'.length), isEntryPoint: true };
      } else if (rawSub.startsWith('user:')) {
        subjectObj = { kind: 'User', name: rawSub.slice('user:'.length), isEntryPoint: true };
      } else {
        subjectObj = { kind: 'ServiceAccount', name: rawSub, namespace: wc.k8sRequest.namespace, isEntryPoint: true };
      }

      newRoles.push({
        kind: 'Role',
        name: roleName,
        namespace: wc.k8sRequest.namespace,
        rules: [
          {
            apiGroups: [wc.k8sRequest.apiGroup],
            resources: [wc.k8sRequest.resource],
            verbs: [wc.k8sRequest.verb],
          },
        ],
      });
      newBindings.push({
        kind: 'RoleBinding',
        name: `least-priv-bind-${idx}`,
        namespace: wc.k8sRequest.namespace,
        subjects: [subjectObj],
        roleRef: { kind: 'Role', name: roleName },
      });
      idx++;
    }

    k8s.roles = newRoles;
    k8s.bindings = newBindings;
    return {
      candidate: next,
      strategyUsed: 'K8S_NAMESPACE_SCOPED_WORKLOAD_RBAC',
    };
  }

  // Round 1: Strip escalation verbs/resources from ClusterRoles & Roles
  const escalationResources = new Set(['pods/exec', 'users', 'clusterrolebindings', 'secrets', '*']);
  for (const role of k8s.roles) {
    if (role.name === 'cluster-admin') continue;
    role.rules = role.rules
      .map((rule) => ({
        ...rule,
        resources: rule.resources.filter((r) => !escalationResources.has(r)),
        verbs: rule.verbs.filter((v) => v !== 'impersonate' && v !== '*'),
      }))
      .filter((r) => r.resources.length > 0 && r.verbs.length > 0);
  }

  return {
    candidate: next,
    strategyUsed: 'K8S_STRIP_ESCALATION_VERBS',
  };
}

export function synthesizeCandidatePolicy(params: {
  currentBundle: PolicyBundle;
  round: number;
  counterexamples: Counterexample[];
  strategyOverride?: string;
  untrustedProposal?: UntrustedProposal;
}): SynthesisOutput {
  if (params.currentBundle.kind === 'AWS_IAM' && params.currentBundle.iam) {
    return synthesizeAwsRound(
      params.currentBundle,
      params.round,
      params.counterexamples,
      params.strategyOverride,
      params.untrustedProposal
    );
  }
  if (params.currentBundle.kind === 'K8S_RBAC' && params.currentBundle.k8s) {
    return synthesizeK8sRound(
      params.currentBundle,
      params.round,
      params.counterexamples,
      params.strategyOverride
    );
  }
  return {
    candidate: structuredClone(params.currentBundle),
    strategyUsed: 'NO_OP',
  };
}
