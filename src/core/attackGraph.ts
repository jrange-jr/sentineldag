import { evaluateIamAccess } from './iamEvaluator';
import { evaluateK8sAccess, formatK8sSubjectId } from './k8sEvaluator';
import type {
  AttackGraphAnalysis,
  AttackHop,
  AttackPath,
  GraphEdge,
  GraphNode,
  IAMBundle,
  K8sRBACBundle,
  PolicyBundle,
} from './types';

function addNodeUnique(nodes: Map<string, GraphNode>, node: GraphNode): void {
  if (!nodes.has(node.id)) {
    nodes.set(node.id, node);
  }
}

function extractAwsAccountId(arn: string): string {
  const parts = arn.split(':');
  return parts[4] && /^\d{12}$/.test(parts[4]) ? parts[4] : '123456789012';
}

function buildAwsGraph(bundle: PolicyBundle, iam: IAMBundle): AttackGraphAnalysis {
  const nodes = new Map<string, GraphNode>();
  const edges: GraphEdge[] = [];
  const adj = new Map<string, GraphEdge[]>();

  const pushEdge = (edge: GraphEdge) => {
    edges.push(edge);
    const list = adj.get(edge.from) ?? [];
    list.push(edge);
    adj.set(edge.from, list);
  };

  for (const p of iam.principals) {
    addNodeUnique(nodes, {
      id: p.id,
      label: p.id.replace(/^role:/, ''),
      kind: p.isAdminTarget ? 'TARGET_ADMIN' : p.isEntryPoint ? 'ENTRY' : 'INTERMEDIATE',
    });
  }

  const adminTargets = iam.principals.filter((p) => p.isAdminTarget);
  const firstPrincipalArn = iam.principals[0]?.arn ?? '';
  const inferredAccountId = extractAwsAccountId(adminTargets[0]?.arn ?? firstPrincipalArn);
  const defaultAdminId = adminTargets[0]?.id ?? 'role:prod-admin';
  const defaultAdminArn = adminTargets[0]?.arn ?? `arn:aws:iam::${inferredAccountId}:role/prod-admin`;
  if (!nodes.has(defaultAdminId)) {
    addNodeUnique(nodes, { id: defaultAdminId, label: 'prod-admin', kind: 'TARGET_ADMIN' });
  }

  for (const p of iam.principals) {
    if (p.isAdminTarget) continue;
    const acct = extractAwsAccountId(p.arn) || inferredAccountId;

    // 1. Transitive sts:AssumeRole edges to other principals
    for (const target of iam.principals) {
      if (target.id === p.id) continue;
      const canAssume = evaluateIamAccess(iam, {
        principalId: p.id,
        action: 'sts:AssumeRole',
        resource: target.arn,
        context: {},
      });
      if (canAssume.allowed) {
        pushEdge({
          id: `${p.id}->assume->${target.id}`,
          from: p.id,
          to: target.id,
          action: 'sts:AssumeRole',
          resource: target.arn,
          escalationRuleId: 'ASSUME_ROLE',
          severity: 'HIGH',
          label: 'sts:AssumeRole',
        });
      }
    }

    // 2. PassRole + Lambda CreateFunction escalation to privileged execution role
    const canCreateLambda = evaluateIamAccess(iam, {
      principalId: p.id,
      action: 'lambda:CreateFunction',
      resource: `arn:aws:lambda:us-east-1:${acct}:function:*`,
      context: {},
    });
    if (canCreateLambda.allowed) {
      for (const passTarget of iam.principals) {
        if (passTarget.id === p.id) continue;
        // Admin target roles cannot be passed directly to Lambda unless their trustPolicy explicitly trusts lambda.amazonaws.com
        const trustsLambda = passTarget.trustPolicy
          ? passTarget.trustPolicy.Statement.some((s) => {
              const principals = Array.isArray(s.Principal) ? s.Principal : s.Principal ? [s.Principal] : [];
              return s.Effect === 'Allow' && principals.some((pr) => pr === '*' || pr.includes('lambda.amazonaws.com'));
            })
          : !passTarget.isAdminTarget;
        if (!trustsLambda) continue;

        const canPass = evaluateIamAccess(iam, {
          principalId: p.id,
          action: 'iam:PassRole',
          resource: passTarget.arn,
          context: { 'iam:PassedToService': 'lambda.amazonaws.com' },
        });
        const targetHasPrivs =
          passTarget.isAdminTarget ||
          passTarget.identityPolicies.some((pol) =>
            pol.Statement.some((s) => {
              const acts = Array.isArray(s.Action) ? s.Action : [s.Action];
              return acts.some((a) => a.includes('AttachRolePolicy') || a.includes('PutRolePolicy') || a === '*');
            })
          );
        if (canPass.allowed && targetHasPrivs) {
          pushEdge({
            id: `${p.id}->passrole-lambda->${passTarget.id}`,
            from: p.id,
            to: passTarget.id,
            action: 'iam:PassRole + lambda:CreateFunction',
            resource: passTarget.arn,
            escalationRuleId: 'PASSROLE_LAMBDA',
            severity: 'CRITICAL',
            label: 'PassRole + Lambda',
          });
        }
      }
    }

    // 3. PassRole + EC2 RunInstances escalation
    const canRunEc2 = evaluateIamAccess(iam, {
      principalId: p.id,
      action: 'ec2:RunInstances',
      resource: `arn:aws:ec2:us-east-1:${acct}:instance/*`,
      context: {},
    });
    if (canRunEc2.allowed) {
      for (const passTarget of iam.principals) {
        if (passTarget.id === p.id) continue;
        const trustsEc2 = passTarget.trustPolicy
          ? passTarget.trustPolicy.Statement.some((s) => {
              const principals = Array.isArray(s.Principal) ? s.Principal : s.Principal ? [s.Principal] : [];
              return s.Effect === 'Allow' && principals.some((pr) => pr === '*' || pr.includes('ec2.amazonaws.com'));
            })
          : !passTarget.isAdminTarget;
        if (!trustsEc2) continue;

        const canPassEc2 = evaluateIamAccess(iam, {
          principalId: p.id,
          action: 'iam:PassRole',
          resource: passTarget.arn,
          context: { 'iam:PassedToService': 'ec2.amazonaws.com' },
        });
        const targetHasPrivs =
          passTarget.isAdminTarget ||
          passTarget.identityPolicies.some((pol) =>
            pol.Statement.some((s) => {
              const acts = Array.isArray(s.Action) ? s.Action : [s.Action];
              return acts.some((a) => a.includes('AttachRolePolicy') || a.includes('PutRolePolicy') || a === '*');
            })
          );
        if (canPassEc2.allowed && targetHasPrivs) {
          pushEdge({
            id: `${p.id}->passrole-ec2->${passTarget.id}`,
            from: p.id,
            to: passTarget.id,
            action: 'iam:PassRole + ec2:RunInstances',
            resource: passTarget.arn,
            escalationRuleId: 'PASSROLE_EC2',
            severity: 'CRITICAL',
            label: 'PassRole + EC2',
          });
        }
      }
    }

    // 4. Direct IAM policy mutation escalation primitives
    const mutationRules: Array<{ action: string; ruleId: string; resource: string }> = [
      { action: 'iam:AttachRolePolicy', ruleId: 'ATTACH_ROLE_POLICY', resource: defaultAdminArn },
      { action: 'iam:PutRolePolicy', ruleId: 'PUT_ROLE_POLICY', resource: defaultAdminArn },
      {
        action: 'iam:CreatePolicyVersion',
        ruleId: 'CREATE_POLICY_VERSION',
        resource: `arn:aws:iam::${acct}:policy/*`,
      },
    ];

    for (const rule of mutationRules) {
      const check = evaluateIamAccess(iam, {
        principalId: p.id,
        action: rule.action,
        resource: rule.resource,
        context: {},
      });
      if (check.allowed) {
        pushEdge({
          id: `${p.id}->${rule.ruleId}->${defaultAdminId}`,
          from: p.id,
          to: defaultAdminId,
          action: rule.action,
          resource: rule.resource,
          escalationRuleId: rule.ruleId,
          severity: 'CRITICAL',
          label: rule.action,
        });
      }
    }
  }

  // BFS shortest paths from each EntryPoint to every AdminTarget
  const entries = iam.principals.filter((p) => p.isEntryPoint);
  const startNodes = entries.length > 0 ? entries : iam.principals.filter((p) => !p.isAdminTarget);
  const targetIds = new Set(adminTargets.map((t) => t.id));
  if (targetIds.size === 0) targetIds.add(defaultAdminId);

  const paths: AttackPath[] = [];
  for (const entry of startNodes) {
    const queue: Array<{ nodeId: string; hops: AttackHop[]; visited: Set<string> }> = [
      { nodeId: entry.id, hops: [], visited: new Set([entry.id]) },
    ];
    const discoveredPathSignatures = new Set<string>();

    while (queue.length > 0 && paths.length < 25) {
      const current = queue.shift()!;
      if (current.hops.length > 5) continue;

      const outgoing = adj.get(current.nodeId) ?? [];
      for (const edge of outgoing) {
        const hop: AttackHop = {
          from: edge.from,
          to: edge.to,
          action: edge.action,
          resource: edge.resource,
          escalationRuleId: edge.escalationRuleId,
          description: `${edge.from} invokes ${edge.action} reaching ${edge.to}`,
        };
        const nextHops = [...current.hops, hop];

        if (targetIds.has(edge.to)) {
          const sig = nextHops.map((h) => `${h.from}:${h.escalationRuleId}:${h.to}`).join('->');
          if (!discoveredPathSignatures.has(sig)) {
            discoveredPathSignatures.add(sig);
            paths.push({
              id: `path_${paths.length + 1}`,
              entryPoint: entry.id,
              target: edge.to,
              severity: nextHops.some((h) => h.escalationRuleId !== 'ASSUME_ROLE') ? 'CRITICAL' : 'HIGH',
              hops: nextHops,
              summary: `${entry.id} -> ${nextHops.map((h) => `${h.escalationRuleId}(${h.to})`).join(' -> ')}`,
            });
          }
        } else if (!current.visited.has(edge.to)) {
          const nextVisited = new Set(current.visited);
          nextVisited.add(edge.to);
          queue.push({ nodeId: edge.to, hops: nextHops, visited: nextVisited });
        }
      }
    }
  }

  // Add workload contract visualization edges (non-attack green edges)
  for (const wc of bundle.workloadContracts) {
    if (wc.iamRequest) {
      const resNodeId = `res:${wc.id}`;
      addNodeUnique(nodes, {
        id: resNodeId,
        label: wc.iamRequest.action,
        kind: 'WORKLOAD',
      });
      edges.push({
        id: `wc-edge-${wc.id}`,
        from: wc.iamRequest.principalId,
        to: resNodeId,
        action: wc.iamRequest.action,
        resource: wc.iamRequest.resource,
        escalationRuleId: 'WORKLOAD_CONTRACT',
        severity: 'WORKLOAD',
        label: wc.iamRequest.action,
      });
    }
  }

  return {
    nodes: Array.from(nodes.values()),
    edges,
    paths,
  };
}

function buildK8sGraph(bundle: PolicyBundle, k8s: K8sRBACBundle): AttackGraphAnalysis {
  const nodes = new Map<string, GraphNode>();
  const edges: GraphEdge[] = [];
  const adj = new Map<string, GraphEdge[]>();

  const pushEdge = (edge: GraphEdge) => {
    edges.push(edge);
    const list = adj.get(edge.from) ?? [];
    list.push(edge);
    adj.set(edge.from, list);
  };

  const clusterAdminId = 'k8s:cluster-admin';
  addNodeUnique(nodes, { id: clusterAdminId, label: 'cluster-admin', kind: 'TARGET_ADMIN' });

  const subjects = new Map<string, { id: string; label: string; isEntry: boolean; namespace: string }>();
  for (const b of k8s.bindings) {
    for (const s of b.subjects) {
      const id = formatK8sSubjectId(s);
      if (!subjects.has(id)) {
        subjects.set(id, {
          id,
          label: `${s.namespace ?? 'default'}/${s.name}`,
          isEntry: Boolean(s.isEntryPoint),
          namespace: s.namespace ?? 'default',
        });
      }
      addNodeUnique(nodes, {
        id,
        label: `${s.namespace ?? 'default'}/${s.name}`,
        kind: s.isEntryPoint ? 'ENTRY' : 'INTERMEDIATE',
      });
    }
  }

  const entrySubjects = Array.from(subjects.values()).filter((s) => s.isEntry);
  const activeSubjects = entrySubjects.length > 0 ? entrySubjects : Array.from(subjects.values());

  for (const sub of activeSubjects) {
    const canExec = evaluateK8sAccess(k8s, {
      subject: sub.id,
      namespace: sub.namespace,
      apiGroup: '',
      resource: 'pods/exec',
      verb: 'create',
    });
    if (canExec.allowed) {
      const privPodNode = 'k8s:privileged-pod-sa';
      addNodeUnique(nodes, { id: privPodNode, label: 'privileged-pod-sa', kind: 'INTERMEDIATE' });
      pushEdge({
        id: `${sub.id}->pods-exec->${privPodNode}`,
        from: sub.id,
        to: privPodNode,
        action: 'create pods/exec',
        resource: `${sub.namespace}/pods/exec`,
        escalationRuleId: 'K8S_PODS_EXEC',
        severity: 'HIGH',
        label: 'pods/exec',
      });
    }

    const canImpersonate = evaluateK8sAccess(k8s, {
      subject: sub.id,
      namespace: sub.namespace,
      apiGroup: '',
      resource: 'users',
      verb: 'impersonate',
    });
    if (canImpersonate.allowed) {
      pushEdge({
        id: `${sub.id}->impersonate->${clusterAdminId}`,
        from: sub.id,
        to: clusterAdminId,
        action: 'impersonate users',
        resource: 'users/*',
        escalationRuleId: 'K8S_IMPERSONATE',
        severity: 'CRITICAL',
        label: 'impersonate',
      });
    }

    const canBindClusterRole = evaluateK8sAccess(k8s, {
      subject: sub.id,
      namespace: 'kube-system',
      apiGroup: 'rbac.authorization.k8s.io',
      resource: 'clusterrolebindings',
      verb: 'create',
    });
    if (canBindClusterRole.allowed) {
      pushEdge({
        id: `${sub.id}->bind-clusterrole->${clusterAdminId}`,
        from: sub.id,
        to: clusterAdminId,
        action: 'create clusterrolebindings',
        resource: 'clusterrolebindings/*',
        escalationRuleId: 'K8S_BIND_CLUSTERROLE',
        severity: 'CRITICAL',
        label: 'clusterrolebindings:create',
      });
    }

    const canReadSecrets = evaluateK8sAccess(k8s, {
      subject: sub.id,
      namespace: 'kube-system',
      apiGroup: '',
      resource: 'secrets',
      verb: 'get',
    });
    if (canReadSecrets.allowed) {
      pushEdge({
        id: `${sub.id}->read-secrets->${clusterAdminId}`,
        from: sub.id,
        to: clusterAdminId,
        action: 'get kube-system/secrets',
        resource: 'kube-system/secrets',
        escalationRuleId: 'K8S_SECRETS_THEFT',
        severity: 'CRITICAL',
        label: 'kube-system/secrets:get',
      });
    }
  }

  // Also link intermediate privileged-pod-sa if created via pods/exec
  if (nodes.has('k8s:privileged-pod-sa')) {
    pushEdge({
      id: `k8s:privileged-pod-sa->token-mount->${clusterAdminId}`,
      from: 'k8s:privileged-pod-sa',
      to: clusterAdminId,
      action: 'steal mounted serviceaccount token',
      resource: 'kube-system/token',
      escalationRuleId: 'K8S_TOKEN_THEFT',
      severity: 'CRITICAL',
      label: 'token theft',
    });
  }

  // BFS paths from entry subjects to cluster-admin
  const paths: AttackPath[] = [];
  for (const entry of activeSubjects) {
    const queue: Array<{ nodeId: string; hops: AttackHop[]; visited: Set<string> }> = [
      { nodeId: entry.id, hops: [], visited: new Set([entry.id]) },
    ];
    while (queue.length > 0 && paths.length < 20) {
      const curr = queue.shift()!;
      for (const edge of adj.get(curr.nodeId) ?? []) {
        const hop: AttackHop = {
          from: edge.from,
          to: edge.to,
          action: edge.action,
          resource: edge.resource,
          escalationRuleId: edge.escalationRuleId,
          description: `${edge.from} exploits ${edge.action} -> ${edge.to}`,
        };
        const nextHops = [...curr.hops, hop];
        if (edge.to === clusterAdminId) {
          paths.push({
            id: `k8s_path_${paths.length + 1}`,
            entryPoint: entry.id,
            target: clusterAdminId,
            severity: 'CRITICAL',
            hops: nextHops,
            summary: `${entry.id} -> ${nextHops.map((h) => `${h.escalationRuleId}(${h.to})`).join(' -> ')}`,
          });
        } else if (!curr.visited.has(edge.to)) {
          const nextVisited = new Set(curr.visited);
          nextVisited.add(edge.to);
          queue.push({ nodeId: edge.to, hops: nextHops, visited: nextVisited });
        }
      }
    }
  }

  for (const wc of bundle.workloadContracts) {
    if (wc.k8sRequest) {
      const resId = `res:${wc.id}`;
      addNodeUnique(nodes, {
        id: resId,
        label: `${wc.k8sRequest.verb} ${wc.k8sRequest.resource}`,
        kind: 'WORKLOAD',
      });
      edges.push({
        id: `wc-edge-${wc.id}`,
        from: wc.k8sRequest.subject,
        to: resId,
        action: `${wc.k8sRequest.verb}:${wc.k8sRequest.resource}`,
        resource: wc.k8sRequest.namespace,
        escalationRuleId: 'WORKLOAD_CONTRACT',
        severity: 'WORKLOAD',
        label: `${wc.k8sRequest.verb} ${wc.k8sRequest.resource}`,
      });
    }
  }

  return {
    nodes: Array.from(nodes.values()),
    edges,
    paths,
  };
}

export function findAttackPaths(bundle: PolicyBundle): AttackGraphAnalysis {
  if (bundle.kind === 'AWS_IAM' && bundle.iam) {
    return buildAwsGraph(bundle, bundle.iam);
  }
  if (bundle.kind === 'K8S_RBAC' && bundle.k8s) {
    return buildK8sGraph(bundle, bundle.k8s);
  }
  return { nodes: [], edges: [], paths: [] };
}
