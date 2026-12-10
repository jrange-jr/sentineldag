import type { K8sPolicyRule, K8sRBACBundle, K8sRequestContext, K8sRole, K8sSubject } from './types';

export interface K8sEvaluationResult {
  allowed: boolean;
  decision: 'ALLOW' | 'IMPLICIT_DENY';
  matchedBinding?: string;
  matchedRole?: string;
  reason: string;
}

export function formatK8sSubjectId(sub: K8sSubject): string {
  if (sub.kind === 'ServiceAccount') {
    return `system:serviceaccount:${sub.namespace ?? 'default'}:${sub.name}`;
  }
  if (sub.kind === 'Group') {
    return `group:${sub.name}`;
  }
  return `user:${sub.name}`;
}

function ruleMatches(rule: K8sPolicyRule, req: K8sRequestContext): boolean {
  const apiMatch = rule.apiGroups.includes('*') || rule.apiGroups.includes(req.apiGroup);
  if (!apiMatch) return false;
  const resMatch = rule.resources.includes('*') || rule.resources.includes(req.resource);
  if (!resMatch) return false;
  const verbMatch = rule.verbs.includes('*') || rule.verbs.includes(req.verb);
  return verbMatch;
}

export function evaluateK8sAccess(bundle: K8sRBACBundle, request: K8sRequestContext): K8sEvaluationResult {
  const roleMap = new Map<string, K8sRole>();
  for (const r of bundle.roles) {
    const key = r.kind === 'ClusterRole' ? `ClusterRole:${r.name}` : `Role:${r.namespace ?? 'default'}:${r.name}`;
    roleMap.set(key, r);
  }

  for (const binding of bundle.bindings) {
    if (binding.kind === 'RoleBinding' && binding.namespace !== request.namespace) {
      continue;
    }

    const subjectMatched = binding.subjects.some((sub) => formatK8sSubjectId(sub) === request.subject);
    if (!subjectMatched) continue;

    const roleKey =
      binding.roleRef.kind === 'ClusterRole'
        ? `ClusterRole:${binding.roleRef.name}`
        : `Role:${binding.namespace ?? 'default'}:${binding.roleRef.name}`;

    const role = roleMap.get(roleKey);
    if (!role) continue;

    for (const rule of role.rules) {
      if (ruleMatches(rule, request)) {
        return {
          allowed: true,
          decision: 'ALLOW',
          matchedBinding: binding.name,
          matchedRole: role.name,
          reason: `Allowed via ${binding.kind}/${binding.name} -> ${role.kind}/${role.name}`,
        };
      }
    }
  }

  return {
    allowed: false,
    decision: 'IMPLICIT_DENY',
    reason: `No Kubernetes RoleBinding or ClusterRoleBinding granted ${request.verb} on ${request.resource} in ${request.namespace}.`,
  };
}
