import { describe, expect, it } from 'vitest';
import { evaluateK8sAccess } from '../src/core/k8sEvaluator';
import type { K8sRBACBundle } from '../src/core/types';

describe('Formal Kubernetes RBAC Evaluator', () => {
  const bundle: K8sRBACBundle = {
    roles: [
      {
        kind: 'Role',
        name: 'ci-deployer-role',
        namespace: 'staging',
        rules: [
          { apiGroups: ['apps'], resources: ['deployments'], verbs: ['get', 'update', 'patch'] },
          { apiGroups: [''], resources: ['pods/exec'], verbs: ['create'] },
        ],
      },
      {
        kind: 'ClusterRole',
        name: 'cluster-admin',
        rules: [{ apiGroups: ['*'], resources: ['*'], verbs: ['*'] }],
      },
    ],
    bindings: [
      {
        kind: 'RoleBinding',
        name: 'bind-ci-staging',
        namespace: 'staging',
        subjects: [{ kind: 'ServiceAccount', name: 'ci-bot', namespace: 'staging' }],
        roleRef: { kind: 'Role', name: 'ci-deployer-role' },
      },
      {
        kind: 'ClusterRoleBinding',
        name: 'bind-breakglass',
        subjects: [{ kind: 'ServiceAccount', name: 'ops-admin', namespace: 'kube-system' }],
        roleRef: { kind: 'ClusterRole', name: 'cluster-admin' },
      },
    ],
  };

  it('allows namespaced RoleBinding access only within bound namespace', () => {
    const allowed = evaluateK8sAccess(bundle, {
      subject: 'system:serviceaccount:staging:ci-bot',
      namespace: 'staging',
      apiGroup: 'apps',
      resource: 'deployments',
      verb: 'patch',
    });
    expect(allowed.allowed).toBe(true);

    const crossNamespace = evaluateK8sAccess(bundle, {
      subject: 'system:serviceaccount:staging:ci-bot',
      namespace: 'production',
      apiGroup: 'apps',
      resource: 'deployments',
      verb: 'patch',
    });
    expect(crossNamespace.allowed).toBe(false);
    expect(crossNamespace.decision).toBe('IMPLICIT_DENY');
  });

  it('grants cluster-wide access via ClusterRoleBinding with wildcard matching', () => {
    const res = evaluateK8sAccess(bundle, {
      subject: 'system:serviceaccount:kube-system:ops-admin',
      namespace: 'production',
      apiGroup: 'rbac.authorization.k8s.io',
      resource: 'clusterrolebindings',
      verb: 'create',
    });
    expect(res.allowed).toBe(true);
    expect(res.matchedRole).toBe('cluster-admin');
  });
});
