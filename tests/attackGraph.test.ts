import { describe, expect, it } from 'vitest';
import { findAttackPaths } from '../src/core/attackGraph';
import type { PolicyBundle } from '../src/core/types';

describe('Multi-Hop Privilege Escalation Attack Graph Solver', () => {
  it('discovers multi-hop AWS IAM PassRole->Lambda->Admin and transitive AssumeRole paths', () => {
    const bundle: PolicyBundle = {
      id: 'aws-multi-hop-test',
      name: 'AWS Multi-Hop',
      kind: 'AWS_IAM',
      workloadContracts: [],
      iam: {
        scps: [],
        resourcePolicies: [],
        principals: [
          {
            id: 'role:ci-runner',
            arn: 'arn:aws:iam::123456789012:role/ci-runner',
            type: 'Role',
            isEntryPoint: true,
            tags: { env: 'ci' },
            identityPolicies: [
              {
                id: 'ci-inline',
                Version: '2012-10-17',
                Statement: [
                  {
                    Sid: 'CiPassAndLambda',
                    Effect: 'Allow',
                    Action: ['iam:PassRole', 'lambda:CreateFunction', 'sts:AssumeRole'],
                    Resource: '*',
                  },
                ],
              },
            ],
          },
          {
            id: 'role:lambda-builder',
            arn: 'arn:aws:iam::123456789012:role/lambda-builder',
            type: 'Role',
            tags: {},
            identityPolicies: [
              {
                id: 'builder-privs',
                Version: '2012-10-17',
                Statement: [
                  {
                    Sid: 'AttachAdmin',
                    Effect: 'Allow',
                    Action: ['iam:AttachRolePolicy'],
                    Resource: 'arn:aws:iam::123456789012:role/*',
                  },
                ],
              },
            ],
            trustPolicy: {
              id: 'builder-trust',
              Version: '2012-10-17',
              Statement: [
                {
                  Sid: 'AllowLambdaAndCi',
                  Effect: 'Allow',
                  Action: 'sts:AssumeRole',
                  Principal: 'arn:aws:iam::123456789012:role/ci-runner',
                  Resource: 'arn:aws:iam::123456789012:role/lambda-builder',
                },
              ],
            },
          },
          {
            id: 'role:prod-admin',
            arn: 'arn:aws:iam::123456789012:role/prod-admin',
            type: 'Role',
            isAdminTarget: true,
            tags: {},
            identityPolicies: [
              {
                id: 'admin-all',
                Version: '2012-10-17',
                Statement: [{ Sid: 'Admin', Effect: 'Allow', Action: '*', Resource: '*' }],
              },
            ],
          },
        ],
      },
    };

    const result = findAttackPaths(bundle);
    expect(result.paths.length).toBeGreaterThanOrEqual(1);
    const hasPassRoleLambda = result.paths.some((p) =>
      p.hops.some((h) => h.escalationRuleId.includes('PASSROLE_LAMBDA') || h.escalationRuleId.includes('ATTACH_ROLE_POLICY'))
    );
    expect(hasPassRoleLambda).toBe(true);
    expect(result.paths[0]?.hops.length).toBeGreaterThanOrEqual(2);
  });

  it('discovers K8s RBAC impersonate / pods-exec / clusterrolebindings escalation chains', () => {
    const bundle: PolicyBundle = {
      id: 'k8s-escalate-test',
      name: 'K8s Escalate',
      kind: 'K8S_RBAC',
      workloadContracts: [],
      k8s: {
        roles: [
          {
            kind: 'ClusterRole',
            name: 'dev-debug',
            rules: [
              { apiGroups: [''], resources: ['pods/exec'], verbs: ['create'] },
              { apiGroups: [''], resources: ['users'], verbs: ['impersonate'] },
              { apiGroups: ['rbac.authorization.k8s.io'], resources: ['clusterrolebindings'], verbs: ['create', 'bind'] },
            ],
          },
        ],
        bindings: [
          {
            kind: 'ClusterRoleBinding',
            name: 'dev-debug-binding',
            subjects: [{ kind: 'ServiceAccount', name: 'dev-sa', namespace: 'dev', isEntryPoint: true }],
            roleRef: { kind: 'ClusterRole', name: 'dev-debug' },
          },
        ],
      },
    };

    const result = findAttackPaths(bundle);
    expect(result.paths.length).toBeGreaterThanOrEqual(1);
    expect(result.paths.some((p) => p.target.includes('cluster-admin'))).toBe(true);
  });
});
