import { describe, expect, it } from 'vitest';
import { evaluateIamAccess } from '../src/core/iamEvaluator';
import type { IAMPrincipal, IAMPolicy } from '../src/core/types';

function makePrincipal(overrides: Partial<IAMPrincipal> = {}): IAMPrincipal {
  return {
    id: 'role:ci-runner',
    arn: 'arn:aws:iam::123456789012:role/ci-runner',
    type: 'Role',
    tags: { team: 'platform', env: 'staging' },
    identityPolicies: [],
    ...overrides,
  };
}

describe('Formal AWS IAM Evaluator (6-Stage Semantics)', () => {
  it('enforces Explicit Deny over Allow even when identity policy has Action:*', () => {
    const principal = makePrincipal({
      identityPolicies: [
        {
          id: 'allow-all',
          Version: '2012-10-17',
          Statement: [
            { Sid: 'AllowAll', Effect: 'Allow', Action: '*', Resource: '*' },
            {
              Sid: 'DenyProdIam',
              Effect: 'Deny',
              Action: ['iam:AttachRolePolicy', 'iam:PutRolePolicy'],
              Resource: 'arn:aws:iam::123456789012:role/prod-*',
            },
          ],
        },
      ],
    });

    const denied = evaluateIamAccess({ principals: [principal], scps: [], resourcePolicies: [] }, {
      principalId: principal.id,
      action: 'iam:AttachRolePolicy',
      resource: 'arn:aws:iam::123456789012:role/prod-admin',
      context: {},
    });
    expect(denied.allowed).toBe(false);
    expect(denied.decision).toBe('EXPLICIT_DENY');

    const allowed = evaluateIamAccess({ principals: [principal], scps: [], resourcePolicies: [] }, {
      principalId: principal.id,
      action: 's3:GetObject',
      resource: 'arn:aws:s3:::artifacts-bucket/build.zip',
      context: {},
    });
    expect(allowed.allowed).toBe(true);
    expect(allowed.decision).toBe('ALLOW');
  });

  it('computes Effective Permission as Identity ∩ PermissionBoundary ∩ SCP', () => {
    const boundary: IAMPolicy = {
      id: 'ci-boundary',
      Version: '2012-10-17',
      Statement: [
        {
          Sid: 'BoundaryScope',
          Effect: 'Allow',
          Action: ['s3:GetObject', 'lambda:UpdateFunctionCode', 'iam:PassRole'],
          Resource: '*',
          Condition: {
            StringEquals: { 'iam:PassedToService': 'lambda.amazonaws.com' },
          },
        },
      ],
    };

    const scp: IAMPolicy = {
      id: 'org-scp',
      Version: '2012-10-17',
      Statement: [
        {
          Sid: 'AllowNonBilling',
          Effect: 'Allow',
          Action: ['s3:*', 'lambda:*', 'iam:PassRole'],
          Resource: '*',
        },
      ],
    };

    const principal = makePrincipal({
      identityPolicies: [
        {
          id: 'wide-identity',
          Version: '2012-10-17',
          Statement: [
            {
              Sid: 'BroadDev',
              Effect: 'Allow',
              Action: ['iam:PassRole', 'ec2:RunInstances', 's3:GetObject'],
              Resource: '*',
            },
          ],
        },
      ],
      permissionBoundary: boundary,
    });

    // Blocked by Permission Boundary (ec2:RunInstances not in boundary)
    const blockedBoundary = evaluateIamAccess(
      { principals: [principal], scps: [scp], resourcePolicies: [] },
      {
        principalId: principal.id,
        action: 'ec2:RunInstances',
        resource: 'arn:aws:ec2:us-east-1:123456789012:instance/*',
        context: {},
      }
    );
    expect(blockedBoundary.allowed).toBe(false);
    expect(blockedBoundary.blockedByBoundary).toBe(true);

    // Allowed when Identity, Boundary, Condition, and SCP all permit
    const permitted = evaluateIamAccess(
      { principals: [principal], scps: [scp], resourcePolicies: [] },
      {
        principalId: principal.id,
        action: 'iam:PassRole',
        resource: 'arn:aws:iam::123456789012:role/lambda-exec',
        context: { 'iam:PassedToService': 'lambda.amazonaws.com' },
      }
    );
    expect(permitted.allowed).toBe(true);

    // Blocked when Condition fails inside Boundary
    const wrongService = evaluateIamAccess(
      { principals: [principal], scps: [scp], resourcePolicies: [] },
      {
        principalId: principal.id,
        action: 'iam:PassRole',
        resource: 'arn:aws:iam::123456789012:role/ec2-admin',
        context: { 'iam:PassedToService': 'ec2.amazonaws.com' },
      }
    );
    expect(wrongService.allowed).toBe(false);
  });

  it('evaluates ARN globs and Condition operators (StringLike, ArnLike, Bool, Null, aws:PrincipalTag)', () => {
    const principal = makePrincipal({
      tags: { env: 'prod', owner: 'payments' },
      identityPolicies: [
        {
          id: 'abac-policy',
          Version: '2012-10-17',
          Statement: [
            {
              Sid: 'AbacDeploy',
              Effect: 'Allow',
              Action: 'lambda:Update*',
              Resource: 'arn:aws:lambda:us-east-1:123456789012:function:payments-*',
              Condition: {
                StringEquals: { 'aws:PrincipalTag/owner': 'payments' },
                StringLike: { 'aws:PrincipalTag/env': 'pr*' },
                ArnLike: { 'aws:SourceArn': 'arn:aws:codebuild:us-east-1:123456789012:project/pay-*' },
                Bool: { 'aws:SecureTransport': 'true' },
                Null: { 'aws:TokenIssueTime': 'false' },
              },
            },
          ],
        },
      ],
    });

    const pass = evaluateIamAccess(
      { principals: [principal], scps: [], resourcePolicies: [] },
      {
        principalId: principal.id,
        action: 'lambda:UpdateFunctionCode',
        resource: 'arn:aws:lambda:us-east-1:123456789012:function:payments-checkout',
        context: {
          'aws:SourceArn': 'arn:aws:codebuild:us-east-1:123456789012:project/pay-deploy',
          'aws:SecureTransport': 'true',
          'aws:TokenIssueTime': '2026-12-10T00:00:00Z',
        },
      }
    );
    expect(pass.allowed).toBe(true);

    const failCondition = evaluateIamAccess(
      { principals: [principal], scps: [], resourcePolicies: [] },
      {
        principalId: principal.id,
        action: 'lambda:UpdateFunctionCode',
        resource: 'arn:aws:lambda:us-east-1:123456789012:function:payments-checkout',
        context: {
          'aws:SourceArn': 'arn:aws:codebuild:us-east-1:123456789012:project/other-deploy',
          'aws:SecureTransport': 'true',
          'aws:TokenIssueTime': '2026-12-10T00:00:00Z',
        },
      }
    );
    expect(failCondition.allowed).toBe(false);
  });

  it('supports Resource Policy trust union for sts:AssumeRole when boundary does not block', () => {
    const attacker = makePrincipal({
      id: 'role:dev-worker',
      arn: 'arn:aws:iam::123456789012:role/dev-worker',
      identityPolicies: [
        {
          id: 'dev-assume',
          Version: '2012-10-17',
          Statement: [
            {
              Sid: 'AssumeAny',
              Effect: 'Allow',
              Action: 'sts:AssumeRole',
              Resource: 'arn:aws:iam::123456789012:role/*',
            },
          ],
        },
      ],
    });

    const target = makePrincipal({
      id: 'role:prod-admin',
      arn: 'arn:aws:iam::123456789012:role/prod-admin',
      isAdminTarget: true,
      trustPolicy: {
        id: 'prod-trust',
        Version: '2012-10-17',
        Statement: [
          {
            Sid: 'TrustDevWorker',
            Effect: 'Allow',
            Action: 'sts:AssumeRole',
            Principal: 'arn:aws:iam::123456789012:role/dev-worker',
            Resource: 'arn:aws:iam::123456789012:role/prod-admin',
          },
        ],
      },
    });

    const res = evaluateIamAccess(
      { principals: [attacker, target], scps: [], resourcePolicies: [] },
      {
        principalId: attacker.id,
        action: 'sts:AssumeRole',
        resource: target.arn,
        context: {},
      }
    );
    expect(res.allowed).toBe(true);
  });
});
