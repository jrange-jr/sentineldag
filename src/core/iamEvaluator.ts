import type {
  IAMBundle,
  IAMConditionBlock,
  IAMPolicy,
  IAMPrincipal,
  IAMPrincipalValue,
  IAMRequestContext,
  IAMStatement,
} from './types';

export interface IamEvaluationResult {
  allowed: boolean;
  decision: 'ALLOW' | 'EXPLICIT_DENY' | 'IMPLICIT_DENY';
  reason: string;
  matchedDeny?: string;
  matchedAllow?: string;
  blockedByBoundary?: boolean;
  blockedByScp?: boolean;
}

export function wildcardMatch(pattern: string, value: string, caseSensitive = true): boolean {
  if (pattern === '*') return true;
  const p = caseSensitive ? pattern : pattern.toLowerCase();
  const s = caseSensitive ? value : value.toLowerCase();

  // Linear-time two-pointer glob matching (* and ?) — completely immune to ReDoS
  let pi = 0;
  let si = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (si < s.length) {
    if (pi < p.length && (p[pi] === '?' || p[pi] === s[si])) {
      pi++;
      si++;
    } else if (pi < p.length && p[pi] === '*') {
      starIdx = pi;
      matchIdx = si;
      pi++;
    } else if (starIdx !== -1) {
      pi = starIdx + 1;
      matchIdx++;
      si = matchIdx;
    } else {
      return false;
    }
  }

  while (pi < p.length && p[pi] === '*') {
    pi++;
  }
  return pi === p.length;
}

function toArray(val: string | string[] | undefined): string[] {
  if (!val) return [];
  return Array.isArray(val) ? val : [val];
}

export function extractPrincipalStrings(principal: IAMPrincipalValue | undefined): string[] {
  if (!principal) return [];
  if (typeof principal === 'string') return [principal];
  if (Array.isArray(principal)) return principal.filter((x): x is string => typeof x === 'string');
  const out: string[] = [];
  if (principal.AWS) out.push(...toArray(principal.AWS));
  if (principal.Service) out.push(...toArray(principal.Service));
  return out;
}

function resolveContextValue(
  key: string,
  request: IAMRequestContext,
  principal: IAMPrincipal
): string | undefined {
  if (key in request.context) {
    return request.context[key];
  }
  if (key.startsWith('aws:PrincipalTag/')) {
    const tagKey = key.slice('aws:PrincipalTag/'.length);
    return principal.tags[tagKey];
  }
  return undefined;
}

export function evaluateConditions(
  condition: IAMConditionBlock | undefined,
  request: IAMRequestContext,
  principal: IAMPrincipal
): boolean {
  if (!condition) return true;

  if (condition.StringEquals) {
    for (const [key, expectedRaw] of Object.entries(condition.StringEquals)) {
      const actual = resolveContextValue(key, request, principal);
      if (actual === undefined) return false;
      const expectedList = toArray(expectedRaw);
      if (!expectedList.some((exp) => actual === exp)) return false;
    }
  }

  if (condition.StringLike) {
    for (const [key, expectedRaw] of Object.entries(condition.StringLike)) {
      const actual = resolveContextValue(key, request, principal);
      if (actual === undefined) return false;
      const expectedList = toArray(expectedRaw);
      if (!expectedList.some((exp) => wildcardMatch(exp, actual, true))) return false;
    }
  }

  if (condition.ArnEquals) {
    for (const [key, expectedRaw] of Object.entries(condition.ArnEquals)) {
      const actual = resolveContextValue(key, request, principal);
      if (actual === undefined) return false;
      const expectedList = toArray(expectedRaw);
      if (!expectedList.some((exp) => actual === exp)) return false;
    }
  }

  if (condition.ArnLike) {
    for (const [key, expectedRaw] of Object.entries(condition.ArnLike)) {
      const actual = resolveContextValue(key, request, principal);
      if (actual === undefined) return false;
      const expectedList = toArray(expectedRaw);
      if (!expectedList.some((exp) => wildcardMatch(exp, actual, true))) return false;
    }
  }

  if (condition.Bool) {
    for (const [key, expectedRaw] of Object.entries(condition.Bool)) {
      const actual = resolveContextValue(key, request, principal);
      if (actual === undefined) return false;
      if (String(actual).toLowerCase() !== String(expectedRaw).toLowerCase()) return false;
    }
  }

  if (condition.Null) {
    for (const [key, expectedNullRaw] of Object.entries(condition.Null)) {
      const actual = resolveContextValue(key, request, principal);
      const isNull = actual === undefined || actual === '';
      const expectNull = String(expectedNullRaw).toLowerCase() === 'true';
      if (isNull !== expectNull) return false;
    }
  }

  return true;
}

function statementMatches(
  stmt: IAMStatement,
  request: IAMRequestContext,
  principal: IAMPrincipal,
  requirePrincipalMatch = false
): boolean {
  if (requirePrincipalMatch && stmt.Principal) {
    const principals = extractPrincipalStrings(stmt.Principal);
    const pMatched = principals.some(
      (p) => wildcardMatch(p, principal.arn, true) || wildcardMatch(p, principal.id, true)
    );
    if (!pMatched) return false;
  }

  const actions = toArray(stmt.Action);
  const actionMatched = actions.some((pat) => wildcardMatch(pat, request.action, false));
  if (!actionMatched) return false;

  const resources = toArray(stmt.Resource);
  const resourceMatched = resources.some((pat) => wildcardMatch(pat, request.resource, true));
  if (!resourceMatched) return false;

  return evaluateConditions(stmt.Condition, request, principal);
}

function evaluatePolicySet(
  policies: IAMPolicy[],
  request: IAMRequestContext,
  principal: IAMPrincipal,
  requirePrincipalMatch = false
): { explicitDeny?: string; allow?: string } {
  let allowId: string | undefined;
  for (const policy of policies) {
    for (const stmt of policy.Statement) {
      if (statementMatches(stmt, request, principal, requirePrincipalMatch)) {
        const label = `${policy.id}:${stmt.Sid ?? 'unnamed'}`;
        if (stmt.Effect === 'Deny') {
          return { explicitDeny: label };
        }
        if (stmt.Effect === 'Allow' && !allowId) {
          allowId = label;
        }
      }
    }
  }
  return { allow: allowId };
}

/**
 * 6-Stage AWS IAM Policy Evaluation:
 * 1. Explicit Deny across Identity, Boundary, SCP, Resource/Trust policies short-circuits immediately.
 * 2. Identity Policy must Allow (or Resource/Trust policy for AssumeRole target).
 * 3. Permission Boundary (if present) must Allow.
 * 4. SCPs (if any present) must Allow.
 * 5. Trust/Resource policy union checks for sts:AssumeRole targets.
 * 6. Implicit Deny otherwise.
 */
export function evaluateIamAccess(bundle: IAMBundle, request: IAMRequestContext): IamEvaluationResult {
  const principal = bundle.principals.find(
    (p) => p.id === request.principalId || p.arn === request.principalId
  );
  if (!principal) {
    return {
      allowed: false,
      decision: 'IMPLICIT_DENY',
      reason: `Principal ${request.principalId} not found in IAM bundle.`,
    };
  }

  const targetRole =
    request.action.toLowerCase() === 'sts:assumerole'
      ? bundle.principals.find((p) => p.arn === request.resource || p.id === request.resource)
      : undefined;

  // Stage 1: Explicit Deny check across all relevant policy layers
  const identityRes = evaluatePolicySet(principal.identityPolicies, request, principal);
  if (identityRes.explicitDeny) {
    return {
      allowed: false,
      decision: 'EXPLICIT_DENY',
      matchedDeny: identityRes.explicitDeny,
      reason: `Explicit Deny matched in identity policy (${identityRes.explicitDeny}).`,
    };
  }

  if (principal.permissionBoundary) {
    const boundaryRes = evaluatePolicySet([principal.permissionBoundary], request, principal);
    if (boundaryRes.explicitDeny) {
      return {
        allowed: false,
        decision: 'EXPLICIT_DENY',
        matchedDeny: boundaryRes.explicitDeny,
        blockedByBoundary: true,
        reason: `Explicit Deny matched in permission boundary (${boundaryRes.explicitDeny}).`,
      };
    }
  }

  if (bundle.scps.length > 0) {
    const scpRes = evaluatePolicySet(bundle.scps, request, principal);
    if (scpRes.explicitDeny) {
      return {
        allowed: false,
        decision: 'EXPLICIT_DENY',
        matchedDeny: scpRes.explicitDeny,
        blockedByScp: true,
        reason: `Explicit Deny matched in SCP (${scpRes.explicitDeny}).`,
      };
    }
  }

  let resPolicyAllow: string | undefined;
  if (bundle.resourcePolicies.length > 0) {
    const resPolicyRes = evaluatePolicySet(bundle.resourcePolicies, request, principal, true);
    if (resPolicyRes.explicitDeny) {
      return {
        allowed: false,
        decision: 'EXPLICIT_DENY',
        matchedDeny: resPolicyRes.explicitDeny,
        reason: `Explicit Deny matched in resource policy (${resPolicyRes.explicitDeny}).`,
      };
    }
    resPolicyAllow = resPolicyRes.allow;
  }

  if (request.action.toLowerCase() === 'sts:assumerole' && targetRole) {
    if (!targetRole.trustPolicy) {
      return {
        allowed: false,
        decision: 'IMPLICIT_DENY',
        reason: `Target role ${targetRole.id} has no trust policy allowing sts:AssumeRole.`,
      };
    }
    const trustRes = evaluatePolicySet([targetRole.trustPolicy], request, principal, true);
    if (trustRes.explicitDeny) {
      return {
        allowed: false,
        decision: 'EXPLICIT_DENY',
        matchedDeny: trustRes.explicitDeny,
        reason: `Explicit Deny matched in target role trust policy (${trustRes.explicitDeny}).`,
      };
    }
    if (!trustRes.allow) {
      return {
        allowed: false,
        decision: 'IMPLICIT_DENY',
        reason: `Target role ${targetRole.id} trust policy does not allow ${principal.arn}.`,
      };
    }
  }

  // Stage 2: Resource policy / Identity allow
  const allowedBy = identityRes.allow ?? resPolicyAllow;

  if (!allowedBy) {
    return {
      allowed: false,
      decision: 'IMPLICIT_DENY',
      reason: `No Allow statement matched ${request.action} on ${request.resource}.`,
    };
  }

  // Stage 3: Permission Boundary intersection
  if (principal.permissionBoundary) {
    const boundaryRes = evaluatePolicySet([principal.permissionBoundary], request, principal);
    if (!boundaryRes.allow) {
      return {
        allowed: false,
        decision: 'IMPLICIT_DENY',
        blockedByBoundary: true,
        reason: `Allowed by ${allowedBy}, but blocked by Permission Boundary (${principal.permissionBoundary.id}).`,
      };
    }
  }

  // Stage 4: SCP intersection
  if (bundle.scps.length > 0) {
    const scpRes = evaluatePolicySet(bundle.scps, request, principal);
    if (!scpRes.allow) {
      return {
        allowed: false,
        decision: 'IMPLICIT_DENY',
        blockedByScp: true,
        reason: `Allowed by ${allowedBy}, but blocked by Service Control Policy.`,
      };
    }
  }

  return {
    allowed: true,
    decision: 'ALLOW',
    matchedAllow: allowedBy,
    reason: `Allowed by ${allowedBy}${principal.permissionBoundary ? ` within boundary ${principal.permissionBoundary.id}` : ''}.`,
  };
}
