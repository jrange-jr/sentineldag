import type { PolicyBundle, PolicyDiffLine } from './types';

function extractPolicyDocument(bundle: PolicyBundle): string {
  if (bundle.kind === 'AWS_IAM' && bundle.iam) {
    return JSON.stringify(
      bundle.iam.principals.map((p) => ({
        id: p.id,
        identityPolicies: p.identityPolicies,
        permissionBoundary: p.permissionBoundary ?? null,
      })),
      null,
      2
    );
  }
  if (bundle.kind === 'K8S_RBAC' && bundle.k8s) {
    return JSON.stringify(
      {
        roles: bundle.k8s.roles,
        bindings: bundle.k8s.bindings,
      },
      null,
      2
    );
  }
  return JSON.stringify(bundle, null, 2);
}

/**
 * Computes a clean Myers/LCS line diff between original and remediated policy JSON.
 */
export function computePolicyDiff(beforeBundle: PolicyBundle, afterBundle: PolicyBundle): PolicyDiffLine[] {
  const beforeLines = extractPolicyDocument(beforeBundle).split('\n');
  const afterLines = extractPolicyDocument(afterBundle).split('\n');

  const n = beforeLines.length;
  const m = afterLines.length;
  // Cap DP table for huge custom inputs to keep O(N) safe
  if (n * m > 120_000) {
    return [
      ...beforeLines.map((text, idx) => ({ type: 'removed' as const, lineNumberBefore: idx + 1, text })),
      ...afterLines.map((text, idx) => ({ type: 'added' as const, lineNumberAfter: idx + 1, text })),
    ];
  }

  const dp: Uint16Array[] = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      if (beforeLines[i] === afterLines[j]) {
        dp[i]![j] = (dp[i + 1]![j + 1] ?? 0) + 1;
      } else {
        dp[i]![j] = Math.max(dp[i + 1]![j] ?? 0, dp[i]![j + 1] ?? 0);
      }
    }
  }

  const out: PolicyDiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (beforeLines[i] === afterLines[j]) {
      out.push({
        type: 'unchanged',
        lineNumberBefore: i + 1,
        lineNumberAfter: j + 1,
        text: beforeLines[i]!,
      });
      i++;
      j++;
    } else if ((dp[i + 1]![j] ?? 0) >= (dp[i]![j + 1] ?? 0)) {
      out.push({
        type: 'removed',
        lineNumberBefore: i + 1,
        text: beforeLines[i]!,
      });
      i++;
    } else {
      out.push({
        type: 'added',
        lineNumberAfter: j + 1,
        text: afterLines[j]!,
      });
      j++;
    }
  }

  while (i < n) {
    out.push({ type: 'removed', lineNumberBefore: i + 1, text: beforeLines[i]! });
    i++;
  }
  while (j < m) {
    out.push({ type: 'added', lineNumberAfter: j + 1, text: afterLines[j]! });
    j++;
  }

  return out;
}
