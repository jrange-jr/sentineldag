import type { PolicyBundle } from './types';

export interface SchemaValidationResult {
  ok: boolean;
  errors: string[];
}

export interface UntrustedProposal {
  rationale?: string;
  strategyId?: string;
  patches?: Array<{
    principalId?: string;
    statementSid?: string;
    action?: string | string[];
    resource?: string | string[];
  }>;
}

const MAX_OBJECT_DEPTH = 24;
const MAX_SERIALIZED_BYTES = 250_000;
const VALID_ACTION_REGEX = /^(\*|[a-z0-9-]+:(\*|[A-Za-z0-9*?]+))$/;
const VALID_ARN_OR_WILDCARD_REGEX = /^(\*|arn:[a-z0-9-]+:[a-z0-9*-]*:[a-z0-9*-]*:[a-z0-9*-]*:[\w+=,.@:/\-*?]+)$/;

export function measureMaxDepth(value: unknown, current = 0): number {
  if (current > MAX_OBJECT_DEPTH + 2) {
    return current;
  }
  if (value === null || typeof value !== 'object') {
    return current;
  }
  if (Array.isArray(value)) {
    let max = current + 1;
    for (const item of value) {
      max = Math.max(max, measureMaxDepth(item, current + 1));
      if (max > MAX_OBJECT_DEPTH + 2) return max;
    }
    return max;
  }
  let max = current + 1;
  for (const val of Object.values(value as Record<string, unknown>)) {
    max = Math.max(max, measureMaxDepth(val, current + 1));
    if (max > MAX_OBJECT_DEPTH + 2) return max;
  }
  return max;
}

export function validatePolicyBundleSchema(raw: unknown): SchemaValidationResult {
  const errors: string[] = [];

  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, errors: ['Input bundle must be a JSON object.'] };
  }

  const depth = measureMaxDepth(raw);
  if (depth > MAX_OBJECT_DEPTH) {
    return { ok: false, errors: [`Payload nesting depth (${depth}) exceeds maximum allowed depth (${MAX_OBJECT_DEPTH}).`] };
  }

  let serializedLen = 0;
  try {
    serializedLen = JSON.stringify(raw).length;
  } catch {
    return { ok: false, errors: ['Payload contains circular or unserializable structures.'] };
  }
  if (serializedLen > MAX_SERIALIZED_BYTES) {
    return { ok: false, errors: [`Payload size (${serializedLen} bytes) exceeds limit (${MAX_SERIALIZED_BYTES} bytes).`] };
  }

  const obj = raw as Partial<PolicyBundle>;
  if (typeof obj.id !== 'string' || obj.id.trim().length === 0) {
    errors.push('Bundle "id" must be a non-empty string.');
  }
  if (typeof obj.name !== 'string' || obj.name.trim().length === 0) {
    errors.push('Bundle "name" must be a non-empty string.');
  }
  if (obj.kind !== 'AWS_IAM' && obj.kind !== 'K8S_RBAC') {
    errors.push('Bundle "kind" must be "AWS_IAM" or "K8S_RBAC".');
  }
  if (!Array.isArray(obj.workloadContracts)) {
    errors.push('Bundle "workloadContracts" must be an array.');
  }

  if (obj.kind === 'AWS_IAM') {
    if (!obj.iam || typeof obj.iam !== 'object' || !Array.isArray(obj.iam.principals)) {
      errors.push('AWS_IAM bundle requires "iam.principals" array.');
    } else {
      for (const p of obj.iam.principals) {
        if (!p || typeof p.id !== 'string' || typeof p.arn !== 'string' || !Array.isArray(p.identityPolicies)) {
          errors.push('Each IAM principal requires string "id", string "arn", and array "identityPolicies".');
          continue;
        }
        for (const pol of p.identityPolicies) {
          if (!pol || !Array.isArray(pol.Statement)) {
            errors.push(`Policy on principal ${p.id} must include a Statement array.`);
            continue;
          }
          for (const stmt of pol.Statement) {
            if (stmt.Effect !== 'Allow' && stmt.Effect !== 'Deny') {
              errors.push(`Statement in ${pol.id} has invalid Effect "${String(stmt.Effect)}".`);
            }
            const actions = Array.isArray(stmt.Action) ? stmt.Action : [stmt.Action];
            for (const act of actions) {
              if (typeof act !== 'string' || !VALID_ACTION_REGEX.test(act)) {
                errors.push(`Invalid IAM Action syntax "${String(act)}" in ${pol.id}.`);
              }
            }
            const resources = Array.isArray(stmt.Resource) ? stmt.Resource : [stmt.Resource];
            for (const res of resources) {
              if (typeof res !== 'string' || !VALID_ARN_OR_WILDCARD_REGEX.test(res)) {
                errors.push(`Invalid IAM Resource ARN "${String(res)}" in ${pol.id}.`);
              }
            }
          }
        }
      }
    }
  }

  if (obj.kind === 'K8S_RBAC') {
    if (!obj.k8s || typeof obj.k8s !== 'object' || !Array.isArray(obj.k8s.roles) || !Array.isArray(obj.k8s.bindings)) {
      errors.push('K8S_RBAC bundle requires "k8s.roles" and "k8s.bindings" arrays.');
    }
  }

  return { ok: errors.length === 0, errors };
}

export function validateUntrustedProposalSchema(raw: unknown): SchemaValidationResult {
  const errors: string[] = [];
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, errors: ['Untrusted proposal must be a JSON object.'] };
  }
  const prop = raw as UntrustedProposal;
  if (prop.rationale !== undefined && typeof prop.rationale !== 'string') {
    errors.push('Proposal rationale must be a string.');
  }
  if (prop.patches !== undefined) {
    if (!Array.isArray(prop.patches)) {
      errors.push('Proposal patches must be an array.');
    } else {
      for (const patch of prop.patches) {
        if (!patch || typeof patch !== 'object') {
          errors.push('Each patch must be an object.');
          continue;
        }
        const actions = patch.action === undefined ? [] : Array.isArray(patch.action) ? patch.action : [patch.action];
        for (const a of actions) {
          if (typeof a !== 'string' || !VALID_ACTION_REGEX.test(a)) {
            errors.push(`Invalid proposed IAM action "${String(a)}".`);
          }
        }
      }
    }
  }
  return { ok: errors.length === 0, errors };
}
