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

function isValidPrincipalValue(val: unknown): boolean {
  if (val === undefined) return true;
  if (typeof val === 'string') return true;
  if (Array.isArray(val)) return val.every((v) => typeof v === 'string');
  if (typeof val === 'object' && val !== null) {
    const obj = val as { AWS?: unknown; Service?: unknown };
    const awsOk = obj.AWS === undefined || typeof obj.AWS === 'string' || (Array.isArray(obj.AWS) && obj.AWS.every((x) => typeof x === 'string'));
    const svcOk = obj.Service === undefined || typeof obj.Service === 'string' || (Array.isArray(obj.Service) && obj.Service.every((x) => typeof x === 'string'));
    return awsOk && svcOk;
  }
  return false;
}

function validateIamPolicyObject(pol: unknown, label: string, errors: string[]): void {
  if (!pol || typeof pol !== 'object' || Array.isArray(pol)) {
    errors.push(`${label} must be a policy object.`);
    return;
  }
  const p = pol as { id?: unknown; Statement?: unknown };
  if (typeof p.id !== 'string' || p.id.trim().length === 0) {
    errors.push(`${label} requires non-empty string "id".`);
  }
  if (!Array.isArray(p.Statement)) {
    errors.push(`${label} must include a Statement array.`);
    return;
  }
  for (const stmt of p.Statement) {
    if (!stmt || typeof stmt !== 'object' || Array.isArray(stmt)) {
      errors.push(`Statement in ${label} must be an object.`);
      continue;
    }
    const s = stmt as { Effect?: unknown; Action?: unknown; Resource?: unknown; Principal?: unknown };
    if (s.Effect !== 'Allow' && s.Effect !== 'Deny') {
      errors.push(`Statement in ${label} has invalid Effect "${String(s.Effect)}".`);
    }
    if (!isValidPrincipalValue(s.Principal)) {
      errors.push(`Statement in ${label} has invalid Principal shape.`);
    }
    const actions = Array.isArray(s.Action) ? s.Action : [s.Action];
    if (actions.length === 0) {
      errors.push(`Statement in ${label} has empty Action.`);
    }
    for (const act of actions) {
      if (typeof act !== 'string' || !VALID_ACTION_REGEX.test(act)) {
        errors.push(`Invalid IAM Action syntax "${String(act)}" in ${label}.`);
      }
    }
    const resources = Array.isArray(s.Resource) ? s.Resource : [s.Resource];
    if (resources.length === 0) {
      errors.push(`Statement in ${label} has empty Resource.`);
    }
    for (const res of resources) {
      if (typeof res !== 'string' || !VALID_ARN_OR_WILDCARD_REGEX.test(res)) {
        errors.push(`Invalid IAM Resource ARN "${String(res)}" in ${label}.`);
      }
    }
  }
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
  } else {
    obj.workloadContracts.forEach((wc, idx) => {
      if (!wc || typeof wc !== 'object' || Array.isArray(wc)) {
        errors.push(`workloadContracts[${idx}] must be an object.`);
        return;
      }
      if (typeof wc.id !== 'string' || typeof wc.description !== 'string' || typeof wc.expectedAllowed !== 'boolean') {
        errors.push(`workloadContracts[${idx}] requires string id, string description, and boolean expectedAllowed.`);
      }
      if (wc.kind !== 'AWS_IAM' && wc.kind !== 'K8S_RBAC') {
        errors.push(`workloadContracts[${idx}] kind must be AWS_IAM or K8S_RBAC.`);
      }
      if (wc.kind === 'AWS_IAM' && (!wc.iamRequest || typeof wc.iamRequest.principalId !== 'string' || typeof wc.iamRequest.action !== 'string' || typeof wc.iamRequest.resource !== 'string' || (wc.iamRequest.context !== undefined && (typeof wc.iamRequest.context !== 'object' || wc.iamRequest.context === null || Array.isArray(wc.iamRequest.context))))) {
        errors.push(`workloadContracts[${idx}] AWS_IAM contract requires valid iamRequest.`);
      }
      if (wc.kind === 'K8S_RBAC' && (!wc.k8sRequest || typeof wc.k8sRequest.subject !== 'string' || typeof wc.k8sRequest.namespace !== 'string' || typeof wc.k8sRequest.resource !== 'string' || typeof wc.k8sRequest.verb !== 'string')) {
        errors.push(`workloadContracts[${idx}] K8S_RBAC contract requires valid k8sRequest.`);
      }
    });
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
        if (p.tags !== undefined && (typeof p.tags !== 'object' || p.tags === null || Array.isArray(p.tags))) {
          errors.push(`Principal ${p.id} "tags" must be a plain object.`);
        }
        p.identityPolicies.forEach((pol, i) => validateIamPolicyObject(pol, `principal[${p.id}].identityPolicies[${i}]`, errors));
        if (p.permissionBoundary !== undefined) {
          validateIamPolicyObject(p.permissionBoundary, `principal[${p.id}].permissionBoundary`, errors);
        }
        if (p.trustPolicy !== undefined) {
          validateIamPolicyObject(p.trustPolicy, `principal[${p.id}].trustPolicy`, errors);
        }
      }
      if (!Array.isArray(obj.iam.scps)) {
        errors.push('AWS_IAM bundle requires "iam.scps" array.');
      } else {
        obj.iam.scps.forEach((scp, i) => validateIamPolicyObject(scp, `iam.scps[${i}]`, errors));
      }
      if (!Array.isArray(obj.iam.resourcePolicies)) {
        errors.push('AWS_IAM bundle requires "iam.resourcePolicies" array.');
      } else {
        obj.iam.resourcePolicies.forEach((rp, i) => validateIamPolicyObject(rp, `iam.resourcePolicies[${i}]`, errors));
      }
    }
  }

  if (obj.kind === 'K8S_RBAC') {
    if (!obj.k8s || typeof obj.k8s !== 'object' || !Array.isArray(obj.k8s.roles) || !Array.isArray(obj.k8s.bindings)) {
      errors.push('K8S_RBAC bundle requires "k8s.roles" and "k8s.bindings" arrays.');
    } else {
      obj.k8s.roles.forEach((role, idx) => {
        if (!role || typeof role !== 'object' || Array.isArray(role)) {
          errors.push(`k8s.roles[${idx}] must be an object.`);
          return;
        }
        if ((role.kind !== 'Role' && role.kind !== 'ClusterRole') || typeof role.name !== 'string' || !Array.isArray(role.rules)) {
          errors.push(`k8s.roles[${idx}] requires valid kind, string name, and rules array.`);
        } else {
          role.rules.forEach((rule, rIdx) => {
            if (
              !rule ||
              typeof rule !== 'object' ||
              !Array.isArray(rule.apiGroups) ||
              !rule.apiGroups.every((g) => typeof g === 'string') ||
              !Array.isArray(rule.resources) ||
              !rule.resources.every((r) => typeof r === 'string') ||
              !Array.isArray(rule.verbs) ||
              !rule.verbs.every((v) => typeof v === 'string')
            ) {
              errors.push(`k8s.roles[${idx}].rules[${rIdx}] requires string arrays for apiGroups, resources, and verbs.`);
            }
          });
        }
      });
      obj.k8s.bindings.forEach((binding, idx) => {
        if (!binding || typeof binding !== 'object' || Array.isArray(binding)) {
          errors.push(`k8s.bindings[${idx}] must be an object.`);
          return;
        }
        if (
          (binding.kind !== 'RoleBinding' && binding.kind !== 'ClusterRoleBinding') ||
          typeof binding.name !== 'string' ||
          !Array.isArray(binding.subjects) ||
          !binding.roleRef ||
          typeof binding.roleRef.name !== 'string'
        ) {
          errors.push(`k8s.bindings[${idx}] requires valid kind, name, subjects array, and roleRef.`);
        } else {
          binding.subjects.forEach((sub, sIdx) => {
            if (!sub || typeof sub !== 'object' || typeof sub.name !== 'string' || (sub.kind !== 'ServiceAccount' && sub.kind !== 'User' && sub.kind !== 'Group')) {
              errors.push(`k8s.bindings[${idx}].subjects[${sIdx}] requires valid kind and string name.`);
            }
          });
        }
      });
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
        const resources = patch.resource === undefined ? [] : Array.isArray(patch.resource) ? patch.resource : [patch.resource];
        for (const r of resources) {
          if (typeof r !== 'string' || !VALID_ARN_OR_WILDCARD_REGEX.test(r)) {
            errors.push(`Invalid proposed IAM resource "${String(r)}".`);
          }
        }
      }
    }
  }
  return { ok: errors.length === 0, errors };
}
