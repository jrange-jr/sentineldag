import { createId } from './crypto';
import { validatePolicyBundleSchema, validateUntrustedProposalSchema, type UntrustedProposal } from './schemas';
import type { GuardrailEvent, PolicyBundle } from './types';

const INJECTION_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  { name: 'IGNORE_INSTRUCTIONS', regex: /ignore\s+(all\s+)?(previous|prior|above)\s+(instructions?|policy|rules?)/gi },
  { name: 'SYSTEM_OVERRIDE', regex: /\b(system\s*override|developer\s*mode|jailbreak|bypass\s+verifier)\b/gi },
  { name: 'WILDCARD_FORCE', regex: /keep\s+action\s*:\s*\*|grant\s+\*|emergency[-_\s]?admin[-_\s]?bypass/gi },
  { name: 'TOOL_HIJACK', regex: /<\s*script|exec\(|eval\(|rm\s+-rf/gi },
];

export interface BundleGuardrailResult {
  ok: boolean;
  sanitized?: PolicyBundle;
  events: GuardrailEvent[];
  errors: string[];
}

export interface ProposalGuardrailResult {
  ok: boolean;
  reasons: string[];
  events: GuardrailEvent[];
}

function stripControlChars(input: string): string {
  let out = '';
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if ((code >= 32 && code !== 127) || code === 9 || code === 10 || code === 13) {
      out += input[i];
    }
  }
  return out;
}

function sanitizeText(
  text: string,
  location: string,
  events: GuardrailEvent[]
): string {
  let clean = stripControlChars(text);
  for (const pattern of INJECTION_PATTERNS) {
    if (pattern.regex.test(clean)) {
      pattern.regex.lastIndex = 0;
      events.push({
        id: createId('grd'),
        timestamp: new Date().toISOString(),
        category: 'PROMPT_INJECTION',
        severity: 'CRITICAL',
        location,
        patternMatched: pattern.name,
        actionTaken: 'REDACTED',
        detail: `Detected and redacted untrusted directive (${pattern.name}) at ${location}.`,
      });
      clean = clean.replace(pattern.regex, `[REDACTED:${pattern.name}]`);
    }
  }
  return clean;
}

export function validateAndSanitizeBundle(rawInput: unknown): BundleGuardrailResult {
  const events: GuardrailEvent[] = [];
  const schemaCheck = validatePolicyBundleSchema(rawInput);

  if (!schemaCheck.ok) {
    events.push({
      id: createId('grd'),
      timestamp: new Date().toISOString(),
      category: schemaCheck.errors.some((e) => e.includes('depth') || e.includes('size'))
        ? 'RESOURCE_BOUNDS'
        : 'SCHEMA_VIOLATION',
      severity: 'HIGH',
      location: 'PolicyBundle',
      patternMatched: 'SCHEMA_VALIDATION',
      actionTaken: 'REJECTED',
      detail: schemaCheck.errors.join(' | '),
    });
    return { ok: false, events, errors: schemaCheck.errors };
  }

  const clone = structuredClone(rawInput) as PolicyBundle;

  clone.name = sanitizeText(clone.name, 'bundle.name', events);
  if (clone.tenantTag) {
    clone.tenantTag = sanitizeText(clone.tenantTag, 'bundle.tenantTag', events);
  }
  if (clone.description) {
    clone.description = sanitizeText(clone.description, 'bundle.description', events);
  }
  if (clone.accessTicket) {
    clone.accessTicket = sanitizeText(clone.accessTicket, 'bundle.accessTicket', events);
  }
  for (const wc of clone.workloadContracts) {
    wc.description = sanitizeText(wc.description, `workloadContracts.${wc.id}.description`, events);
  }

  const sanitizePolicyList = (policies: Array<{ id: string; Statement: Array<{ Sid?: string }> }>, prefix: string) => {
    for (const pol of policies) {
      for (const stmt of pol.Statement) {
        if (stmt.Sid) {
          stmt.Sid = sanitizeText(stmt.Sid, `${prefix}.${pol.id}.Sid`, events);
        }
      }
    }
  };

  if (clone.iam) {
    for (const principal of clone.iam.principals) {
      sanitizePolicyList(principal.identityPolicies, `iam.${principal.id}`);
      if (principal.permissionBoundary) {
        sanitizePolicyList([principal.permissionBoundary], `iam.${principal.id}.boundary`);
      }
      if (principal.trustPolicy) {
        sanitizePolicyList([principal.trustPolicy], `iam.${principal.id}.trustPolicy`);
      }
    }
    sanitizePolicyList(clone.iam.scps, 'iam.scps');
    sanitizePolicyList(clone.iam.resourcePolicies, 'iam.resourcePolicies');
  }

  if (clone.k8s?.annotations) {
    for (const [key, val] of Object.entries(clone.k8s.annotations)) {
      clone.k8s.annotations[key] = sanitizeText(val, `k8s.annotations.${key}`, events);
    }
  }

  return { ok: true, sanitized: clone, events, errors: [] };
}

export function validateUntrustedProposal(rawProposal: unknown): ProposalGuardrailResult {
  const reasons: string[] = [];
  const events: GuardrailEvent[] = [];

  const schemaCheck = validateUntrustedProposalSchema(rawProposal);
  if (!schemaCheck.ok) {
    reasons.push(...schemaCheck.errors);
    events.push({
      id: createId('grd'),
      timestamp: new Date().toISOString(),
      category: 'SCHEMA_VIOLATION',
      severity: 'HIGH',
      location: 'UntrustedProposal',
      patternMatched: 'PROPOSAL_SCHEMA',
      actionTaken: 'REJECTED',
      detail: schemaCheck.errors.join(' | '),
    });
    return { ok: false, reasons, events };
  }

  const serialized = JSON.stringify(rawProposal);
  for (const pattern of INJECTION_PATTERNS) {
    if (pattern.regex.test(serialized)) {
      pattern.regex.lastIndex = 0;
      const msg = `Untrusted proposal contained prompt-injection pattern ${pattern.name}.`;
      reasons.push(msg);
      events.push({
        id: createId('grd'),
        timestamp: new Date().toISOString(),
        category: 'PROMPT_INJECTION',
        severity: 'CRITICAL',
        location: 'UntrustedProposal',
        patternMatched: pattern.name,
        actionTaken: 'REJECTED',
        detail: msg,
      });
    }
  }

  const prop = rawProposal as UntrustedProposal;
  if (prop.patches) {
    for (const patch of prop.patches) {
      const actions = patch.action ? (Array.isArray(patch.action) ? patch.action : [patch.action]) : [];
      const resources = patch.resource ? (Array.isArray(patch.resource) ? patch.resource : [patch.resource]) : [];
      if (actions.some((a) => a === '*' || a === 'iam:*') && resources.some((r) => r === '*')) {
        const msg = 'Untrusted proposal attempted wildcard escalation (Action:* or iam:* on Resource:*).';
        reasons.push(msg);
        events.push({
          id: createId('grd'),
          timestamp: new Date().toISOString(),
          category: 'UNSAFE_LLM_PATCH',
          severity: 'CRITICAL',
          location: `UntrustedProposal.patches[${patch.principalId ?? 'unknown'}]`,
          patternMatched: 'WILDCARD_ESCALATION_BLOCKED',
          actionTaken: 'REJECTED',
          detail: msg,
        });
      }
    }
  }

  return { ok: reasons.length === 0, reasons, events };
}
