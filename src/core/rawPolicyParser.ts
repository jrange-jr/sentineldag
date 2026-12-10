import { validatePolicyBundleSchema } from './schemas';
import type {
  IAMPolicy,
  IAMStatement,
  K8sBinding,
  K8sPolicyRule,
  K8sRole,
  K8sSubject,
  PolicyBundle,
  WorkloadContract,
} from './types';

export type DetectedCustomFormat =
  | 'SENTINELDAG_BUNDLE_JSON'
  | 'RAW_AWS_IAM_JSON'
  | 'RAW_K8S_RBAC_YAML';

export interface CustomPolicyParseResult {
  ok: boolean;
  detectedFormat?: DetectedCustomFormat;
  bundle?: PolicyBundle;
  error?: string;
}

export const SAMPLE_RAW_AWS_IAM_JSON = `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "PastedDeveloperCI",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject",
        "lambda:UpdateFunctionCode",
        "iam:PassRole",
        "lambda:CreateFunction",
        "iam:AttachRolePolicy"
      ],
      "Resource": "*"
    }
  ]
}`;

export const SAMPLE_RAW_K8S_RBAC_YAML = `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: custom-ci-overbroad
rules:
  - apiGroups: ["apps"]
    resources: ["deployments"]
    verbs: ["get", "patch"]
  - apiGroups: [""]
    resources: ["pods/exec", "secrets"]
    verbs: ["get", "create"]
  - apiGroups: [""]
    resources: ["users"]
    verbs: ["impersonate"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: bind-custom-ci
subjects:
  - kind: ServiceAccount
    name: custom-deployer
    namespace: staging
roleRef:
  kind: ClusterRole
  name: custom-ci-overbroad`;

const ESCALATION_ACTIONS = new Set([
  'iam:passrole',
  'iam:attachrolepolicy',
  'iam:putrolepolicy',
  'iam:createpolicyversion',
  'lambda:createfunction',
  'ec2:runinstances',
  'sts:assumerole',
  '*',
  'iam:*',
]);

const K8S_ESCALATION_RESOURCES = new Set(['pods/exec', 'users', 'clusterrolebindings', 'secrets', '*']);

function stripYamlScalar(raw: string): string {
  const trimmed = raw.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function parseInlineList(raw: string): string[] {
  const inner = raw.trim().slice(1, -1).trim();
  if (!inner) return [];
  return inner.split(',').map((item) => stripYamlScalar(item));
}

function stripYamlComments(line: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble) return line.slice(0, i);
  }
  return line;
}

function parseK8sYamlDocuments(yamlText: string): { roles: K8sRole[]; bindings: K8sBinding[]; annotations: Record<string, string> } {
  const docs = yamlText
    .split(/^\s*---\s*$/m)
    .map((d) => d.trim())
    .filter((d) => d.length > 0);

  const roles: K8sRole[] = [];
  const bindings: K8sBinding[] = [];
  const annotations: Record<string, string> = {};

  for (const doc of docs) {
    const lines = doc
      .split(/\r?\n/)
      .map(stripYamlComments)
      .filter((l) => l.trim().length > 0);

    let kind = '';
    let name = 'custom-rbac';
    let namespace: string | undefined;
    const rules: K8sPolicyRule[] = [];
    const subjects: K8sSubject[] = [];
    let roleRef: { kind: 'Role' | 'ClusterRole'; name: string } | undefined;

    let section: '' | 'metadata' | 'annotations' | 'rules' | 'subjects' | 'roleRef' = '';
    let activeRule: K8sPolicyRule | null = null;
    let activeRuleKey: 'apiGroups' | 'resources' | 'verbs' | '' = '';
    let activeSubject: K8sSubject | null = null;

    for (const line of lines) {
      const indent = line.search(/\S/);
      const trimmed = line.trim();

      if (indent === 0) {
        activeRule = null;
        activeRuleKey = '';
        activeSubject = null;
        const colonIdx = trimmed.indexOf(':');
        if (colonIdx === -1) continue;
        const key = trimmed.slice(0, colonIdx).trim();
        const val = stripYamlScalar(trimmed.slice(colonIdx + 1));

        if (key === 'kind') {
          kind = val;
          section = '';
        } else if (key === 'metadata') {
          section = 'metadata';
        } else if (key === 'rules') {
          section = 'rules';
        } else if (key === 'subjects') {
          section = 'subjects';
        } else if (key === 'roleRef') {
          section = 'roleRef';
          roleRef = { kind: 'ClusterRole', name: 'custom-role' };
        } else {
          section = '';
        }
        continue;
      }

      if (section === 'metadata') {
        if (trimmed === 'annotations:') {
          section = 'annotations';
          continue;
        }
        const colonIdx = trimmed.indexOf(':');
        if (colonIdx !== -1) {
          const k = trimmed.slice(0, colonIdx).trim();
          const v = stripYamlScalar(trimmed.slice(colonIdx + 1));
          if (k === 'name') name = v;
          if (k === 'namespace') namespace = v;
        }
        continue;
      }

      if (section === 'annotations') {
        if (indent <= 2 && !trimmed.startsWith('-')) {
          // Dropped back to metadata field
          const colonIdx = trimmed.indexOf(':');
          if (colonIdx !== -1) {
            const k = trimmed.slice(0, colonIdx).trim();
            const v = stripYamlScalar(trimmed.slice(colonIdx + 1));
            if (k === 'name') name = v;
            if (k === 'namespace') namespace = v;
            section = 'metadata';
          }
          continue;
        }
        const colonIdx = trimmed.indexOf(':');
        if (colonIdx !== -1) {
          const k = trimmed.slice(0, colonIdx).trim();
          const v = stripYamlScalar(trimmed.slice(colonIdx + 1));
          if (k) annotations[k] = v;
        }
        continue;
      }

      if (section === 'rules') {
        if (trimmed.startsWith('- ') && !activeRuleKey) {
          activeRule = { apiGroups: [], resources: [], verbs: [] };
          rules.push(activeRule);
          const rest = trimmed.slice(2).trim();
          if (rest.includes(':')) {
            const colonIdx = rest.indexOf(':');
            const k = rest.slice(0, colonIdx).trim();
            const v = rest.slice(colonIdx + 1).trim();
            if (k === 'apiGroups' || k === 'resources' || k === 'verbs') {
              if (v.startsWith('[') && v.endsWith(']')) {
                activeRule[k] = parseInlineList(v);
                activeRuleKey = '';
              } else {
                activeRuleKey = k;
              }
            } else {
              activeRuleKey = '';
            }
          }
          continue;
        }

        if (trimmed.startsWith('- ') && activeRuleKey && activeRule) {
          if (trimmed.includes(':') && !trimmed.slice(2).trim().startsWith('"')) {
            // New rule item starting with `- apiGroups:`!
            activeRule = { apiGroups: [], resources: [], verbs: [] };
            rules.push(activeRule);
            const rest = trimmed.slice(2).trim();
            const colonIdx = rest.indexOf(':');
            const k = rest.slice(0, colonIdx).trim();
            const v = rest.slice(colonIdx + 1).trim();
            if (k === 'apiGroups' || k === 'resources' || k === 'verbs') {
              if (v.startsWith('[') && v.endsWith(']')) {
                activeRule[k] = parseInlineList(v);
                activeRuleKey = '';
              } else {
                activeRuleKey = k;
              }
            } else {
              activeRuleKey = '';
            }
          } else {
            activeRule[activeRuleKey].push(stripYamlScalar(trimmed.slice(2)));
          }
          continue;
        }

        if (trimmed.includes(':') && activeRule) {
          const colonIdx = trimmed.indexOf(':');
          const k = trimmed.slice(0, colonIdx).trim() as 'apiGroups' | 'resources' | 'verbs';
          const v = trimmed.slice(colonIdx + 1).trim();
          if (k === 'apiGroups' || k === 'resources' || k === 'verbs') {
            if (v.startsWith('[') && v.endsWith(']')) {
              activeRule[k] = parseInlineList(v);
              activeRuleKey = '';
            } else {
              activeRuleKey = k;
            }
          }
        }
        continue;
      }

      if (section === 'subjects') {
        if (trimmed.startsWith('- ')) {
          activeSubject = { kind: 'ServiceAccount', name: 'custom-sa', namespace: namespace ?? 'default', isEntryPoint: true };
          subjects.push(activeSubject);
          const rest = trimmed.slice(2).trim();
          if (rest.includes(':')) {
            const colonIdx = rest.indexOf(':');
            const k = rest.slice(0, colonIdx).trim();
            const v = stripYamlScalar(rest.slice(colonIdx + 1));
            if (k === 'kind' && (v === 'ServiceAccount' || v === 'User' || v === 'Group')) activeSubject.kind = v;
            if (k === 'name') activeSubject.name = v;
            if (k === 'namespace') activeSubject.namespace = v;
          }
          continue;
        }
        if (activeSubject && trimmed.includes(':')) {
          const colonIdx = trimmed.indexOf(':');
          const k = trimmed.slice(0, colonIdx).trim();
          const v = stripYamlScalar(trimmed.slice(colonIdx + 1));
          if (k === 'kind' && (v === 'ServiceAccount' || v === 'User' || v === 'Group')) activeSubject.kind = v;
          if (k === 'name') activeSubject.name = v;
          if (k === 'namespace') activeSubject.namespace = v;
        }
        continue;
      }

      if (section === 'roleRef' && roleRef) {
        const colonIdx = trimmed.indexOf(':');
        if (colonIdx !== -1) {
          const k = trimmed.slice(0, colonIdx).trim();
          const v = stripYamlScalar(trimmed.slice(colonIdx + 1));
          if (k === 'kind' && (v === 'Role' || v === 'ClusterRole')) roleRef.kind = v;
          if (k === 'name') roleRef.name = v;
        }
      }
    }

    if (kind === 'Role' || kind === 'ClusterRole') {
      roles.push({
        kind,
        name,
        ...(kind === 'Role' ? { namespace: namespace ?? 'default' } : {}),
        rules,
      });
    } else if (kind === 'RoleBinding' || kind === 'ClusterRoleBinding') {
      if (roleRef) {
        bindings.push({
          kind,
          name,
          ...(kind === 'RoleBinding' ? { namespace: namespace ?? 'default' } : {}),
          subjects: subjects.length > 0 ? subjects : [{ kind: 'ServiceAccount', name: 'custom-sa', namespace: namespace ?? 'default', isEntryPoint: true }],
          roleRef,
        });
      }
    }
  }

  return { roles, bindings, annotations };
}

function wrapRawAwsPolicy(rawObj: Record<string, unknown>): PolicyBundle | null {
  const doc = (rawObj.PolicyDocument && typeof rawObj.PolicyDocument === 'object'
    ? rawObj.PolicyDocument
    : rawObj) as { Version?: unknown; Statement?: unknown };

  if (!Array.isArray(doc.Statement)) {
    return null;
  }

  const statements = doc.Statement as IAMStatement[];
  const iamPolicy: IAMPolicy = {
    id: 'pasted-raw-iam-policy',
    Version: typeof doc.Version === 'string' ? doc.Version : '2012-10-17',
    Statement: statements,
  };

  // Auto-infer benign workload contracts from non-escalating Allow actions so CEGAR preserves real traffic
  const workloadContracts: WorkloadContract[] = [];
  for (const stmt of statements) {
    if (stmt.Effect !== 'Allow') continue;
    const actions = Array.isArray(stmt.Action) ? stmt.Action : [stmt.Action];
    const resources = Array.isArray(stmt.Resource) ? stmt.Resource : [stmt.Resource];
    const firstRes = typeof resources[0] === 'string' ? resources[0] : '*';

    for (const act of actions) {
      if (typeof act !== 'string') continue;
      const low = act.toLowerCase();
      if (ESCALATION_ACTIONS.has(low) || low.endsWith(':*')) continue;
      if (workloadContracts.length >= 3) break;

      const sampleResource =
        firstRes === '*'
          ? low.startsWith('s3:')
            ? 'arn:aws:s3:::custom-app-artifacts/build.zip'
            : low.startsWith('lambda:')
              ? 'arn:aws:lambda:us-east-1:123456789012:function:app-handler'
              : 'arn:aws:logs:us-east-1:123456789012:log-group:/app/*'
          : firstRes;

      workloadContracts.push({
        id: `wc-inferred-${workloadContracts.length + 1}`,
        description: `Preserve benign ${act} capability from pasted policy`,
        kind: 'AWS_IAM',
        expectedAllowed: true,
        iamRequest: {
          principalId: 'role:custom-principal',
          action: act,
          resource: sampleResource,
          context: {},
        },
      });
    }
  }

  return {
    id: 'custom-raw-aws-iam',
    name: 'Custom Raw AWS IAM Policy',
    description: 'Auto-wrapped from raw AWS IAM JSON PolicyDocument.',
    kind: 'AWS_IAM',
    workloadContracts,
    iam: {
      scps: [],
      resourcePolicies: [],
      principals: [
        {
          id: 'role:custom-principal',
          arn: 'arn:aws:iam::123456789012:role/custom-principal',
          type: 'Role',
          isEntryPoint: true,
          tags: { source: 'custom-paste' },
          identityPolicies: [iamPolicy],
        },
        {
          id: 'role:lambda-builder',
          arn: 'arn:aws:iam::123456789012:role/lambda-builder',
          type: 'Role',
          tags: { tier: 'intermediate' },
          identityPolicies: [
            {
              id: 'builder-priv',
              Version: '2012-10-17',
              Statement: [{ Sid: 'BuilderAttach', Effect: 'Allow', Action: ['iam:AttachRolePolicy'], Resource: '*' }],
            },
          ],
          trustPolicy: {
            id: 'builder-trust',
            Version: '2012-10-17',
            Statement: [
              {
                Sid: 'TrustCustomAndLambda',
                Effect: 'Allow',
                Action: 'sts:AssumeRole',
                Principal: { AWS: 'arn:aws:iam::123456789012:role/custom-principal', Service: 'lambda.amazonaws.com' },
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
          tags: { tier: 'admin' },
          identityPolicies: [
            { id: 'admin-all', Version: '2012-10-17', Statement: [{ Sid: 'All', Effect: 'Allow', Action: '*', Resource: '*' }] },
          ],
        },
      ],
    },
  };
}

export function parseCustomPolicyInput(rawText: string): CustomPolicyParseResult {
  const trimmed = rawText.trim();
  if (!trimmed) {
    return { ok: false, error: 'Custom policy input is empty.' };
  }

  // 1. Try JSON first (full PolicyBundle OR raw AWS IAM PolicyDocument)
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(trimmed);
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : 'Invalid JSON syntax.' };
    }

    if (parsedJson && typeof parsedJson === 'object' && !Array.isArray(parsedJson)) {
      const obj = parsedJson as Record<string, unknown>;
      if (obj.kind === 'AWS_IAM' || obj.kind === 'K8S_RBAC') {
        const schema = validatePolicyBundleSchema(obj);
        if (!schema.ok) {
          return { ok: false, error: schema.errors[0] ?? 'Invalid PolicyBundle schema.' };
        }
        return {
          ok: true,
          detectedFormat: 'SENTINELDAG_BUNDLE_JSON',
          bundle: obj as unknown as PolicyBundle,
        };
      }

      const wrappedAws = wrapRawAwsPolicy(obj);
      if (wrappedAws) {
        const schema = validatePolicyBundleSchema(wrappedAws);
        if (!schema.ok) {
          return { ok: false, error: schema.errors[0] ?? 'Invalid AWS IAM PolicyDocument.' };
        }
        return {
          ok: true,
          detectedFormat: 'RAW_AWS_IAM_JSON',
          bundle: wrappedAws,
        };
      }
    }

    return { ok: false, error: 'JSON object must be either a SentinelDAG PolicyBundle or an AWS IAM Policy with a Statement array.' };
  }

  // 2. Try Kubernetes RBAC YAML
  if (/\bkind:\s*(Role|ClusterRole|RoleBinding|ClusterRoleBinding)\b/.test(trimmed)) {
    const { roles, bindings, annotations } = parseK8sYamlDocuments(trimmed);
    if (roles.length === 0 && bindings.length === 0) {
      return { ok: false, error: 'Could not parse Kubernetes Role/ClusterRole YAML documents.' };
    }

    const finalBindings = [...bindings];
    if (finalBindings.length === 0 && roles.length > 0) {
      const r = roles[0]!;
      finalBindings.push({
        kind: r.kind === 'ClusterRole' ? 'ClusterRoleBinding' : 'RoleBinding',
        name: `auto-bind-${r.name}`,
        ...(r.kind === 'Role' ? { namespace: r.namespace ?? 'default' } : {}),
        subjects: [{ kind: 'ServiceAccount', name: 'custom-sa', namespace: r.namespace ?? 'staging', isEntryPoint: true }],
        roleRef: { kind: r.kind, name: r.name },
      });
    }

    if (!roles.some((r) => r.name === 'cluster-admin')) {
      roles.push({
        kind: 'ClusterRole',
        name: 'cluster-admin',
        rules: [{ apiGroups: ['*'], resources: ['*'], verbs: ['*'] }],
      });
    }

    const firstSub = finalBindings[0]?.subjects[0];
    const subNs = firstSub?.namespace ?? 'staging';
    const subjectStr =
      firstSub?.kind === 'User'
        ? `user:${firstSub.name}`
        : firstSub?.kind === 'Group'
          ? `group:${firstSub.name}`
          : `system:serviceaccount:${subNs}:${firstSub?.name ?? 'custom-sa'}`;

    const workloadContracts: WorkloadContract[] = [];
    for (const r of roles) {
      if (r.name === 'cluster-admin') continue;
      for (const rule of r.rules) {
        const benignRes = rule.resources.find((res) => !K8S_ESCALATION_RESOURCES.has(res));
        const benignVerb = rule.verbs.find((v) => v !== 'impersonate' && v !== '*');
        if (benignRes && benignVerb && workloadContracts.length < 2) {
          workloadContracts.push({
            id: `wc-k8s-${workloadContracts.length + 1}`,
            description: `Preserve ${benignVerb} ${benignRes} in ${r.namespace ?? subNs}`,
            kind: 'K8S_RBAC',
            expectedAllowed: true,
            k8sRequest: {
              subject: subjectStr,
              namespace: r.namespace ?? subNs,
              apiGroup: rule.apiGroups[0] ?? '',
              resource: benignRes,
              verb: benignVerb,
            },
          });
        }
      }
    }

    const bundle: PolicyBundle = {
      id: 'custom-raw-k8s-yaml',
      name: 'Custom Raw Kubernetes RBAC YAML',
      description: 'Parsed from pasted Kubernetes RBAC YAML manifest.',
      kind: 'K8S_RBAC',
      workloadContracts,
      k8s: {
        roles,
        bindings: finalBindings,
        ...(Object.keys(annotations).length > 0 ? { annotations } : {}),
      },
    };

    const schema = validatePolicyBundleSchema(bundle);
    if (!schema.ok) {
      return { ok: false, error: schema.errors[0] ?? 'Parsed K8s RBAC bundle failed schema validation.' };
    }

    return {
      ok: true,
      detectedFormat: 'RAW_K8S_RBAC_YAML',
      bundle,
    };
  }

  return {
    ok: false,
    error: 'Unrecognized input. Paste SentinelDAG JSON, a raw AWS IAM JSON Policy (with "Statement"), or Kubernetes RBAC YAML (Role / ClusterRole).',
  };
}
