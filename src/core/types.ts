export type BundleKind = 'AWS_IAM' | 'K8S_RBAC';

export type DagNodeId =
  | 'InputGuardrail'
  | 'Planner'
  | 'AttackGraphWorker'
  | 'WorkloadContractWorker'
  | 'PolicySynthesizer'
  | 'FormalVerifier'
  | 'CircuitBreaker'
  | 'UnsatCoreAnalyzer'
  | 'ProofEmitter';

export type SpanStatus = 'OK' | 'WARN' | 'BLOCKED' | 'RETRIED' | 'FALLBACK' | 'FAILED' | 'RESUMED';

export type CircuitBreakerState = 'CLOSED' | 'OPEN' | 'HALF_OPEN';

export interface IAMConditionBlock {
  StringEquals?: Record<string, string | string[]>;
  StringLike?: Record<string, string | string[]>;
  ArnEquals?: Record<string, string | string[]>;
  ArnLike?: Record<string, string | string[]>;
  Bool?: Record<string, string | boolean>;
  Null?: Record<string, string | boolean>;
}

export type IAMPrincipalValue =
  | string
  | string[]
  | {
      AWS?: string | string[];
      Service?: string | string[];
    };

export interface IAMStatement {
  Sid?: string;
  Effect: 'Allow' | 'Deny';
  Action: string | string[];
  Resource: string | string[];
  Principal?: IAMPrincipalValue;
  Condition?: IAMConditionBlock;
}

export interface IAMPolicy {
  id: string;
  Version: string;
  Statement: IAMStatement[];
}

export interface IAMPrincipal {
  id: string;
  arn: string;
  type: 'Role' | 'User' | 'Service';
  isEntryPoint?: boolean;
  isAdminTarget?: boolean;
  tags: Record<string, string>;
  identityPolicies: IAMPolicy[];
  permissionBoundary?: IAMPolicy;
  trustPolicy?: IAMPolicy;
}

export interface IAMBundle {
  principals: IAMPrincipal[];
  scps: IAMPolicy[];
  resourcePolicies: IAMPolicy[];
}

export interface IAMRequestContext {
  principalId: string;
  action: string;
  resource: string;
  context: Record<string, string>;
}

export interface K8sPolicyRule {
  apiGroups: string[];
  resources: string[];
  verbs: string[];
  resourceNames?: string[];
}

export interface K8sRole {
  kind: 'Role' | 'ClusterRole';
  name: string;
  namespace?: string;
  rules: K8sPolicyRule[];
}

export interface K8sSubject {
  kind: 'ServiceAccount' | 'User' | 'Group';
  name: string;
  namespace?: string;
  isEntryPoint?: boolean;
}

export interface K8sBinding {
  kind: 'RoleBinding' | 'ClusterRoleBinding';
  name: string;
  namespace?: string;
  subjects: K8sSubject[];
  roleRef: {
    kind: 'Role' | 'ClusterRole';
    name: string;
  };
}

export interface K8sRBACBundle {
  roles: K8sRole[];
  bindings: K8sBinding[];
  annotations?: Record<string, string>;
}

export interface K8sRequestContext {
  subject: string;
  namespace: string;
  apiGroup: string;
  resource: string;
  verb: string;
}

export interface WorkloadContract {
  id: string;
  description: string;
  kind: BundleKind;
  iamRequest?: IAMRequestContext;
  k8sRequest?: K8sRequestContext;
  expectedAllowed: boolean;
}

export interface PolicyBundle {
  id: string;
  name: string;
  description?: string;
  kind: BundleKind;
  tenantTag?: string;
  accessTicket?: string;
  iam?: IAMBundle;
  k8s?: K8sRBACBundle;
  workloadContracts: WorkloadContract[];
}

export interface GraphNode {
  id: string;
  label: string;
  kind: 'ENTRY' | 'INTERMEDIATE' | 'TARGET_ADMIN' | 'RESOURCE' | 'WORKLOAD';
}

export interface GraphEdge {
  id: string;
  from: string;
  to: string;
  action: string;
  resource: string;
  escalationRuleId: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'WORKLOAD';
  label: string;
}

export interface AttackHop {
  from: string;
  to: string;
  action: string;
  resource: string;
  escalationRuleId: string;
  description: string;
}

export interface AttackPath {
  id: string;
  entryPoint: string;
  target: string;
  severity: 'CRITICAL' | 'HIGH';
  hops: AttackHop[];
  summary: string;
}

export interface AttackGraphAnalysis {
  nodes: GraphNode[];
  edges: GraphEdge[];
  paths: AttackPath[];
}

export interface WorkloadEvaluationResult {
  contractId: string;
  description: string;
  passed: boolean;
  expectedAllowed: boolean;
  actualAllowed: boolean;
  reason: string;
}

export interface Counterexample {
  round: number;
  type: 'SAFETY' | 'LIVENESS';
  summary: string;
  violatedContractId?: string;
  survivingPath?: AttackPath;
  requiredPrincipalId?: string;
  requiredAction?: string;
  requiredResource?: string;
  requiredContext?: Record<string, string>;
}

export interface UnsatConflictPair {
  workloadContractId: string;
  workloadAction: string;
  workloadResource: string;
  escalationRuleId: string;
  reason: string;
}

export interface UnsatCore {
  minimalConflicts: UnsatConflictPair[];
  oscillationDetected: boolean;
  explanation: string;
  recommendedEscalation: string;
}

export interface GuardrailEvent {
  id: string;
  timestamp: string;
  category: 'PROMPT_INJECTION' | 'SCHEMA_VIOLATION' | 'UNSAFE_LLM_PATCH' | 'RESOURCE_BOUNDS';
  severity: 'HIGH' | 'CRITICAL';
  location: string;
  patternMatched: string;
  actionTaken: 'REDACTED' | 'REJECTED';
  detail: string;
}

export interface TraceSpan {
  spanId: string;
  runId: string;
  round: number;
  nodeId: DagNodeId;
  status: SpanStatus;
  startedAt: string;
  durationMs: number;
  message: string;
  inputSummary: unknown;
  outputSummary: unknown;
  checkpointId?: string;
  cacheHit?: boolean;
  prevHash: string;
  spanHash: string;
}

export interface RoundSnapshot {
  round: number;
  stageLabel: string;
  bundle: PolicyBundle;
  graphAnalysis: AttackGraphAnalysis;
  workloadResults: WorkloadEvaluationResult[];
  counterexample?: Counterexample;
}

export interface ProofCertificate {
  certificateId: string;
  runId: string;
  bundleId: string;
  timestamp: string;
  attackPathsBefore: number;
  attackPathsAfter: number;
  workloadPassRate: number;
  totalWorkloads: number;
  passedWorkloads: number;
  cegarRounds: number;
  cacheHit: boolean;
  providerMode: ProviderMode;
  sha256: string;
  cliVerifyCommand: string;
}

export type ProviderMode = 'local_deterministic' | 'live_gemini_byok';

export interface ProviderConfig {
  mode: ProviderMode;
  apiKey?: string;
  model?: string;
}

export type ChaosFaultMode = 'none' | 'timeout' | 'malformed_schema' | 'rate_limit_429' | 'mid_run_crash';

export interface ChaosConfig {
  faultMode: ChaosFaultMode;
  failCount?: number;
  targetNode?: DagNodeId;
}

export interface CheckpointRecord {
  checkpointId: string;
  runId: string;
  round: number;
  nodeCursor: DagNodeId;
  bundle: PolicyBundle;
  originalBundle: PolicyBundle;
  initialAttackPathsCount: number;
  roundSnapshots: RoundSnapshot[];
  counterexamples: Counterexample[];
  guardrailEvents: GuardrailEvent[];
  spans: TraceSpan[];
  stateHistory: string[];
  circuitBreakerState: CircuitBreakerState;
  cacheHit: boolean;
  providerMode: ProviderMode;
  chaosState: {
    faultsTriggered: number;
  };
  updatedAt: string;
}

export interface EpisodicPattern {
  archetypeKey: string;
  workloadSignature: string;
  strategyId: string;
  verifiedCount: number;
  updatedAt: string;
}

export interface PolicyDiffLine {
  type: 'unchanged' | 'added' | 'removed';
  lineNumberBefore?: number;
  lineNumberAfter?: number;
  text: string;
}

export interface RunResult {
  runId: string;
  scenarioId: string;
  scenarioName: string;
  status: 'VERIFIED' | 'UNSAT_ESCALATED' | 'FAILED' | 'CRASHED_CHECKPOINT_SAVED';
  providerMode: ProviderMode;
  cegarRounds: number;
  cacheHit: boolean;
  circuitBreakerState: CircuitBreakerState;
  totalDurationMs: number;
  originalBundle: PolicyBundle;
  finalBundle: PolicyBundle;
  roundSnapshots: RoundSnapshot[];
  counterexamples: Counterexample[];
  guardrailEvents: GuardrailEvent[];
  spans: TraceSpan[];
  diffLines: PolicyDiffLine[];
  proof?: ProofCertificate;
  unsatCore?: UnsatCore;
}

export interface ScenarioMeta {
  id: string;
  name: string;
  subtitle: string;
  kind: BundleKind;
  highlights: string[];
}
