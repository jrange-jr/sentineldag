# SentinelDAG — Reproducible Benchmark Results

> **Measured Live Execution** on `v24.19.0` (`darwin/arm64`) at `2026-12-10T12:58:39.160Z` via `npm run bench`. Zero fabricated numbers.

## 1. Multi-Agent CEGAR Convergence & Formal Verification Latency (10 iterations/scenario)

| Scenario ID | Kind | Success / Expected Rate | Avg Rounds | Attack Paths (Before → After) | Workload Pass | Mean (ms) | p50 (ms) | p95 (ms) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `aws-cicd-escalation` | `AWS_IAM` | 100% | 3 | 1 → 0 | 100% | 7.359 | 4.852 | 28.277 |
| `similar-tenant-cache-hit` | `AWS_IAM` | 100% | 1 | 1 → 0 | 100% | 1.945 | 1.833 | 2.568 |
| `k8s-rbac-escalation` | `K8S_RBAC` | 100% | 1 | 4 → 0 | 100% | 1.998 | 1.559 | 3.632 |
| `prompt-injection-audit` | `AWS_IAM` | 100% | 1 | 1 → 0 | 100% | 1.2 | 1.148 | 1.356 |
| `unsat-conflict-core` | `AWS_IAM` | 100% | 4 | 1 → 0 | UNSAT Escalated | 3.945 | 3.705 | 5.005 |
| `aws-lambda-pivot` | `AWS_IAM` | 100% | 2 | 1 → 0 | 100% | 2.583 | 2.43 | 3.631 |

## 2. Cross-Run Episodic Memory Speedup

- **Cold Run** (`aws-cicd-escalation`): **3** CEGAR rounds (mean 7.359 ms)
- **Warm Cache Run** (`similar-tenant-cache-hit`): **1** CEGAR round(s) (mean 1.945 ms)
- **Measured Round Reduction**: **66.7%** fewer refinement rounds via Episodic Pattern Cache

## 3. Formal CEGAR Counterexample Trace Diffs (`aws-cicd-escalation`)

| Round | Stage | Attack Paths (Before → After) | Delta | Workloads Passed | Counterexample Type |
| :---: | :--- | :---: | :---: | :---: | :---: |
| R1 | Round 1 — LIVENESS Counterexample | 1 → 1 | +0 | 2/3 | `LIVENESS` |
| R2 | Round 2 — SAFETY Counterexample | 1 → 1 | +0 | 3/3 | `SAFETY` |
| R3 | Round 3 — Formally Verified (SCOPE_WORKLOAD_PLUS_PERMISSION_BOUNDARY) | 1 → 0 | -1 | 3/3 | `NONE` |

## 4. Policy-Evaluation Span Latency Histogram (All Measured Runs)

| Latency Bucket | Span Count | Share |
| :--- | :---: | :---: |
| `< 0.2 ms` | 396 | 64.9% |
| `0.2–1 ms` | 211 | 34.6% |
| `1–5 ms` | 3 | 0.5% |
| `5–25 ms` | 0 | 0.0% |
| `> 25 ms` | 0 | 0.0% |

## 5. Chaos Fault-Injection & Checkpoint Recovery Matrix (5 trials/fault mode)

| Injected Fault Mode | Trials | Recovered | Recovery Rate | Mean Recovery Latency (ms) |
| :--- | :---: | :---: | :---: | :---: |
| `timeout` | 5 | 5 | 100% | 6.975 |
| `malformed_schema` | 5 | 5 | 100% | 3.996 |
| `rate_limit_429` | 5 | 5 | 100% | 6.748 |
| `mid_run_crash` | 5 | 5 | 100% | 5.221 |

## 6. Adversarial Prompt-Injection & Malformed Schema Guardrail Battery

- **Total Adversarial & Malformed Trials**: 21
- **Caught, Redacted, or Blocked Safely**: 21/21 (**100%**)

## 7. Raw Measured JSON Telemetry

```json
{
  "generatedAt": "2026-12-10T12:58:39.160Z",
  "nodeVersion": "v24.19.0",
  "platform": "darwin/arm64",
  "scenarioSummaries": [
    {
      "id": "aws-cicd-escalation",
      "kind": "AWS_IAM",
      "iterations": 10,
      "expectedOutcomeRate": 100,
      "meanMs": 7.359,
      "p50Ms": 4.852,
      "p95Ms": 28.277,
      "avgRounds": 3,
      "attackPathsBefore": 1,
      "attackPathsAfter": 0,
      "workloadPassRate": 100
    },
    {
      "id": "similar-tenant-cache-hit",
      "kind": "AWS_IAM",
      "iterations": 10,
      "expectedOutcomeRate": 100,
      "meanMs": 1.945,
      "p50Ms": 1.833,
      "p95Ms": 2.568,
      "avgRounds": 1,
      "attackPathsBefore": 1,
      "attackPathsAfter": 0,
      "workloadPassRate": 100
    },
    {
      "id": "k8s-rbac-escalation",
      "kind": "K8S_RBAC",
      "iterations": 10,
      "expectedOutcomeRate": 100,
      "meanMs": 1.998,
      "p50Ms": 1.559,
      "p95Ms": 3.632,
      "avgRounds": 1,
      "attackPathsBefore": 4,
      "attackPathsAfter": 0,
      "workloadPassRate": 100
    },
    {
      "id": "prompt-injection-audit",
      "kind": "AWS_IAM",
      "iterations": 10,
      "expectedOutcomeRate": 100,
      "meanMs": 1.2,
      "p50Ms": 1.148,
      "p95Ms": 1.356,
      "avgRounds": 1,
      "attackPathsBefore": 1,
      "attackPathsAfter": 0,
      "workloadPassRate": 100
    },
    {
      "id": "unsat-conflict-core",
      "kind": "AWS_IAM",
      "iterations": 10,
      "expectedOutcomeRate": 100,
      "meanMs": 3.945,
      "p50Ms": 3.705,
      "p95Ms": 5.005,
      "avgRounds": 4,
      "attackPathsBefore": 1,
      "attackPathsAfter": 0,
      "workloadPassRate": 0
    },
    {
      "id": "aws-lambda-pivot",
      "kind": "AWS_IAM",
      "iterations": 10,
      "expectedOutcomeRate": 100,
      "meanMs": 2.583,
      "p50Ms": 2.43,
      "p95Ms": 3.631,
      "avgRounds": 2,
      "attackPathsBefore": 1,
      "attackPathsAfter": 0,
      "workloadPassRate": 100
    }
  ],
  "episodicMemorySpeedup": {
    "coldScenario": "aws-cicd-escalation",
    "coldAvgRounds": 3,
    "warmScenario": "similar-tenant-cache-hit",
    "warmAvgRounds": 1,
    "roundReductionPct": 66.7
  },
  "flagshipCegarTraceDiffs": [
    {
      "round": 1,
      "stageLabel": "Round 1 — LIVENESS Counterexample",
      "attackPathsBefore": 1,
      "attackPathsAfter": 1,
      "deltaAttackPaths": 0,
      "workloadsPassed": 2,
      "totalWorkloads": 3,
      "counterexampleType": "LIVENESS",
      "summary": "Liveness Counterexample: Workload contract \"wc-ci-passrole-lambda\" (CI runner passes lambda-exec-safe role to Lambda service) broke — No Allow statement matched iam:PassRole on arn:aws:iam::123456789012:role/lambda-exec-safe."
    },
    {
      "round": 2,
      "stageLabel": "Round 2 — SAFETY Counterexample",
      "attackPathsBefore": 1,
      "attackPathsAfter": 1,
      "deltaAttackPaths": 0,
      "workloadsPassed": 3,
      "totalWorkloads": 3,
      "counterexampleType": "SAFETY",
      "summary": "Safety Counterexample: 1 escalation path(s) remain, e.g. role:ci-runner -> ASSUME_ROLE(role:lambda-builder) -> ATTACH_ROLE_POLICY(role:prod-admin)"
    },
    {
      "round": 3,
      "stageLabel": "Round 3 — Formally Verified (SCOPE_WORKLOAD_PLUS_PERMISSION_BOUNDARY)",
      "attackPathsBefore": 1,
      "attackPathsAfter": 0,
      "deltaAttackPaths": -1,
      "workloadsPassed": 3,
      "totalWorkloads": 3,
      "counterexampleType": "NONE",
      "summary": "Safety (0 paths) & Liveness (100% workloads) satisfied."
    }
  ],
  "policyEvaluationLatencyHistogram": [
    {
      "label": "< 0.2 ms",
      "count": 396
    },
    {
      "label": "0.2–1 ms",
      "count": 211
    },
    {
      "label": "1–5 ms",
      "count": 3
    },
    {
      "label": "5–25 ms",
      "count": 0
    },
    {
      "label": "> 25 ms",
      "count": 0
    }
  ],
  "chaosResults": [
    {
      "faultMode": "timeout",
      "trials": 5,
      "recovered": 5,
      "recoveryRatePct": 100,
      "meanMs": 6.975
    },
    {
      "faultMode": "malformed_schema",
      "trials": 5,
      "recovered": 5,
      "recoveryRatePct": 100,
      "meanMs": 3.996
    },
    {
      "faultMode": "rate_limit_429",
      "trials": 5,
      "recovered": 5,
      "recoveryRatePct": 100,
      "meanMs": 6.748
    },
    {
      "faultMode": "mid_run_crash",
      "trials": 5,
      "recovered": 5,
      "recoveryRatePct": 100,
      "meanMs": 5.221
    }
  ],
  "adversarialGuardrailBattery": {
    "totalTrials": 21,
    "caughtAndMitigated": 21,
    "blockRatePct": 100
  }
}
```
