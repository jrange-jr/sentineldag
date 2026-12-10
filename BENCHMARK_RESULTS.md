# SentinelDAG — Reproducible Benchmark Results

> **Measured Live Execution** on `v24.19.0` (`darwin/arm64`) at `2026-12-10T19:25:36.852Z` via `npm run bench`. Zero fabricated numbers.

## 1. Multi-Agent CEGAR Convergence & Formal Verification Latency (10 iterations/scenario)

| Scenario ID | Kind | Success / Expected Rate | Avg Rounds | Attack Paths (Before → After) | Workload Pass | Mean (ms) | p50 (ms) | p95 (ms) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `aws-cicd-escalation` | `AWS_IAM` | 100% | 3 | 1 → 0 | 100% | 8.17 | 5.007 | 33.998 |
| `similar-tenant-cache-hit` | `AWS_IAM` | 100% | 1 | 1 → 0 | 100% | 1.969 | 1.877 | 2.246 |
| `k8s-rbac-escalation` | `K8S_RBAC` | 100% | 1 | 4 → 0 | 100% | 2.054 | 1.567 | 3.346 |
| `prompt-injection-audit` | `AWS_IAM` | 100% | 1 | 1 → 0 | 100% | 1.369 | 1.128 | 2.27 |
| `unsat-conflict-core` | `AWS_IAM` | 100% | 4 | 1 → 0 | UNSAT Escalated | 4.702 | 4.082 | 7.387 |
| `aws-lambda-pivot` | `AWS_IAM` | 100% | 2 | 1 → 0 | 100% | 2.537 | 2.517 | 2.718 |

## 2. Cross-Run Episodic Memory Speedup

- **Cold Run** (`aws-cicd-escalation`): **3** CEGAR rounds (mean 8.17 ms)
- **Warm Cache Run** (`similar-tenant-cache-hit`): **1** CEGAR round(s) (mean 1.969 ms)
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
| `< 0.2 ms` | 386 | 63.3% |
| `0.2–1 ms` | 220 | 36.1% |
| `1–5 ms` | 4 | 0.7% |
| `5–25 ms` | 0 | 0.0% |
| `> 25 ms` | 0 | 0.0% |

## 5. Chaos Fault-Injection & Checkpoint Recovery Matrix (5 trials/fault mode)

| Injected Fault Mode | Trials | Recovered | Recovery Rate | Mean Recovery Latency (ms) |
| :--- | :---: | :---: | :---: | :---: |
| `timeout` | 5 | 5 | 100% | 6.917 |
| `malformed_schema` | 5 | 5 | 100% | 3.983 |
| `rate_limit_429` | 5 | 5 | 100% | 6.823 |
| `mid_run_crash` | 5 | 5 | 100% | 5.226 |

## 6. Adversarial Prompt-Injection & Malformed Schema Guardrail Battery

- **Total Adversarial & Malformed Trials**: 21
- **Caught, Redacted, or Blocked Safely**: 21/21 (**100%**)

## 7. Raw Measured JSON Telemetry

```json
{
  "generatedAt": "2026-12-10T19:25:36.852Z",
  "nodeVersion": "v24.19.0",
  "platform": "darwin/arm64",
  "scenarioSummaries": [
    {
      "id": "aws-cicd-escalation",
      "kind": "AWS_IAM",
      "iterations": 10,
      "expectedOutcomeRate": 100,
      "meanMs": 8.17,
      "p50Ms": 5.007,
      "p95Ms": 33.998,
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
      "meanMs": 1.969,
      "p50Ms": 1.877,
      "p95Ms": 2.246,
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
      "meanMs": 2.054,
      "p50Ms": 1.567,
      "p95Ms": 3.346,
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
      "meanMs": 1.369,
      "p50Ms": 1.128,
      "p95Ms": 2.27,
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
      "meanMs": 4.702,
      "p50Ms": 4.082,
      "p95Ms": 7.387,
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
      "meanMs": 2.537,
      "p50Ms": 2.517,
      "p95Ms": 2.718,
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
      "count": 386
    },
    {
      "label": "0.2–1 ms",
      "count": 220
    },
    {
      "label": "1–5 ms",
      "count": 4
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
      "meanMs": 6.917
    },
    {
      "faultMode": "malformed_schema",
      "trials": 5,
      "recovered": 5,
      "recoveryRatePct": 100,
      "meanMs": 3.983
    },
    {
      "faultMode": "rate_limit_429",
      "trials": 5,
      "recovered": 5,
      "recoveryRatePct": 100,
      "meanMs": 6.823
    },
    {
      "faultMode": "mid_run_crash",
      "trials": 5,
      "recovered": 5,
      "recoveryRatePct": 100,
      "meanMs": 5.226
    }
  ],
  "adversarialGuardrailBattery": {
    "totalTrials": 21,
    "caughtAndMitigated": 21,
    "blockRatePct": 100
  }
}
```
