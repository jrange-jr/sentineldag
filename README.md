# SentinelDAG — Autonomous CEGAR Cloud IAM & Kubernetes RBAC Attack-Path Neutralizer

**SentinelDAG** is an autonomous **Counterexample-Guided Agentic Refinement (CEGAR)** multi-agent platform that discovers multi-hop AWS IAM and Kubernetes RBAC privilege-escalation paths, iteratively synthesizes least-privilege remediations, and formally proves **zero surviving attack paths** alongside **100% legitimate workload continuity** — or isolates the **Minimal Conflict Set (UNSAT Core)** when a workload requirement is mathematically irreconcilable with security invariants.

---

## Why SentinelDAG Is Not a Static Linter or Thin LLM Wrapper

- **Coupled Multi-Round CEGAR Loop**: Naive single-pass policy stripping breaks legitimate workloads. SentinelDAG runs an explicit multi-agent DAG (`InputGuardrail -> Planner -> [AttackGraphWorker || WorkloadContractWorker] -> PolicySynthesizer -> FormalVerifier -> CircuitBreaker / UnsatCoreAnalyzer -> ProofEmitter`) where an independent Formal Verifier tests both **Safety** (0 escalation paths) and **Liveness** (100% workload contracts passing) and feeds structured counterexamples back to drive multi-round refinement.
- **Independent Formal Policy Oracle**: Implements 6-stage AWS IAM evaluation (`Explicit Deny` > `Identity ∩ PermissionBoundary ∩ SCP` > `Resource/Trust Union` > `Implicit Deny`, ARN globbing, and Condition operators `StringEquals`, `StringLike`, `ArnEquals`, `ArnLike`, `Bool`, `Null`, `iam:PassedToService`, `aws:PrincipalTag`) plus Kubernetes RBAC evaluation and BFS multi-hop escalation graph search.
- **Oscillation Detection & Minimal UNSAT Core**: Detects state-hash oscillation or budget exhaustion, trips the Circuit Breaker (`OPEN`), and computes the exact Minimal Conflict Set pinpointing colliding `(workloadContract, escalationRule)` pairs.
- **Persistent Two-Tier Memory**: Persists node-boundary WAL checkpoints (`node:sqlite` / atomic WAL in Node, `IndexedDB` in browser) for mid-run crash resumption, plus an **Episodic Pattern Cache** that cuts convergence on structurally similar tenant policies from **3 rounds down to 1 round (66.7% fewer rounds)**.
- **Executive Governance & Formal Telemetry**: Generates a downloadable **Least-Privilege & Blast-Radius Reduction Report** (`.md`) and live **CEGAR Convergence Telemetry** (per-round counterexample trace diffs and measured span latency histograms).

---

## Dual-Mode Honesty (Zero Fabricated Traces)

1. **Local Deterministic Agent Mode (Default, Zero API Keys Required)**: Runs real graph construction, BFS attack-path search, iterative algebraic CEGAR synthesis, independent formal verification, SHA-256 Proof Certificate generation, and live `performance.now()` telemetry directly in the browser or local Node server.
2. **Live Gemini API Mode (Optional BYOK / Free-Tier)**: Uses Gemini 2.5 Flash strictly as an **Untrusted Semantic Proposer** inside `PolicySynthesizer`. Every proposal must pass JSON Schema validation, Prompt-Injection sanitization, and the Formal Verifier; rejected or failing calls automatically fall back via the Circuit Breaker to the Deterministic Synthesizer.

---

## Quick Start (Clean-Room Verification)

Requires **Node.js >= 22** (`v24.19.0` tested).

```bash
# 1. Install dependencies
npm ci

# 2. Run the full upstream test suite (unit, CEGAR, guardrails, chaos recovery, server API)
npm test

# 3. Run linter, strict TypeScript typechecker, and production build
npm run lint && npm run typecheck && npm run build

# 4. Run reproducible benchmark harness (regenerates BENCHMARK_RESULTS.md)
npm run bench

# 5. Independently verify an exported portable proof certificate offline
npm run verify-proof -- sentineldag-proof-<runId>.json

# 6. Start the production Node + SQLite/WAL server (serves API + built UI on http://127.0.0.1:8787)
npm run start
```

For local Vite hot-reload development:
- Terminal 1: `npm run server`
- Terminal 2: `npm run dev` (opens `http://127.0.0.1:5173` with `/api` proxied to `:8787`).

---

## $0.00 Zero-Sleep Static Deployment (Jan 1–8, 2027 Ready)

Because `src/core/` is 100% isomorphic pure TypeScript ESM with `IndexedDB` persistence fallback (`vite.config.ts` uses `base: './'`), the built `dist/` bundle deploys at **$0.00 cost with zero cold-start sleep, zero login walls, and zero CORS issues**:
- **Vercel Hobby Free**: Pre-configured via `vercel.json` (`npm run build` -> `dist/`).
- **GitHub Pages**: Pre-configured via `.github/workflows/deploy.yml` on push to `main`.

---

## Measured Benchmark Highlights (From `BENCHMARK_RESULTS.md`)

All metrics below are directly measured by `npm run bench` on Node `v24.19.0` (`darwin/arm64`) — see [BENCHMARK_RESULTS.md](./BENCHMARK_RESULTS.md) for raw JSON stdout and full tables:
- **100% Convergence & Outcome Accuracy** across all 6 stress-test scenarios (`aws-cicd-escalation`, `similar-tenant-cache-hit`, `k8s-rbac-escalation`, `prompt-injection-audit`, `unsat-conflict-core`, `aws-lambda-pivot`), reducing multi-hop attack paths to **0** with **100%** workload preservation on every satisfiable bundle.
- **66.7% CEGAR Round Reduction** via Episodic Pattern Cache (`3` rounds cold -> `1` round warm on `similar-tenant-cache-hit`).
- **100% Chaos Fault Recovery** across `timeout`, `malformed_schema`, `rate_limit_429`, and `mid_run_crash` (WAL checkpoint resume).
- **100% Adversarial Guardrail Block/Sanitization Rate** across **21/21** prompt-injection, malformed-schema, depth-limit, and malicious-LLM-proposal trials.

---

## Architecture & Disclosures

- System design, Mermaid DAG diagram, and failure-mode matrix: [ARCHITECTURE.md](./ARCHITECTURE.md)
- Open-source license: [LICENSE](./LICENSE) (MIT)
- Complete third-party library, API, model, and AI tool disclosures: [THIRD_PARTY_DISCLOSURES.md](./THIRD_PARTY_DISCLOSURES.md)
- **AI Coding Tools Disclosed**: Built with **Google Antigravity** (**Gemini 4 Neon** & **Gemini 4 Hydrogen**) and **Claude Opus 5.5** (final hostile audit, regression fixes, and independently re-verifiable portable proof certificates + offline CLI verifier).
