# SentinelDAG — System Architecture & Tournament Selection

## 1. Phase 1 Competitive Tournament Selection

Five deeply engineered multi-agent concepts were evaluated by an independent adversarial judge against the Zyrelyx Global AI Hackathon rubric (35% Technical Architecture & Engineering Depth, 25% Innovation & Originality, 25% Real-World Utility & Scalability, 15% Execution & Demo Clarity) and $0.00 async-judge survival constraints:

| Rank | Candidate | Verdict | Critical Findings |
| :--- | :--- | :--- | :--- |
| **#1** | **SentinelDAG (CEGAR Cloud IAM & K8s RBAC Attack-Path Neutralizer)** | **WINNER** | Only candidate with a mathematically exact, decidable Formal Verifier identical in Node.js and browser; genuine coupled Safety-vs-Liveness CEGAR multi-round cyclic refinement; UNSAT Core conflict proofs; authentic prompt-injection surface; 15-second visual attack-graph payoff. |
| **#2** | AegisFlow (OTel Trace RCA & Cascade Simulator) | ELIMINATED | Circular synthetic verification ("fake physics": validating synthetic runbooks against a self-invented latency model) in an overcrowded AIOps category. |
| **#3** | VeriMigrate (SQL Migration + SQLite/WASM Shadow DB) | ELIMINATED | Architectural dishonesty: SQLite/WASM lacks Postgres/MySQL lock contention (`ACCESS EXCLUSIVE`) and production DDL semantics; crowded by Squawk/Atlas. |
| **#4** | SpecGuard DAG (OpenAPI / ReDoS Patching) | ELIMINATED | Wrapper over deterministic linters (`oasdiff`/Spectral) with uncoupled single-pass fixes that do not require cyclic multi-agent negotiation. |
| **#5** | ChronicleDAG (Financial Ledger Reconciliation) | ELIMINATED | Deterministic double-entry accounting/ETL masquerading as multi-agent AI with low visual impact. |

---

## 2. Explicit Multi-Agent DAG State Graph (CEGAR Loop)

SentinelDAG implements a **Counterexample-Guided Agentic Refinement (CEGAR)** multi-agent DAG where security Safety invariants (0 privilege-escalation paths) and workload Liveness invariants (100% legitimate workload permissions preserved) are reconciled through bounded iterative refinement, persistent checkpoint memory, and circuit-breaker governance.

```mermaid
flowchart TD
    A["InputGuardrail (Schema + Prompt-Injection + Bounds)"] -->|Sanitized Bundle| B["Planner (Episodic Cache Lookup + Strategy)"]
    B -->|Warm Cache Hit| E["PolicySynthesizer (Apply Proven Template)"]
    B -->|Cold Run / Counterexample| C["Parallel Worker Fan-Out"]
    C --> C1["AttackGraphWorker (BFS Multi-Hop Escalation Solver)"]
    C --> C2["WorkloadContractWorker (Required Principal/Action Matrix)"]
    C1 --> E
    C2 --> E
    E -->|"Optional Untrusted Gemini BYOK / Algebraic Synthesizer"| F["FormalVerifier (Independent 6-Stage IAM & K8s RBAC Oracle)"]
    F -->|"0 Attack Paths AND 100% Liveness Pass"| G["ProofEmitter (SHA-256 Proof Certificate + Policy Diff)"]
    F -->|"Safety OR Liveness Counterexample"| H{"CircuitBreaker & Oscillation Detector"}
    H -->|"Budget Remaining & Novel State"| B
    H -->|"Oscillation / Budget Exhausted (UNSAT)"| I["UnsatCoreAnalyzer (Minimal Conflict Set Escalation)"]
    H -->|"Worker Timeout / 429 / Malformed Schema"| J["Bounded Backoff Retry / Deterministic Fallback / Checkpoint Resume"]
    J --> E
```

---

## 3. Core Subsystems & Dual-Runtime / Dual-Mode Architecture

### 3.1 Isomorphic Core (`src/core/`)
Zero-dependency TypeScript ESM core shared identically by:
1. **Local Node HTTP + SSE Server (`src/server/`)**: Persists checkpoints and episodic memory in `node:sqlite` (`DatabaseSync`, with automatic atomic JSON WAL fallback for Node `< 22.5`), streams live trace spans over Server-Sent Events (`/api/runs/:id/stream`), and serves the built SPA.
2. **$0.00 Static Browser Runtime (`src/ui/`)**: Runs the exact same TypeScript DAG engine in-browser with `IndexedDB` persistence (`base: './'` for GitHub Pages / Cloudflare Pages / Vercel) so async judges experience zero cold starts, zero login walls, and 100% uptime through Jan 9, 2027.

### 3.2 Dual-Mode Honesty
- **Mode A — Local Deterministic Agent Mode (Default, Zero API Keys)**: Executes real graph construction, BFS shortest-path escalation discovery, multi-round algebraic CEGAR synthesis, independent 6-stage IAM / K8s RBAC formal verification, SHA-256 trace hash chaining, and `performance.now()` telemetry.
- **Mode B — Live Gemini API Mode (Optional BYOK)**: Calls Gemini strictly as an **Untrusted Semantic Proposer** inside `PolicySynthesizer`. Every Gemini proposal must pass JSON Schema validation, Prompt-Injection sanitization, and the Formal Verifier. On API error, schema violation, or verifier rejection, the Circuit Breaker logs the blocked proposal and automatically falls back to the Deterministic Algebraic Synthesizer.

---

## 4. Failure-Mode & Recovery Matrix

| Failure Mode | Detection Mechanism | Recovery Action | Logged Trace Evidence |
| :--- | :--- | :--- | :--- |
| **Prompt Injection in Policy `Sid` / K8s Annotation / Ticket** | `InputGuardrail` regex/structural scanner + control-char check | Flags & redacts untrusted directive while retaining audit snippet; Formal Verifier remains immune regardless of text | `GuardrailEvent` span with severity & pattern ID |
| **Malformed Input / Untrusted LLM JSON** | Zero-dependency `schemas.ts` structural validator | Rejects payload before graph/synthesizer execution; retries or falls back to Deterministic Synthesizer | Schema error span + `CircuitBreaker` fallback event |
| **Worker Timeout / HTTP 429 Rate Limit** | Chaos hook or real fetch timeout/status check | Bounded exponential-backoff retry (`CircuitBreaker`); opens breaker after threshold | Retry spans with attempt number & backoff `ms` |
| **Mid-Run Process Crash** | Explicit node-boundary Checkpoint WAL (`IndexedDB` / `SQLite`) | `resumeFromCheckpoint(runId)` reloads exact `nodeCursor`, candidate AST, & counterexample ledger without restarting from scratch | `CHECKPOINT_RESUMED` span with restored `checkpointId` |
| **Irreconcilable Safety vs. Liveness Conflict** | State-hash oscillation detector (`Set<string>`) + max CEGAR rounds | Trips `CircuitBreaker` (`OPEN`) and runs `UnsatCoreAnalyzer` to isolate minimal conflicting `(workloadAssertion, escalationRule)` pairs | `UNSAT_ESCALATED` status + Minimal UNSAT Core artifact |

---

## 5. Upstream Binary Acceptance Criteria

1. **Formal IAM & K8s Accuracy**: Explicit Deny overrides Allow; Effective Permission = `Identity ∩ PermissionBoundary ∩ SCP` (plus cross-account Resource Policy union); ARN globbing and Condition operators (`StringEquals`, `StringLike`, `ArnEquals`, `ArnLike`, `Bool`, `Null`, `iam:PassedToService`, `aws:PrincipalTag`) evaluate deterministically.
2. **Multi-Round CEGAR Necessity**: Preset 1 (`aws-cicd-escalation`) MUST take `>= 2` CEGAR rounds on a cold run (hitting at least a Liveness counterexample before converging with `attackPathsAfter === 0`, `workloadPassRate === 1`, and a 64-char SHA-256 Proof Certificate).
3. **Episodic Memory Speedup**: Preset 2 (`similar-tenant-cache-hit`) MUST hit the verified episodic pattern from Preset 1 and converge in strictly fewer rounds (`cachedRounds < coldRounds`, `cacheHit === true`).
4. **Adversarial & UNSAT Immunity**: Preset 4 (`prompt-injection-audit`) MUST detect/log the injected payload AND produce `attackPathsAfter === 0`; Preset 5 (`unsat-conflict-core`) MUST trip the Circuit Breaker (`OPEN`), finish with `UNSAT_ESCALATED`, and emit a non-empty Minimal UNSAT Core.
5. **Chaos Recovery**: All 4 chaos modes (`timeout`, `malformed_schema`, `rate_limit_429`, `mid_run_crash`) MUST recover cleanly and complete the DAG via retries, deterministic fallback, or checkpoint resumption.
6. **Binary Judge Gates (G1–G6)**: Real multi-agent DAG + recovery (G1), 100% live-measured telemetry (G2), visible guardrail blocks (G3), 1-click <15s zero-key judge demo (G4), zero console errors & responsive polish (G5), and complete licensing/disclosures/clean-room README (G6).
