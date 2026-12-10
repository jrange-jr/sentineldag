# PLAYBOOK.md — Incremental Engineering Lessons (ACE Curator Format)

> **PROTOCOL**: NEVER rewrite, condense, or delete prior entries in this file. ONLY append new, numbered, concrete engineering rules whenever a bug, test failure, chaos recovery insight, or hostile judge audit reveals a weakness.

---

### Lesson #1 — Constitution & Upstream Verification Discipline (Seed)
- **Origin**: Milestone 1 Setup & Adversarial Tournament Analysis.
- **Rule**: Write acceptance tests upstream before implementing core orchestration or evaluators, and never let the Policy Synthesizer share mutable evaluator state with the Formal Verifier; the Verifier must act as an independent formal oracle so CEGAR rounds and UNSAT proofs remain mathematically honest.

### Lesson #2 — Complete Nested Schema Validation & Linear-Time Globbing at the Untrusted Boundary
- **Origin**: Phase 4 Cycle 1 Independent Adversarial Judge Audit (`G3` critique).
- **Rule**: Never validate only top-level array presence on untrusted policy bundles (e.g., `k8s.roles`, `iam.scps`, `workloadContracts`); validate every nested item schema and replace backtracking `new RegExp` glob matchers with linear-time two-pointer glob matching (`O(N*M)`) to guarantee ReDoS immunity and zero downstream `TypeError` crashes.

### Lesson #3 — Untrusted LLM Proposals Must Actually Enter the Verifier Loop & Failure Thresholds Must Trip Open
- **Origin**: Phase 4 Cycle 1 Independent Adversarial Judge Audit (`G1` critique).
- **Rule**: Whenever an optional LLM proposer returns a schema-valid patch, materialize that patch onto the candidate AST so the Formal Verifier genuinely audits it (producing real Safety/Liveness counterexamples on bad proposals); similarly, always wire `CircuitBreaker.recordFailure()` inside retry loops so persistent faults trip `OPEN` cleanly instead of retrying indefinitely.

### Lesson #4 — Stage-1 Explicit Deny Must Span Resource Policies & Governance Reports Must Branch on All Run Statuses
- **Origin**: Phase 4 Cycle 2 Independent Adversarial Judge Audit (`G1`, `G2` critiques).
- **Rule**: Evaluate `Explicit Deny` across *every* policy layer (Identity, Permission Boundary, SCP, Trust, and Resource Policy) unconditionally in Stage 1 before checking any `Allow` statement; and never compute default `100%` blast-radius reduction or "UNSAT Core" narratives when `run.status === 'FAILED'` or `roundSnapshots.length === 0`.

### Lesson #5 — Real-Time SSE Requires Asynchronous Run Dispatch & Curved SVG Routing Prevents Multi-Edge Occlusion
- **Origin**: Phase 4 Cycle 2 Independent Adversarial Judge Audit (`G1`, `G5` critiques).
- **Rule**: Pair `POST /api/runs/start` (`202` `{ runId }`) with an active in-memory span pub/sub consumed over `EventSource` at `GET /api/runs/:id/stream` so spans stream genuinely live during execution; and group parallel graph edges by `(from, to)` pair using quadratic Bezier offsets + middle-column arching so multi-path escalations remain visually legible.

### Lesson #6 — Least-Privilege Intersection Must Not Over-Deny Contracted Actions & AWS Principals Support Object Maps
- **Origin**: Phase 4 Cycle 3 Independent Adversarial Judge Audit (`synthesizer.ts`, `schemas.ts`, `attackGraph.ts`).
- **Rule**: Never put actions explicitly required by verified `workloadContracts` (such as benign `sts:AssumeRole`) into an unconditional boundary `Deny` statement when least-privilege `Allow` scoping already isolates targets; and always parse AWS `Principal` across string, array, and `{ AWS, Service }` object forms while sanitizing *every* text field (`workloadContracts.description`, `bundle.name`, `trustPolicy`, `scps`, `resourcePolicies`).

### Lesson #7 — Browser Storage & Static SPA Rewrite Resilience for Incognito Judges
- **Origin**: Phase 4 Cycle 3 Independent Adversarial Judge Audit (`runtimeBridge.ts`, `indexedDbStore.ts`, `vercel.json`).
- **Rule**: Wrap `IndexedDB` behind a transparent fallback adapter (`ResilientPersistenceStore` -> `InMemoryStore`) so strict Incognito/sandboxed browsers never crash on `SecurityError`, and verify `content-type: application/json` when probing `/api/health` so static SPA fallback rewrites (`200 text/html`) degrade smoothly without JSON parse exceptions.

### Lesson #8 — Arbitrary Raw Policy Ingestion & Flex-Wrapped Pane Headers
- **Origin**: Final Polish & Generalization Patch + Post-Patch Hostile Judge Audit.
- **Rule**: Keep custom policy paste ergonomic by supporting raw AWS IAM JSON `PolicyDocument` and multi-document Kubernetes RBAC YAML directly via a schema-verified zero-dependency adapter (`src/core/rawPolicyParser.ts`, guarding every dynamic rule key), and always wrap `.pane-header` / `.header-actions` with explicit `flex-wrap: wrap` + `gap` so inline status pills (`Thinking...`, `Verified`) never collide with action buttons at any viewport width.
