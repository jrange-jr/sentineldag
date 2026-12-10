# Third-Party Libraries, APIs, Models & AI Tool Disclosures

In accordance with the Zyrelyx Global AI Hackathon rules, all third-party libraries, frameworks, public APIs, foundation models, and AI coding tools used in building **SentinelDAG** are disclosed accurately below.

## 1. Runtime & Third-Party Libraries (All Free / Open-Source)
Exact dependencies declared in `package.json`:

- **Node.js** (`>= 22.x`, verified on `v24.19.0`, MIT): Local runtime, built-in `node:http`, `node:crypto`, and `node:sqlite` (`DatabaseSync` with automatic atomic JSON WAL fallback).
- **React** (`react@^18.3.1`, `react-dom@^18.3.1`, MIT): Declarative UI rendering.
- **Lucide React** (`lucide-react@^0.468.0`, ISC): Vector UI icons.
- **TypeScript** (`typescript@^5.7.2`, Apache-2.0): Static type checking (`strict: true`).
- **Vite** (`vite@^6.0.6`) & **@vitejs/plugin-react** (`^4.3.4`, MIT): Frontend bundler and dev server (`base: './'` for $0 static hosting).
- **Vitest** (`vitest@^2.1.8`, MIT): Upstream unit, integration, guardrail, and chaos-recovery test runner.
- **tsx** (`tsx@^4.19.2`, MIT): TypeScript execution for local Node server and reproducible benchmark harness.
- **ESLint** (`eslint@^9.17.0`, `@eslint/js@^9.17.0`, `typescript-eslint@^8.18.1`, `eslint-plugin-react-hooks@^5.1.0`, MIT): Static lint & React hooks verification.

## 2. Public APIs & Foundation Models
- **Google Gemini API (Optional BYOK / Free-Tier)**: Optional live semantic proposer (`gemini-2.5-flash` via `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent`) invoked ONLY when a user explicitly chooses **Live Gemini API Mode (BYOK)** and supplies their own API key. Default execution runs 100% locally in **Local Deterministic Agent Mode** with zero external API calls.

## 3. Domain Knowledge References (Originally Implemented in TypeScript)
- **AWS IAM Evaluation Logic & Privilege Escalation Patterns**: 6-stage policy evaluation semantics (Explicit Deny > Identity ∩ Permission Boundary ∩ SCP > Resource Trust > Implicit Deny) and multi-hop privilege escalation taxonomy inspired by publicly documented AWS IAM policy evaluation specifications and public cloud security research (e.g., Rhino Security Labs IAM privilege escalation catalog). All evaluator, graph solver, synthesizer, verifier, circuit-breaker, and orchestrator code in `src/core/` was written originally from scratch for this hackathon.
- **Kubernetes RBAC Authorization Model**: Standard Kubernetes `Role`, `ClusterRole`, `RoleBinding`, and `ClusterRoleBinding` evaluation semantics implemented originally in `src/core/k8sEvaluator.ts`.

## 4. AI Coding & Orchestration Tools Used During Development
- **Google Antigravity** (Orchestrator with **Gemini 4 Neon** for architectural planning/audits and **Gemini 4 Hydrogen** for execution/testing): Used to design, implement, test, benchmark, and audit SentinelDAG within the active hackathon build window.
- **Claude Opus 5.5**: Used for the final hostile audit, mobile/static-host/clipboard regression fixes (`tests/claudeAuditRegression.test.ts`), and the independently re-verifiable portable proof certificates & offline CLI verifier (`src/core/proofVerifier.ts`, `scripts/verifyProof.ts`, `tests/claudeEvolutionProof.test.ts`).
