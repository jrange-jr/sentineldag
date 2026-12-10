# Third-Party Libraries, APIs, Models & AI Tool Disclosures

In accordance with the Zyrelyx Global AI Hackathon rules, all third-party libraries, frameworks, public APIs, foundation models, and AI coding tools used in building **SentinelDAG** are disclosed accurately below.

## 1. Runtime & Third-Party Libraries (All Free / Open-Source)
*(Exact pinned/installed versions verified against `package.json`)*

- **Node.js** (`>= 22.x` / tested on `v24.19.0`, MIT): Local runtime, built-in `node:http`, `node:crypto`, and `node:sqlite` (`DatabaseSync` with automatic JSON WAL fallback).
- **React** (`react`, `react-dom`, MIT): Declarative UI rendering.
- **Lucide React** (`lucide-react`, ISC): Vector UI icons.
- **TypeScript** (`typescript`, Apache-2.0): Static type checking (`strict: true`).
- **Vite** & **@vitejs/plugin-react** (MIT): Frontend bundler and dev server (`base: './'` for zero-cost static hosting).
- **Vitest** (MIT): Upstream unit, integration, guardrail, and chaos-recovery test runner.
- **tsx** (MIT): TypeScript execution for local Node server and reproducible benchmark runner.
- **ESLint** (`eslint`, `@eslint/js`, `typescript-eslint`, `eslint-plugin-react-hooks`, MIT): Code quality and React hooks linting.

## 2. Public APIs & Foundation Models
- **Google Gemini API (Optional BYOK / Free-Tier)**: Optional live semantic proposer (`gemini-2.5-flash` via `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent`) used only when a user explicitly supplies their own Gemini API key in "Live Gemini API Mode (BYOK)". Default execution runs 100% locally in "Local Deterministic Agent Mode" with zero external API calls.

## 3. Domain Knowledge References (Newly Implemented in Original TypeScript)
- **AWS IAM Evaluation Logic & Privilege Escalation Taxonomy**: Evaluation semantics (Explicit Deny > Permission Boundary / SCP Intersection > Allow > Implicit Deny) and multi-hop escalation edge taxonomy inspired by publicly documented AWS IAM policy evaluation specifications and public cloud security research (e.g., Rhino Security Labs IAM privilege escalation patterns). All evaluator, graph solver, synthesizer, and verifier code in `src/core/` was written originally from scratch for this hackathon.
- **Kubernetes RBAC Evaluation Model**: Standard Kubernetes `Role`, `ClusterRole`, `RoleBinding`, and `ClusterRoleBinding` authorization semantics implemented originally in `src/core/k8sEvaluator.ts`.

## 4. AI Coding & Orchestration Tools Used During Development
- **Google Antigravity** (Orchestrator with **Gemini 4 Neon** for architectural planning/audits and **Gemini 4 Hydrogen** for execution/testing): Used to scaffold, implement, test, benchmark, and audit SentinelDAG within the active hackathon build window.
