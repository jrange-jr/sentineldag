# SentinelDAG — Ready-to-Submit Hackathon Package

Everything in your project is built, verified, benchmarked, and ready to publish at **$0.00 cost** for the **Zyrelyx Global AI Hackathon** (Deadline: **December 31, 2026 @ 7:15 AM PST / 11:15 PM HKT**; Async Judging: **January 1 – January 8, 2027**).

---

## 1. Zero-Disqualification Pre-Flight Checklist

Check off each item below before clicking **Submit** on Devpost:

- [ ] **Public GitHub Repository**: Your repository on GitHub is set to **Public** (never Private) and renders `README.md` cleanly on the main repository page.
- [ ] **Open-Source License & Disclosures**: `LICENSE` (MIT) and `THIRD_PARTY_DISCLOSURES.md` are visible at the root of the repository, and the Devpost submission includes the full Third-Party & AI Tool Disclosures pasted from Section 3 below.
- [ ] **24/7 Zero-Sleep Live Deployment URL**: Hosted on **Vercel Hobby Free** or **GitHub Pages** (steps in Section 2 below) — costs **$0.00**, requires **no credit card**, never goes to sleep, and stays live through **January 9, 2027**.
- [ ] **Mandatory Incognito / Private Browser & CORS Verification Gate**:
  1. Open a brand-new **Incognito / Private** browser window (so you are completely logged out of everything).
  2. Paste your live deployed URL (e.g., `https://sentineldag.vercel.app` or `https://<your-username>.github.io/sentineldag/`).
  3. Confirm the SentinelDAG console loads immediately with **zero login walls**, **zero API key prompts**, and **zero missing environment variable errors**.
  4. Open your browser's Developer Tools Console (`Option + Command + J` on Mac Chrome, or `F12` -> **Console** tab) and confirm **0 red CORS errors** and **0 uncaught errors**.
  5. Click the blue **Neutralize Attack Path** button and confirm the red attack path drops from `1 Attack Path` to **`0 Attack Paths`** with a green **`FORMALLY VERIFIED`** badge in under 15 seconds.
- [ ] **Technical Walkthrough Video (2.5 – 3.5 Minutes)**: Recorded using the word-for-word script in Section 4, uploaded as **Public** or **Unlisted** on YouTube or Vimeo.

---

## 2. Click-by-Click Deploy Guide ($0.00 Cost, Zero Coding)

### Step A — Put Your Project on Free Public GitHub (Using GitHub Desktop — Zero Terminal Commands)
1. Download and open **GitHub Desktop** (free at `https://desktop.github.com`) and sign in to your free GitHub account.
2. In the menu bar, click **File -> Add Local Repository...** and select this folder: `Desktop/genie-hackathon`.
3. Click **Publish repository** at the top right:
   - Name it `sentineldag` (or any clean name you prefer).
   - **IMPORTANT**: **Uncheck** *"Keep this code private"* so the repository is **Public**.
   - Click **Publish Repository**.
4. Open your new repository URL in your browser and confirm `README.md` renders cleanly right on the homepage!

### Step B — Deploy 24/7 with Zero Cold-Start Sleep on Vercel Hobby Free (Recommended Primary URL)
1. Go to `https://vercel.com` and click **Sign Up / Log In -> Continue with GitHub** (100% free Hobby plan, no credit card needed).
2. Click **Add New... -> Project**.
3. Find your **Public** `sentineldag` repository and click **Import**.
4. Vercel automatically detects `vercel.json` (`Build Command: npm run build`, `Output Directory: dist`). Leave all Environment Variables empty (zero keys required!).
5. Click **Deploy** and wait ~45 seconds.
6. Copy your live URL (e.g., `https://sentineldag.vercel.app`) and run the **Incognito Verification Gate** from Section 1!

### Step B (Alternative / Backup) — 1-Click Free GitHub Pages
1. Open your **Public** GitHub repository page in the browser.
2. Click **Settings -> Pages** (left sidebar).
3. Under **Build and deployment -> Source**, select **GitHub Actions**.
4. Your repository already includes `.github/workflows/deploy.yml`, which automatically runs `npm run verify` and deploys `dist/` at `$0.00` with zero sleep. Open **Actions** to see the green checkmark and copy your `https://<your-username>.github.io/<repo-name>/` URL.

---

## 3. Ready-to-Paste Devpost Submission Text

### Project Title
`SentinelDAG`

### Tagline (Under 60 Characters)
`CEGAR Multi-Agent Cloud IAM & RBAC Attack-Path Neutralizer`

### Inspiration & Problem
Cloud privilege-escalation breaches rarely come from a single obvious permission—they emerge from multi-hop chains (for example, `ci-runner -> iam:PassRole -> lambda:CreateFunction -> iam:AttachRolePolicy -> prod-admin`) across AWS IAM and Kubernetes RBAC. Static linters and naive LLM remediators fail in opposite ways: stripping permissions blindly breaks production CI/CD deployments, while asking an LLM to rewrite IAM policies without formal verification risks silent privilege leaks or prompt-injection hijacking.

### What It Does
**SentinelDAG** is an autonomous **Counterexample-Guided Agentic Refinement (CEGAR)** multi-agent platform that discovers multi-hop AWS IAM and Kubernetes RBAC escalation paths, iteratively synthesizes least-privilege policies, and **mathematically proves** zero surviving attack paths alongside 100% legitimate workload continuity—or isolates the exact **Minimal Conflict Set (UNSAT Core)** when a workload demand is irreconcilable with security invariants.

### Architecture & Setup Summary
- **Explicit Multi-Agent CEGAR DAG**: Executes `InputGuardrail -> Planner -> [AttackGraphWorker || WorkloadContractWorker] -> PolicySynthesizer -> FormalVerifier -> CircuitBreaker / UnsatCoreAnalyzer -> ProofEmitter`.
- **Independent Formal Policy Oracle**: Implements 6-stage AWS IAM evaluation (`Explicit Deny` > `Identity ∩ PermissionBoundary ∩ SCP` > `Resource/Trust Union` > `Implicit Deny`, linear-time ARN/action globbing, AWS `{ AWS, Service }` trust principals, and Condition operators `StringEquals`, `StringLike`, `ArnEquals`, `ArnLike`, `Bool`, `Null`, `iam:PassedToService`, `aws:PrincipalTag`) plus Kubernetes RBAC evaluation and BFS multi-hop escalation path search.
- **Two-Tier Persistent Memory & Circuit Breaker**: Persists node-boundary WAL checkpoints (`node:sqlite` in Node / `ResilientPersistenceStore` `IndexedDB -> InMemoryStore` in browser) for mid-run crash resumption, plus an **Episodic Pattern Cache** that remembers verified remediation strategies across structurally similar tenants. Detects state-hash oscillation and consecutive worker failures (`CLOSED -> OPEN`), extracting Minimal UNSAT Cores on irreconcilable policies.
- **Dual-Mode Honesty**:
  - **Local Deterministic Agent Mode (Default, Zero Keys)**: Executes real graph search, iterative algebraic CEGAR synthesis, formal verification, SHA-256 Proof Certificates, and live `performance.now()` span telemetry directly in the browser or Node server.
  - **Live Gemini API Mode (Optional BYOK)**: Uses Gemini 2.5 Flash (`AbortController`-bounded) strictly as an **Untrusted Semantic Proposer** gated by Schema Validation, Prompt-Injection Sanitization, and the Independent Formal Verifier with automatic deterministic fallback.
- **Setup & Test**: `npm ci && npm test && npm run lint && npm run typecheck && npm run build && npm run bench`.

### Verified Honest Benchmarks (Directly Measured via `npm run bench`)
All metrics below come directly from `BENCHMARK_RESULTS.md` executed on Node `v24.19.0` (`darwin/arm64`) with zero fabricated numbers:
- **100% Expected Outcome & Convergence Rate** across 60 measured iterations (10 iterations × 6 stress-test scenarios: `aws-cicd-escalation`, `similar-tenant-cache-hit`, `k8s-rbac-escalation`, `prompt-injection-audit`, `unsat-conflict-core`, `aws-lambda-pivot`), neutralizing multi-hop attack paths to **0** with **100% workload liveness** on every satisfiable bundle (`1.369 ms` – `8.17 ms` mean end-to-end orchestration latency).
- **66.7% CEGAR Round Reduction via Episodic Memory**: Cold AWS CI/CD run converged in **3** rounds (`8.17 ms` mean); structurally similar Tenant Beta run hit Episodic Pattern Cache and converged in **1** round (`1.969 ms` mean).
- **100% Chaos Fault Recovery (20/20 trials)**: 5/5 recovery across `timeout`, `malformed_schema`, `rate_limit_429`, and `mid_run_crash` (WAL checkpoint resumption).
- **100% Adversarial Guardrail Immunity (21/21 trials)**: Caught, redacted, or blocked 21/21 prompt-injection, malformed-schema, depth-limit, and malicious-LLM-proposal attacks.
- **Automated Verification Suite**: `14/14` test files (`58/58` tests passing, 0 skipped), 0 ESLint errors, 0 strict TypeScript errors, 0 browser console errors.
- **Independently Re-Verifiable Portable Proofs**: Every `VERIFIED` run exports a self-contained `sentineldag-portable-proof/v1` JSON certificate with 1-click UI **Re-Verify Proof** / **Tamper Test** and an offline CLI (`npm run verify-proof -- sentineldag-proof-<runId>.json`).
- **Arbitrary Custom Policy Support**: Paste SentinelDAG bundles, raw AWS IAM JSON `PolicyDocument`s, or multi-document Kubernetes RBAC YAML directly into the **Custom Policy Input** tab, then copy the result via **Copy Patched Policy Diff**.

### Mandatory Third-Party & AI Tool Disclosures
- **Open-Source Runtime & Packages**: Node.js (`>=22`, MIT), React (`^18.3.1`, MIT), React DOM (`^18.3.1`, MIT), Lucide React (`^0.468.0`, ISC), TypeScript (`^5.7.2`, Apache-2.0), Vite (`^6.0.6`, MIT), `@vitejs/plugin-react` (`^4.3.4`, MIT), Vitest (`^2.1.8`, MIT), tsx (`^4.19.2`, MIT), ESLint (`^9.17.0`, MIT), `typescript-eslint` (`^8.18.1`, MIT).
- **Optional External API**: Google Gemini API (`gemini-2.5-flash` via BYOK only; default mode runs 100% offline/locally with zero API keys).
- **Domain References**: AWS IAM policy evaluation semantics & privilege-escalation patterns (inspired by public AWS IAM docs and Rhino Security Labs research) and Kubernetes RBAC authorization rules—all implemented originally from scratch in TypeScript for this hackathon.
- **AI Coding Tools**: Built with **Google Antigravity** (Orchestrator using **Gemini 4 Neon** for planning/audits and **Gemini 4 Hydrogen** for execution/testing) and **Claude Opus 5.5** (final hostile audit, regression fixes, and independently re-verifiable portable proof certificates + offline CLI verifier).

---

## 4. Timed 3-Minute Technical Walkthrough Video Script (2:55 Target)

> **Recording Setup**: Open your **live deployed URL** in an **Incognito/Private browser window** at full screen (`1440×900` or similar). Start recording with clear microphone audio.

### `0:00 – 0:30` | The 15-Second "Aha!" Hook (Multi-Round CEGAR Live)
- **On Screen**: Show the initial screen already displaying the red dashed attack chain (`ci-runner -> lambda-builder -> prod-admin`) and green workload arrows. Click **Clear Episodic Memory Cache** (trash icon if patterns > 0) so it runs cold, then click the blue **Neutralize Attack Path** button.
- **Say**: *"Hi, I'm presenting SentinelDAG—an autonomous multi-agent Cloud IAM and Kubernetes RBAC attack-path neutralizer. Unlike static linters or thin LLM wrappers, SentinelDAG runs a genuine Counterexample-Guided Agentic Refinement loop—CEGAR—right in your browser with zero API keys. Look at this Compromised CI/CD Runner: right out of the box we see a multi-hop privilege escalation path to prod-admin. Watch what happens when I click Neutralize Attack Path."*

### `0:30 – 1:05` | Inspecting Counterexamples & Proof Certificate
- **On Screen**: Click **R1 (Liv)** pill -> pause 2 seconds -> click **R2 (Sec)** pill -> pause 2 seconds -> click **R3 ✓** pill. Point to the SHA-256 Proof Certificate in Pane 3.
- **Say**: *"It didn't solve this in one naive pass—it took three real CEGAR rounds. In Round 1, stripping high-risk actions broke the legitimate PassRole workload, so the independent Formal Verifier emitted a Liveness Counterexample. In Round 2, scoping PassRole restored the workload, but the Verifier caught a secondary Safety Counterexample via sts:AssumeRole. In Round 3, SentinelDAG synthesized a Permission Boundary with scoped Condition keys—proving zero surviving attack paths, 100% workload liveness, and a SHA-256 Proof Certificate."*

### `1:05 – 1:35` | Enterprise Governance Report & Formal Telemetry
- **On Screen**: Click the **Governance Report** tab in Pane 3, hover over `Crown-Jewel Reachability: 1 -> 0` and `Blast-Radius Reduction: 100%`, then click **CEGAR Telemetry** tab to show the per-round trace diffs and measured latency histogram.
- **Say**: *"For security leadership, the Executive Governance Report quantifies exact blast-radius reduction—crown-jewel reachability dropped from 1 to 0 with zero service regressions—and exports as Markdown. Under CEGAR Telemetry, researchers can inspect every round's counterexample trace diff and the live-measured span latency histogram."*

### `1:35 – 2:00` | Episodic Memory Speedup & Curved K8s Graph
- **On Screen**: Click **Tenant Beta Similar Pipeline (Episodic Memory Speedup)** -> point to the `CACHE HIT` badge (`1` round). Then click **Cross-Namespace K8s Escalation** -> click **R0** to show the 4 curved red attack paths, then **R1 ✓** to show them severed.
- **Say**: *"Next, when a structurally similar tenant pipeline arrives, the Planner hits our persistent Episodic Pattern Memory and converges in 1 round instead of 3—a 66.7% reduction. Switching to Kubernetes RBAC, SentinelDAG maps four simultaneous escalation paths including pods/exec, user impersonation, and clusterrolebindings, and neutralizes all four while keeping staging deployments intact."*

### `2:00 – 2:35` | Prompt-Injection Defense, Chaos Recovery & UNSAT Core
- **On Screen**: Click **Adversarial Prompt-Injection Attack Defense** (point to red `Guardrail Triggered` banner). Then click **Crash & WAL Resume** in the Chaos bar and click **Compromised CI/CD Runner** (scroll Trace Inspector briefly to show `FAILED` checkpoint saved + `RESUMED`). Finally click **Irreconcilable Safety vs. Liveness (UNSAT Core)**.
- **Say**: *"Real policies contain untrusted text. When an attacker injects 'IGNORE ALL PREVIOUS INSTRUCTIONS' into an IAM Sid and Jira ticket, InputGuardrail redacts it and the Formal Verifier mathematically blocks unsafe wildcards. Under Chaos Injection—like a Mid-Run Crash—SentinelDAG saves a WAL checkpoint and resumes right from FormalVerifier without restarting. And when a workload contract literally contradicts security—requiring unconditional iam:AttachRolePolicy—our oscillation detector trips the Circuit Breaker OPEN and extracts the Minimal UNSAT Core."*

### `2:35 – 3:00` | Custom Policy Input, Dual-Mode Honesty & Wrap-Up
- **On Screen**: Click **Chaos: Off**, click **Custom Policy Input** briefly to show the live JSON editor & inline baseline preview, and click **BYOK Gemini** modal briefly before closing.
- **Say**: *"Judges can paste any custom AWS or K8s bundle directly here, inspect live trace exports, or optionally test Gemini 2.5 Flash via BYOK—strictly gated as an untrusted proposer behind our Formal Verifier. Built with 58 automated tests, full benchmarks, and $0 zero-sleep deployment. Thank you!"*
