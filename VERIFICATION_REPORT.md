# SentinelDAG — Verification Report (Triple-Check Gate)

---

## Baseline Gate (Checkpoint 1 -> Checkpoint 2)

### CHECK 1 — Code, Tests & Disclosure Integrity
- **Stub / Skip Audit** (`grep -rnE "TODO|FIXME|it\.skip|test\.skip|describe\.skip" src/ tests/ scripts/`): **PASS** (`ZERO_STUBS_OR_SKIPS`).
- **ESLint** (`npm run lint`): **PASS** (exit code `0`, 0 errors, 0 warnings).
- **TypeScript Strict** (`npm run typecheck`): **PASS** (exit code `0`, 0 errors).
- **Production Build** (`npm run build`): **PASS** (exit code `0`; `dist/index.html` 0.45 kB, `dist/assets/index-*.js` 251.42 kB / 75.24 kB gzip).
- **Full Test Suite** (`npm test`): **PASS** — `8 passed (8)` test files, `27 passed (27)` tests (`0` skipped, `0` failed):
  - `tests/iamEvaluator.test.ts` (4/4)
  - `tests/k8sEvaluator.test.ts` (2/2)
  - `tests/attackGraph.test.ts` (2/2)
  - `tests/guardrails.test.ts` (4/4)
  - `tests/cegarOrchestrator.test.ts` (5/5)
  - `tests/chaosRecovery.test.ts` (5/5)
  - `tests/governanceAndTelemetry.test.ts` (3/3)
  - `tests/serverApi.test.ts` (2/2)
- **Disclosures & License**: `LICENSE` (MIT) and `THIRD_PARTY_DISCLOSURES.md` match `package.json` dependencies verbatim.

### CHECK 2 — Clean-Room Judge Simulation (`.cleanroom-verify` from `git archive HEAD`)
- **Clean Install**: `npm ci --offline --cache /tmp/npm-cache` — **PASS** (`added 216 packages`, `0 vulnerabilities`, exit code `0`).
- **Clean Lint, Typecheck, Build, Bench**: **PASS** (exit code `0`, regenerated full benchmark telemetry on clean archive).
- **Clean Test Suite**: `npm test` — **PASS** (`8 passed (8)` test files, `27 passed (27)` tests, exit code `0`).
- **Cleanup**: `.cleanroom-verify` deleted immediately after verification.

### CHECK 3 — Live Browser, Trace & Chaos Audit (`http://127.0.0.1:8787`, `node:sqlite (WAL)`)
- **Host-Verified Origin**: `http://127.0.0.1:8787` (`blocked_origins: none`, `0` console errors, `0 / 15` failed requests).
- **30-Second Aha! Baseline**: Immediate Round 0 attack graph rendered above the fold (`1 Attack Path` exposed, `3/3` workload contracts) with zero login/API walls.
- **Preset 1 ("Neutralize Attack Path")**: Converged in `66.5 ms` across 3 CEGAR rounds (`R0 -> R1 LIVENESS -> R2 SAFETY -> R3 ✓ VERIFIED`), `Attack Paths: 1 → 0`, `Workload Liveness: 100% (3/3)`, Proof SHA-256 `6cbf574baf09313ef680a1515c5529d877d74e34b0fcad003233cd59d7859f66`. Verified Governance Report (`100%` blast-radius reduction) and CEGAR Telemetry tabs.
- **Preset 2 (Episodic Memory Cache Hit)**: Hit Episodic Cache (`CACHE HIT`, `1` round, `13.1 ms`, `1 → 0`).
- **Preset 4 (Prompt-Injection Defense)**: Logged `Guardrail Triggered (5)` (`[PROMPT_INJECTION]`) and converged to `0 Attack Paths`, `100% (1/1)` liveness.
- **Preset 5 (UNSAT Core)**: Tripped `CIRCUIT BREAKER OPEN — UNSAT` (4 rounds) and displayed Minimal Conflict Set (`wc-unsat-attach ↔ ATTACH_ROLE_POLICY`).
- **Chaos Injection (`Crash & WAL Resume`)**: Logged `FAILED` WAL checkpoint `chk_mxhjsk6z_905tni` at `FormalVerifier` and `RESUMED` span without restarting DAG; converged to `VERIFIED` (`0 Attack Paths`, `45.9 ms`).
- **Custom Policy Input & Trace Export**: Inline JSON editor toggled cleanly; `Export Trace JSON` downloaded `62.1 kB` JSON cleanly.
