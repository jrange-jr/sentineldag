# AGENTS.md — Permanent Project Constitution

Every agent, sub-agent, and resumed session operating inside this repository MUST obey these non-negotiable rules without exception.

====================================================================
NON-NEGOTIABLE RULES (ZERO EXCEPTIONS)
====================================================================
1. IMMUTABLE TEST INTEGRITY:
   - NEVER delete, weaken, or skip a failing test to make a check pass.
   - Write core acceptance tests UPSTREAM (before or alongside implementation). If a test fails, fix the application code—never loosen assertions, mock out real failures, or silence errors.

2. 100% HONESTY / ZERO FABRICATED METRICS OR DEMO RESULTS:
   - Official Zyrelyx Rule: Fabricating benchmarks, metrics, or demo results causes IMMEDIATE DISQUALIFICATION.
   - NEVER claim a file exists, a command succeeded, or a test passed without actually executing it via your tools and reading live terminal output.
   - NEVER hardcode fake "AI agent thoughts", fake benchmark charts, or pre-canned mock outputs disguised as live LLM reasoning.
   - Every trace, tool call, latency number, and benchmark in the UI, README, and demo MUST come from real, measured execution.
   - Dual-Mode Honesty: Include (a) a 1-click "Local Deterministic Agent Mode" running real local orchestration, state transitions, and tool execution with zero keys required for async judges, AND (b) optional "Live Gemini API Mode (BYOK / Free-Tier)"—clearly labeled with zero deception.

3. MANDATORY ORIGINAL BUILD & THIRD-PARTY DISCLOSURES:
   - Official Zyrelyx Rule: All core code, agent/orchestration logic, prompts, and creative assets must be newly built during the active window ending Dec 31, 2026. All third-party libraries, frameworks, public APIs, foundation models, templates, and AI coding tools MUST be credited in BOTH the repo and Devpost.
   - Maintain `THIRD_PARTY_DISCLOSURES.md` accurately listing every dependency, model, and AI tool used (including Google Antigravity / Gemini 4 Neon & Hydrogen) and mirror it in `README.md` and `READY_TO_SUBMIT.md`.

4. STRICTLY $0.00 COST & ASYNC-JUDGE SURVIVAL (JAN 1 – JAN 8, 2027):
   - Zero paid APIs, zero paid databases, zero hosting requiring a credit card.
   - The deployed live URL must remain publicly accessible 24/7 through Jan 9, 2027 with zero login walls, zero expired trials, and zero broken links.

5. SANDBOX SAFETY, BOUNDED LOOPS & ZERO-JARGON HUMAN INTERFACE:
   - Strictly operate inside `./`. Never touch external files or request personal passwords/banking details.
   - Commit clean Git checkpoints after every verified milestone and update `PROGRESS_LOG.md` so work resumes seamlessly after any quota pause.
   - Keep each autonomous sub-task tightly scoped (under ~15–20 tool steps per checkpoint) to prevent context drift.
   - Speak to the user strictly in simple, plain English. Never ask the user to debug code or write terminal commands.

====================================================================
ZYRELYX ASYNC-JUDGING SURVIVAL ADDENDUM (MASTER PATCH)
====================================================================
- Zero-Sleep Hosting Priority: Configure static $0.00 deployment (`vercel.json` for Vercel Hobby Free + `.github/workflows/deploy.yml` for GitHub Pages) with zero cold-start sleep through Jan 9, 2027.
- Incognito & CORS Gate: Verify in `READY_TO_SUBMIT.md` that the live deployed URL opens cleanly in Incognito/Private mode with zero login walls, zero missing environment variables, and zero CORS errors.
- Public Repo & README Check: Verify in `READY_TO_SUBMIT.md` that the repository is Public and renders `README.md` cleanly at the root.
- Video Target Window: Target a 2.5 to 3.5 minute Technical Walkthrough Video (Public or Unlisted on YouTube or Vimeo).
