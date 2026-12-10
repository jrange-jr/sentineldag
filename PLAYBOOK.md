# PLAYBOOK.md — Incremental Engineering Lessons (ACE Curator Format)

> **PROTOCOL**: NEVER rewrite, condense, or delete prior entries in this file. ONLY append new, numbered, concrete engineering rules whenever a bug, test failure, chaos recovery insight, or hostile judge audit reveals a weakness.

---

### Lesson #1 — Constitution & Upstream Verification Discipline (Seed)
- **Origin**: Milestone 1 Setup & Adversarial Tournament Analysis.
- **Rule**: Write acceptance tests upstream before implementing core orchestration or evaluators, and never let the Policy Synthesizer share mutable evaluator state with the Formal Verifier; the Verifier must act as an independent formal oracle so CEGAR rounds and UNSAT proofs remain mathematically honest.
