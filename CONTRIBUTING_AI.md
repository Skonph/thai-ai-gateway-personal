# AI-Assisted Engineering & 2-Stage PR Guide (`CONTRIBUTING_AI.md`)

This repository uses a **contract-first, gate-verified** workflow for human and AI contributors:

1. **Stage 1 PR — Contract & Spec *(Human-Reviewed, Small)*:** Define route/schema contracts, security invariants, and failing unit/property tests before implementing logic.
2. **Stage 2 PR — Implementation *(Gate-Reviewed)*:** Implement behind those contracts on a **clean branch/worktree** with bounded retry loops. If an AI-generated branch turns tangled, discard and refine the spec instead of hand-patching slop.
3. **Executable Rules Over Prose:** Keep [`AGENTS.md`](AGENTS.md) short (`<= 120` lines, enforced by `tests/test_contract_invariants.py`). Convert recurring audit findings (`SAR-*`) into fuzz or invariant tests.
4. **Hard Boundaries:** Keep ports bound to `127.0.0.1`, never commit `.env`/`data/`/personal `knowledge_base/` files, and preserve `policy-v1.0.0` SHA-256 verification.
