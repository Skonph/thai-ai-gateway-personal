# AGENTS.md — Thai AI Gateway Personal Edition

If the user asks you to install, set up, configure, or connect Thai AI Gateway Personal Edition on their computer:
1. Read `AI_INSTALL_PROMPT.md` first and follow Steps 1–5 in order.
2. Reference connector recipes in `install-pack/connectors/`.
3. Never commit `.env` or `data/`, never expose port `8000`/`3000`/`11434` beyond `127.0.0.1`, and never add sensitive directories (`~/.ssh`, `~/.aws`, `~/.gnupg`) to `ALLOWED_CRAWL_ROOTS`.

If the user asks to **uninstall** or cleanly remove Thai AI Gateway Personal Edition:
1. Read `AI_UNINSTALL_PROMPT.md` and always preview with `python3 scripts/uninstall.py --dry-run` first.
2. Never delete `./knowledge_base/` unless the user explicitly approves `--delete-kb`.

## Dev & Contract-First Guardrails (<= 90 lines)
- **Architecture:** `src/thai_ai_gateway_personal/` (`app.py`, `audit_log.py`, `companion.py`, `policy_transparency.py`, `providers.py`, `finops_optimizer.py`, `rag/`, `static/`), `tests/`, `scripts/`, `config/policy-v1.0.0/`.
- **Invariants:** All Docker Compose host ports bind strictly to `127.0.0.1:`; CSV exports neutralize formula injection via `_csv_safe()`; `policy-v1.0.0` SHA-256 stays verified; start agent edits on a clean branch/worktree; bounded retry loops only.
- **2-Stage PR Workflow:** See [CONTRIBUTING_AI.md](CONTRIBUTING_AI.md) — Stage 1 PR (contract/schema + failing tests, human-reviewed); Stage 2 PR (implementation, gate-reviewed).
- **Verify:**
  ```bash
  PYTHONPATH=src python3 -m unittest discover -s tests -v
  mypy --follow-imports=silent --ignore-missing-imports src/thai_ai_gateway_personal/audit_log.py
  ```
