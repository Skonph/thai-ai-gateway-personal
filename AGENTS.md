# AGENTS.md — Thai AI Gateway Personal Edition

If the user asks you to install, set up, configure, or connect Thai AI Gateway Personal Edition on their computer:
1. Read `AI_INSTALL_PROMPT.md` first and follow Steps 1–5 in order.
2. Reference connector recipes in `install-pack/connectors/`.
3. Never commit `.env` or `data/`, never expose port `8000`/`3000`/`11434` beyond `127.0.0.1`, and never add sensitive directories (`~/.ssh`, `~/.aws`, `~/.gnupg`) to `ALLOWED_CRAWL_ROOTS`.

If the user asks to **uninstall** or cleanly remove Thai AI Gateway Personal Edition:
1. Read `AI_UNINSTALL_PROMPT.md` and always preview with `python3 scripts/uninstall.py --dry-run` first.
2. Never delete `./knowledge_base/` unless the user explicitly approves `--delete-kb`.
