# CLAUDE.md — Thai AI Gateway Personal Edition

When asked to set up or connect this project for the user, follow `AI_INSTALL_PROMPT.md` step by step.
When asked to uninstall or cleanly remove it, follow `AI_UNINSTALL_PROMPT.md` (always preview with `python3 scripts/uninstall.py --dry-run` first and preserve `./knowledge_base/` unless `--delete-kb` is explicitly approved).
Connector guides live in `install-pack/connectors/`. Keep all services bound to `127.0.0.1` and never print or commit secrets from `.env` or `data/personal_key.txt`.
