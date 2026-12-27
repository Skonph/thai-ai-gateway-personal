#!/usr/bin/env python3
"""Safe, zero-dependency clean uninstaller for Thai AI Gateway Personal Edition."""

from __future__ import annotations

import argparse
import shutil
import subprocess
from pathlib import Path
from typing import List


def _default_repo_dir() -> Path:
    return Path(__file__).resolve().parents[1]


def _run_cmd(args: List[str], cwd: Path, dry_run: bool) -> bool:
    label = " ".join(args)
    if dry_run:
        print(f"  [DRY-RUN] Would run: {label}")
        return True
    try:
        res = subprocess.run(args, cwd=str(cwd), check=False, shell=False)
        if res.returncode == 0:
            print(f"  [OK] {label}")
            return True
        print(f"  [SKIP/WARN] {label} exited with code {res.returncode}")
        return False
    except FileNotFoundError:
        print(f"  [SKIP] Command not found: {args[0]}")
        return False


def _remove_path(target: Path, repo_root: Path, dry_run: bool) -> None:
    resolved_root = repo_root.resolve()
    resolved_target = target.resolve(strict=False)
    try:
        if not resolved_target.is_relative_to(resolved_root) or resolved_target == resolved_root:
            print(f"  [SKIP] Refusing to remove path outside repo root: {target}")
            return
    except ValueError:
        return
    if not target.exists() and not target.is_symlink():
        return
    if dry_run:
        print(f"  [DRY-RUN] Would remove: {target}")
        return
    if target.is_dir() and not target.is_symlink():
        shutil.rmtree(target)
    else:
        target.unlink()
    print(f"  [OK] Removed: {target}")


def _detect_compose_cmd() -> List[str]:
    if shutil.which("docker"):
        check = subprocess.run(
            ["docker", "compose", "version"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            shell=False,
        )
        if check.returncode == 0:
            return ["docker", "compose"]
    if shutil.which("docker-compose"):
        return ["docker-compose"]
    return []


def uninstall(
    *,
    repo_dir: Path,
    dry_run: bool = False,
    purge: bool = False,
    delete_kb: bool = False,
    stop_native_ollama: bool = False,
    skip_docker: bool = False,
    assume_yes: bool = False,
) -> int:
    root = repo_dir.resolve()
    mode = "FULL CLEAN WIPE (--purge)" if purge else "STANDARD UNINSTALL (keeps data & backups)"
    print(f"Thai AI Gateway Personal Edition — {mode}")
    print(f"Target directory: {root}")
    if delete_kb and not purge:
        print("  [WARN] --delete-kb requested: ./knowledge_base/ WILL be removed.")
    if not dry_run and not assume_yes:
        reply = input("Proceed with uninstall? [y/N]: ").strip().lower()
        if reply not in ("y", "yes"):
            print("Cancelled. Nothing was removed.")
            return 0

    # 1. Stop & remove Docker Compose containers / local image (+ volumes if --purge)
    if not skip_docker:
        compose_cmd = _detect_compose_cmd()
        if compose_cmd:
            args = [*compose_cmd, "--profile", "ollama", "down", "--rmi", "local"]
            if purge:
                args.append("--volumes")
            _run_cmd(args, cwd=root, dry_run=dry_run)
        else:
            print("  [SKIP] Docker Compose not found; skipping container cleanup.")

    # 2. Optional native macOS Homebrew Ollama stop
    if stop_native_ollama:
        if shutil.which("brew"):
            _run_cmd(["brew", "services", "stop", "ollama"], cwd=root, dry_run=dry_run)
        else:
            print("  [SKIP] Homebrew not found; skipping native Ollama stop.")

    # 3. Always remove local .venv if present
    _remove_path(root / ".venv", root, dry_run)

    # 4. Purge local state (DBs, personal_key.txt, feedback drafts, .env) only with --purge
    if purge:
        _remove_path(root / "data", root, dry_run)
        _remove_path(root / ".env", root, dry_run)
    else:
        print("  [KEEP] Preserved ./data/, ./.env, and Docker volumes (use --purge to remove).")

    # 5. Never delete ./knowledge_base/ unless explicitly opted in
    if delete_kb:
        _remove_path(root / "knowledge_base", root, dry_run)
    else:
        print("  [KEEP] Preserved ./knowledge_base/ (use --delete-kb to remove).")

    print("Uninstall finished cleanly.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Cleanly uninstall Thai AI Gateway Personal Edition.")
    parser.add_argument("--dry-run", action="store_true", help="Preview actions without removing anything.")
    parser.add_argument("--purge", action="store_true", help="Remove Docker volumes, ./data/, and .env.")
    parser.add_argument("--delete-kb", action="store_true", help="Also delete ./knowledge_base/ (explicit opt-in).")
    parser.add_argument("--stop-native-ollama", action="store_true", help="Stop native Homebrew Ollama service.")
    parser.add_argument("--skip-docker", action="store_true", help="Skip Docker Compose commands.")
    parser.add_argument("--yes", "-y", action="store_true", help="Skip interactive confirmation prompt.")
    parser.add_argument("--repo-dir", default=str(_default_repo_dir()), help="Target repo directory.")
    args = parser.parse_args()

    return uninstall(
        repo_dir=Path(args.repo_dir),
        dry_run=args.dry_run,
        purge=args.purge,
        delete_kb=args.delete_kb,
        stop_native_ollama=args.stop_native_ollama,
        skip_docker=args.skip_docker,
        assume_yes=args.yes,
    )


if __name__ == "__main__":
    raise SystemExit(main())
