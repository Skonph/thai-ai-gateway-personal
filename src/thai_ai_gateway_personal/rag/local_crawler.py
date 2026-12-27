"""Governed Local Path Crawler for Thai AI Gateway Personal Edition.

Safety invariants:
  - Resolves symlinks strictly (`Path.resolve(strict=True)`) and verifies `is_relative_to`
    against user-approved `allowed_roots`.
  - Explicitly excludes `data_dir` (SQLite DBs, `personal_key.txt`, feedback drafts).
  - Hard-blocks sensitive credential/key directories and files regardless of allowlist.
  - Checks file size and stream-reads at most `MAX_FILE_CHARS` characters to prevent OOM.
  - Runs every extracted file through `pipeline.prepare_ingestion_chunks()` with PDPA masking
    and `policy-v1.0.0` + prompt-injection screening before storing any chunk.
"""

from __future__ import annotations

import hashlib
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List, Sequence

from .kb_store import LocalKBStore

MAX_FILE_CHARS = 200_000
MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MB safety cap before opening
MAX_FILES_PER_CRAWL = 200
SUPPORTED_EXTENSIONS = {".md", ".txt", ".csv", ".json", ".html", ".htm", ".pdf"}

BLOCKED_PATH_PARTS = {
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".git",
    ".docker",
    "keychain",
    "keychains",
}
BLOCKED_FILENAMES = {
    ".env",
    ".netrc",
    ".npmrc",
    ".pypirc",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "credentials",
    "authorized_keys",
    "personal_key.txt",
    "gateway.db",
    "personal_kb.db",
}
BLOCKED_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".keystore", ".db", ".sqlite", ".sqlite3", ".db-wal", ".db-shm"}


class _PlainTextHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._skip = 0
        self._parts: List[str] = []

    def handle_starttag(self, tag: str, attrs: Any) -> None:
        if tag.lower() in ("script", "style", "noscript"):
            self._skip += 1

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in ("script", "style", "noscript") and self._skip > 0:
            self._skip -= 1

    def handle_data(self, data: str) -> None:
        if self._skip == 0:
            txt = data.strip()
            if txt:
                self._parts.append(txt)

    def get_text(self) -> str:
        return "\n".join(self._parts)


def _is_sensitive_path(path: Path) -> bool:
    parts_low = [p.lower() for p in path.parts]
    for low in parts_low:
        if low in BLOCKED_PATH_PARTS:
            return True
    name_low = path.name.lower()
    if name_low in BLOCKED_FILENAMES or name_low.startswith(".env."):
        return True
    if name_low == "config.json" and any(p in (".docker", ".kube") for p in parts_low):
        return True
    if path.suffix.lower() in BLOCKED_SUFFIXES:
        return True
    if "credential" in name_low and path.suffix.lower() in (".json", ".ini", ".txt", ""):
        return True
    return False


def _extract_file_text(path: Path) -> str:
    size_bytes = path.stat().st_size
    if size_bytes > MAX_FILE_BYTES:
        raise ValueError(f"File exceeds {MAX_FILE_BYTES // (1024 * 1024)} MB safety limit: {path.name}")

    ext = path.suffix.lower()
    if ext == ".pdf":
        try:
            from pypdf import PdfReader  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "PDF support requires optional dependency 'pypdf'. Install with: pip install 'thai-ai-gateway-personal[pdf]'"
            ) from exc
        reader = PdfReader(str(path))
        chunks: List[str] = []
        total = 0
        for page in reader.pages:
            piece = page.extract_text() or ""
            chunks.append(piece)
            total += len(piece)
            if total >= MAX_FILE_CHARS:
                break
        return "\n\n".join(chunks)[:MAX_FILE_CHARS]

    with path.open("r", encoding="utf-8", errors="replace") as fh:
        raw = fh.read(MAX_FILE_CHARS)
    if ext in (".html", ".htm"):
        parser = _PlainTextHTMLParser()
        parser.feed(raw)
        return parser.get_text()[:MAX_FILE_CHARS]
    return raw[:MAX_FILE_CHARS]


class LocalPathCrawler:
    """Safely crawls local files or directories inside approved roots into LocalKBStore."""

    def __init__(
        self,
        kb_store: LocalKBStore,
        pipeline: Any,
        allowed_roots: Sequence[Path],
        excluded_roots: Sequence[Path] = (),
    ) -> None:
        self.kb_store = kb_store
        self.pipeline = pipeline
        self.allowed_roots: List[Path] = [Path(r).expanduser().resolve() for r in allowed_roots]
        self.excluded_roots: List[Path] = [Path(r).expanduser().resolve() for r in excluded_roots]

    def _is_excluded(self, path: Path) -> bool:
        for ex in self.excluded_roots:
            try:
                if path.is_relative_to(ex):
                    return True
            except ValueError:
                continue
        return False

    def validate_path(self, target_path: str | Path) -> Path:
        raw_str = str(target_path or "").strip()
        if not raw_str:
            raise ValueError("Path cannot be empty")
        candidate = Path(raw_str).expanduser()
        resolved = candidate.resolve(strict=False)
        if _is_sensitive_path(candidate) or _is_sensitive_path(resolved):
            raise PermissionError(f"Blocked sensitive path: {candidate.name}")
        if self._is_excluded(resolved):
            raise PermissionError(f"Blocked excluded internal gateway directory: {candidate.name}")
        allowed = False
        for root in self.allowed_roots:
            try:
                if resolved.is_relative_to(root):
                    allowed = True
                    break
            except ValueError:
                continue
        if not allowed:
            raise PermissionError(
                "Path is outside ALLOWED_CRAWL_ROOTS. Add the folder to ALLOWED_CRAWL_ROOTS in .env to allow indexing."
            )
        if not resolved.exists():
            raise FileNotFoundError(f"Path does not exist: {raw_str}")
        strict_resolved = resolved.resolve(strict=True)
        if _is_sensitive_path(strict_resolved) or self._is_excluded(strict_resolved):
            raise PermissionError(f"Blocked sensitive symlink target: {strict_resolved.name}")
        if not any(strict_resolved.is_relative_to(root) for root in self.allowed_roots):
            raise PermissionError("Symlink target escapes ALLOWED_CRAWL_ROOTS")
        return strict_resolved

    def crawl_path(
        self,
        *,
        target_path: str | Path,
        authorization_header: str,
        strategy: str = "hierarchical",
        force_reindex: bool = False,
        recursive: bool = True,
    ) -> Dict[str, Any]:
        resolved = self.validate_path(target_path)
        files: List[Path] = []
        if resolved.is_file():
            files = [resolved]
        else:
            iterator = resolved.rglob("*") if recursive else resolved.glob("*")
            for item in sorted(iterator):
                if len(files) >= MAX_FILES_PER_CRAWL:
                    break
                if not item.is_file():
                    continue
                if item.suffix.lower() not in SUPPORTED_EXTENSIONS:
                    continue
                if _is_sensitive_path(item) or self._is_excluded(item.resolve(strict=False)):
                    continue
                try:
                    real = item.resolve(strict=True)
                except OSError:
                    continue
                if _is_sensitive_path(real) or self._is_excluded(real):
                    continue
                if not any(real.is_relative_to(root) for root in self.allowed_roots):
                    continue
                files.append(real)

        indexed = 0
        skipped = 0
        failed = 0
        chunks_indexed = 0
        chunks_quarantined = 0
        results: List[Dict[str, Any]] = []

        for f in files:
            uri = f"file://{f}"
            try:
                text = _extract_file_text(f)
                if not text.strip():
                    skipped += 1
                    continue
                digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
                if not force_reindex and self.kb_store.get_document_hash(uri) == digest:
                    skipped += 1
                    results.append({"source_uri": uri, "status": "unchanged"})
                    continue

                doc_id = f"local-{digest[:12]}"
                prep = self.pipeline.prepare_ingestion_chunks(
                    authorization_header=authorization_header,
                    content=text,
                    doc_id=doc_id,
                    source=uri,
                    strategy=strategy,
                    redact_pii=True,
                    screen_compliance=True,
                    endpoint="/v1/kb/crawl/path",
                )
                kept = prep.get("chunks") or []
                q_count = int(prep.get("chunks_quarantined") or 0)
                pii_count = int(prep.get("pii_redacted_count") or 0)
                self.kb_store.upsert_document(
                    doc_id=doc_id,
                    source_type="local_file",
                    source_uri=uri,
                    title=f.name,
                    sha256=digest,
                    chunks=kept,
                    quarantined_chunks=q_count,
                    pii_redacted_count=pii_count,
                )
                indexed += 1
                chunks_indexed += len(kept)
                chunks_quarantined += q_count
                results.append(
                    {
                        "doc_id": doc_id,
                        "source_uri": uri,
                        "status": "indexed",
                        "chunks_kept": len(kept),
                        "chunks_quarantined": q_count,
                        "pii_redacted_count": pii_count,
                    }
                )
            except Exception as exc:
                failed += 1
                results.append({"source_uri": uri, "status": "error", "error": str(exc)})

        job = self.kb_store.record_crawl_job(
            source_type="local_path",
            target=str(resolved),
            status="completed",
            pages_indexed=indexed,
            pages_skipped=skipped,
            pages_failed=failed,
            chunks_indexed=chunks_indexed,
            chunks_quarantined=chunks_quarantined,
            details={"files_seen": len(files)},
        )
        return {
            **job,
            "target": str(resolved),
            "files_seen": len(files),
            "pages_indexed": indexed,
            "pages_skipped": skipped,
            "pages_failed": failed,
            "chunks_indexed": chunks_indexed,
            "chunks_quarantined": chunks_quarantined,
            "results": results,
        }
