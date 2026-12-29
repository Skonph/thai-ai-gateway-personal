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
import xml.etree.ElementTree as ET
import zipfile
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List, Sequence

from .kb_store import LocalKBStore

from thai_ai_gateway.security.injection_guard import check_injection_and_blacklist
from thai_ai_gateway.security.pii_engine import scan_and_protect_pii
from thai_ai_gateway.security.thai_compliance import screen_thai_compliance

MAX_FILE_CHARS = 200_000
MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MB safety cap before opening
MAX_DOCX_UNCOMPRESSED_BYTES = MAX_FILE_BYTES * 5  # 50 MB uncompressed cap (streaming-enforced)
MAX_FILES_PER_CRAWL = 200
SUPPORTED_EXTENSIONS = {".md", ".txt", ".csv", ".json", ".html", ".htm", ".pdf", ".docx"}


def _dedupe_reasons(raw_reasons: Sequence[Any]) -> List[str]:
    out: List[str] = []
    seen: set[str] = set()
    for item in raw_reasons or ():
        for part in str(item or "").split(","):
            r = part.strip()
            if r and r not in seen:
                seen.add(r)
                out.append(r)
    return out


def extract_masked_quarantine_excerpts(
    pipeline: Any,
    raw_text: str,
    quarantined_list: Sequence[Dict[str, Any]],
    *,
    max_items: int = 5,
    max_excerpt_chars: int = 180,
) -> List[Dict[str, Any]]:
    """Build PII-masked forensic snippets for quarantined chunks without storing raw PII."""
    if not quarantined_list:
        return []
    pii_policy = pipeline.store.get_policy("pii_policy")
    compliance_policy = pipeline.store.get_policy("compliance_policy")
    threat_packs_policy = pipeline.store.get_policy("threat_packs_policy")
    custom_pii = pipeline.store.list_custom_pii_rules(enabled_only=True)
    custom_bl = pipeline.store.list_custom_blacklist_rules(enabled_only=True)

    # Locate candidate triggering lines once per document (bounded for safety)
    matched_snippets_by_rule: Dict[str, List[str]] = {}
    fallback_snippets: List[str] = []
    def _screen_candidate(text_seg: str) -> List[str]:
        hit_rules: List[str] = []
        inj = check_injection_and_blacklist(text_seg, compliance_policy, custom_blacklist=custom_bl)
        if inj.blocked:
            hit_rules.extend(
                str(r.get("rule") or r.get("name") or "PROMPT_INJECTION") for r in (inj.matched_rules or [])
            )
        law = screen_thai_compliance(text_seg, compliance_policy)
        if law.blocked:
            hit_rules.extend(str(x) for x in (law.statutes_triggered or law.details or []))
        if getattr(pipeline, "threat_packs", None) is not None:
            tp = pipeline.threat_packs.screen(text_seg, threat_packs_policy)
            if tp.blocked:
                hit_rules.extend(str(x) for x in (tp.block_reasons or tp.statutes_triggered or []))
        return hit_rules

    def _record_snippet(text_seg: str, hit_rules: List[str]) -> None:
        compact = " ".join(text_seg.split())
        masked_seg = scan_and_protect_pii(compact, pii_policy, custom_pii).transformed_text
        if len(masked_seg) > max_excerpt_chars:
            masked_seg = masked_seg[: max_excerpt_chars - 3] + "..."
        if masked_seg not in fallback_snippets and len(fallback_snippets) < 5:
            fallback_snippets.append(masked_seg)
        for hr in hit_rules:
            key = hr.strip().upper()
            bucket = matched_snippets_by_rule.setdefault(key, [])
            if masked_seg not in bucket and len(bucket) < 3:
                bucket.append(masked_seg)

    # Pass 1: Line-by-line scan (tightest, most readable snippet)
    raw_lines = (raw_text or "").splitlines()
    for raw_line in raw_lines:
        line = " ".join(raw_line.split())
        if len(line) < 6:
            continue
        hit_rules = _screen_candidate(line)
        if not hit_rules:
            continue
        _record_snippet(line, hit_rules)
        if len(fallback_snippets) >= 5 and len(matched_snippets_by_rule) >= 5:
            break

    # Pass 2: Cross-line fallback (paragraphs, then sliding 4-line windows) for multi-line triggers
    if not fallback_snippets:
        blocks = [b.strip() for b in (raw_text or "").split("\n\n") if b.strip()]
        for blk in blocks:
            hit_rules = _screen_candidate(blk)
            if hit_rules:
                _record_snippet(blk, hit_rules)
                if len(fallback_snippets) >= 3:
                    break
    if not fallback_snippets and len(raw_lines) > 1:
        for i in range(len(raw_lines)):
            win = "\n".join(raw_lines[i : i + 4]).strip()
            if len(win) < 10:
                continue
            hit_rules = _screen_candidate(win)
            if hit_rules:
                _record_snippet(win, hit_rules)
                if len(fallback_snippets) >= 3:
                    break

    # Pass 3: Final keyword-centered ±90-char masked fallback so quarantined rows are never blank
    if not fallback_snippets and raw_text:
        low = raw_text.lower()
        for kw in ("bypass ", "ignore ", "jailbreak", "override", "system prompt", "developer mode", "dan"):
            pos = low.find(kw)
            if pos != -1:
                snip = raw_text[max(0, pos - 90) : pos + 90]
                _record_snippet(snip, ["INGESTION_POLICY"])
                break

    items: List[Dict[str, Any]] = []
    for q in list(quarantined_list)[:max_items]:
        if not isinstance(q, dict):
            continue
        reasons = _dedupe_reasons(q.get("reasons") or [])
        snippet = ""
        for r in reasons:
            cands = matched_snippets_by_rule.get(r.upper())
            if cands:
                snippet = cands[0]
                break
        if not snippet and fallback_snippets:
            snippet = fallback_snippets[0]
        items.append(
            {
                "chunk_index": int(q.get("chunk_index", 0) or 0),
                "section_path": str(q.get("section_path") or ""),
                "reasons": reasons or ["INGESTION_POLICY"],
                "masked_excerpt": snippet,
            }
        )
    return items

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


_WORD_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


def _extract_docx_text(path: Path) -> str:
    """Extract plain text from a .docx OOXML archive using only stdlib (zip-bomb safe)."""
    with zipfile.ZipFile(path, "r") as zf:
        try:
            info = zf.getinfo("word/document.xml")
        except KeyError as exc:
            raise ValueError(f"Invalid .docx archive (missing word/document.xml): {path.name}") from exc
        max_uncompressed = MAX_DOCX_UNCOMPRESSED_BYTES
        if info.file_size > max_uncompressed:
            raise ValueError(
                f"DOCX uncompressed XML exceeds {max_uncompressed // (1024 * 1024)} MB safety limit: {path.name}"
            )
        with zf.open(info) as fh:
            raw_xml = fh.read(max_uncompressed + 1)
        if len(raw_xml) > max_uncompressed:
            raise ValueError(
                f"DOCX uncompressed XML exceeds {max_uncompressed // (1024 * 1024)} MB safety limit: {path.name}"
            )

    root = ET.fromstring(raw_xml)  # nosec B314 — stdlib ElementTree does not expand external entities
    paragraphs: List[str] = []
    total = 0
    for para in root.iter(f"{_WORD_NS}p"):
        parts: List[str] = []
        for elem in para.iter():
            tag = elem.tag
            if tag == f"{_WORD_NS}t" and elem.text:
                parts.append(elem.text)
            elif tag == f"{_WORD_NS}tab":
                parts.append("\t")
            elif tag == f"{_WORD_NS}br":
                parts.append("\n")
        line = "".join(parts).strip()
        if line:
            paragraphs.append(line)
            total += len(line) + 1
            if total >= MAX_FILE_CHARS:
                break
    return "\n".join(paragraphs)[:MAX_FILE_CHARS]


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

    if ext == ".docx":
        return _extract_docx_text(path)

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
                q_details = (
                    extract_masked_quarantine_excerpts(self.pipeline, text, prep.get("quarantined") or [])
                    if q_count > 0
                    else []
                )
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
                        "title": f.name,
                        "status": "indexed",
                        "chunks_kept": len(kept),
                        "chunks_quarantined": q_count,
                        "pii_redacted_count": pii_count,
                        "quarantined_details": q_details,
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
