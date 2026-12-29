"""Zero-dependency SQLite Local KB Store with Hybrid 384-dim Vector + BM25/Lexical Search."""

from __future__ import annotations

import json
import math
import re
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from thai_ai_gateway.optimizer.token_optimizer import _cosine, _embed_384

_TOKEN_RE = re.compile(r"[A-Za-z0-9\u0E00-\u0E7F]{2,}")

_STOPWORDS = frozenset(
    {
        "what",
        "are",
        "the",
        "in",
        "of",
        "to",
        "for",
        "and",
        "or",
        "is",
        "be",
        "with",
        "from",
        "that",
        "this",
        "these",
        "those",
        "how",
        "why",
        "when",
        "where",
        "who",
        "which",
        "can",
        "could",
        "should",
        "would",
        "do",
        "does",
        "did",
        "about",
        "into",
        "over",
        "under",
        "on",
        "at",
        "by",
        "as",
        "an",
        "my",
        "your",
        "our",
        "their",
        "its",
        "me",
        "you",
        "us",
        "it",
        "key",
        "summarize",
        "summarise",
        "summary",
        "explain",
        "list",
        "describe",
        "tell",
        "give",
        "show",
        "find",
        "please",
        "local",
        "knowledge",
        "base",
        "document",
        "documents",
        "doc",
        "docs",
        "file",
        "files",
        "kb",
    }
)

_UTILITY_PROMPT_MARKERS = (
    "### task:",
    "generate a concise, 3-5 word title",
    "suggest 3-5 relevant follow-up",
    "generate 1-3 broad tags",
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def is_openwebui_utility_prompt(text: str) -> bool:
    """Detect Open WebUI background prompts (title/tag/follow-up) to skip RAG injection."""
    low = (text or "").strip().lower()
    if not low:
        return False
    return any(marker in low for marker in _UTILITY_PROMPT_MARKERS)


def _tokenize_list(text: str) -> List[str]:
    return [t.lower() for t in _TOKEN_RE.findall(text or "")]


def _tokenize(text: str) -> set[str]:
    return set(_tokenize_list(text))


def _query_terms(text: str) -> List[str]:
    all_toks = list(dict.fromkeys(_tokenize_list(text)))
    filtered = [t for t in all_toks if t not in _STOPWORDS]
    return filtered if filtered else all_toks


def _term_matches_token(q_term: str, doc_tok: str) -> bool:
    if q_term == doc_tok:
        return True
    if len(q_term) >= 4 and len(doc_tok) >= 4:
        return q_term.startswith(doc_tok) or doc_tok.startswith(q_term)
    return False


def _lexical_overlap(query_tokens: set[str], doc_tokens: set[str]) -> float:
    if not query_tokens or not doc_tokens:
        return 0.0
    hits = len(query_tokens & doc_tokens)
    return hits / len(query_tokens)


class LocalKBStore:
    """SQLite-backed personal Knowledge Base supporting hybrid vector + lexical retrieval."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._init_schema()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS kb_documents (
                    doc_id TEXT PRIMARY KEY,
                    source_type TEXT NOT NULL,
                    source_uri TEXT NOT NULL UNIQUE,
                    title TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    chunk_count INTEGER NOT NULL DEFAULT 0,
                    quarantined_chunks INTEGER NOT NULL DEFAULT 0,
                    pii_redacted_count INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS kb_chunks (
                    chunk_id TEXT PRIMARY KEY,
                    doc_id TEXT NOT NULL,
                    chunk_index INTEGER NOT NULL,
                    source_uri TEXT NOT NULL,
                    title TEXT NOT NULL,
                    section_path TEXT NOT NULL DEFAULT '',
                    content TEXT NOT NULL,
                    embedding_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (doc_id) REFERENCES kb_documents(doc_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS kb_crawl_jobs (
                    job_id TEXT PRIMARY KEY,
                    source_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    status TEXT NOT NULL,
                    pages_indexed INTEGER NOT NULL DEFAULT 0,
                    pages_skipped INTEGER NOT NULL DEFAULT 0,
                    pages_failed INTEGER NOT NULL DEFAULT 0,
                    chunks_indexed INTEGER NOT NULL DEFAULT 0,
                    chunks_quarantined INTEGER NOT NULL DEFAULT 0,
                    details_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_kb_chunks_doc_id ON kb_chunks(doc_id);
                """
            )
            self._conn.commit()

    def get_document_by_uri(self, source_uri: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM kb_documents WHERE source_uri = ?", (source_uri,)
            ).fetchone()
            return dict(row) if row else None

    def get_document_hash(self, source_uri: str) -> Optional[str]:
        doc = self.get_document_by_uri(source_uri)
        return str(doc["sha256"]) if doc else None

    def upsert_document(
        self,
        *,
        doc_id: str,
        source_type: str,
        source_uri: str,
        title: str,
        sha256: str,
        chunks: List[Dict[str, Any]],
        quarantined_chunks: int = 0,
        pii_redacted_count: int = 0,
    ) -> Dict[str, Any]:
        now = _utc_now_iso()
        with self._lock:
            existing = self._conn.execute(
                "SELECT doc_id FROM kb_documents WHERE source_uri = ?", (source_uri,)
            ).fetchone()
            effective_doc_id = str(existing["doc_id"]) if existing else doc_id
            # Replace old chunks atomically
            self._conn.execute("DELETE FROM kb_chunks WHERE doc_id = ?", (effective_doc_id,))
            self._conn.execute(
                """
                INSERT INTO kb_documents (
                    doc_id, source_type, source_uri, title, sha256,
                    chunk_count, quarantined_chunks, pii_redacted_count, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(doc_id) DO UPDATE SET
                    source_type=excluded.source_type,
                    source_uri=excluded.source_uri,
                    title=excluded.title,
                    sha256=excluded.sha256,
                    chunk_count=excluded.chunk_count,
                    quarantined_chunks=excluded.quarantined_chunks,
                    pii_redacted_count=excluded.pii_redacted_count,
                    updated_at=excluded.updated_at
                """,
                (
                    effective_doc_id,
                    source_type,
                    source_uri,
                    title,
                    sha256,
                    len(chunks),
                    int(quarantined_chunks),
                    int(pii_redacted_count),
                    now,
                ),
            )
            for idx, ch in enumerate(chunks):
                text = str(ch.get("content") or "")
                emb = _embed_384(text)
                chunk_id = str(ch.get("chunk_id") or f"{effective_doc_id}:{idx}")
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO kb_chunks (
                        chunk_id, doc_id, chunk_index, source_uri, title,
                        section_path, content, embedding_json, created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        chunk_id,
                        effective_doc_id,
                        int(ch.get("chunk_index", idx)),
                        source_uri,
                        title,
                        str(ch.get("section_path") or ""),
                        text,
                        json.dumps(emb),
                        now,
                    ),
                )
            self._conn.commit()
        return self.get_document_by_uri(source_uri) or {}

    def list_documents(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM kb_documents ORDER BY updated_at DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    def delete_document(self, doc_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM kb_documents WHERE doc_id = ?", (doc_id,))
            self._conn.commit()
            return cur.rowcount > 0

    def record_crawl_job(
        self,
        *,
        source_type: str,
        target: str,
        status: str,
        pages_indexed: int,
        pages_skipped: int,
        pages_failed: int,
        chunks_indexed: int,
        chunks_quarantined: int,
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        job_id = f"crawl-{uuid.uuid4().hex[:10]}"
        now = _utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO kb_crawl_jobs (
                    job_id, source_type, target, status, pages_indexed,
                    pages_skipped, pages_failed, chunks_indexed, chunks_quarantined,
                    details_json, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job_id,
                    source_type,
                    target,
                    status,
                    int(pages_indexed),
                    int(pages_skipped),
                    int(pages_failed),
                    int(chunks_indexed),
                    int(chunks_quarantined),
                    json.dumps(details or {}, ensure_ascii=False),
                    now,
                ),
            )
            self._conn.commit()
        return {"job_id": job_id, "status": status, "created_at": now}

    def stats(self) -> Dict[str, int]:
        with self._lock:
            doc_cnt = self._conn.execute("SELECT COUNT(*) FROM kb_documents").fetchone()[0]
            chunk_cnt = self._conn.execute("SELECT COUNT(*) FROM kb_chunks").fetchone()[0]
            q_cnt = self._conn.execute(
                "SELECT COALESCE(SUM(quarantined_chunks), 0) FROM kb_documents"
            ).fetchone()[0]
        return {
            "documents": int(doc_cnt),
            "chunks": int(chunk_cnt),
            "quarantined_chunks": int(q_cnt),
        }

    def search(
        self,
        query: str,
        top_k: int = 5,
        min_score: float = 0.08,
        max_per_doc: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        q_text = (query or "").strip()
        if not q_text:
            return []
        q_vec = _embed_384(q_text)
        q_terms = _query_terms(q_text)
        q_low = q_text.lower()

        with self._lock:
            rows = self._conn.execute("SELECT * FROM kb_chunks").fetchall()

        if not rows:
            return []

        prepared: List[tuple[sqlite3.Row, List[str], set[str], set[str]]] = []
        total_dl = 0
        for r in rows:
            content_toks = _tokenize_list(r["content"])
            content_set = set(content_toks)
            uri_name = Path(str(r["source_uri"] or "")).name
            meta_text = f"{r['title'] or ''} {r['section_path'] or ''} {uri_name}"
            meta_set = set(_tokenize_list(meta_text))
            prepared.append((r, content_toks, content_set, meta_set))
            total_dl += len(content_toks)

        n_docs = len(prepared)
        avgdl = (total_dl / n_docs) if n_docs > 0 and total_dl > 0 else 1.0

        idf: Dict[str, float] = {}
        for t in q_terms:
            df = sum(
                1
                for _r, _ct, c_set, m_set in prepared
                if any(_term_matches_token(t, tok) for tok in (c_set | m_set))
            )
            idf[t] = math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5))
        total_idf = sum(idf.values()) or 1.0

        scored: List[Dict[str, Any]] = []
        for r, content_toks, _c_set, meta_set in prepared:
            emb = json.loads(r["embedding_json"])
            cos = max(0.0, float(_cosine(q_vec, emb)))

            dl = len(content_toks)
            content_sum = 0.0
            meta_sum = 0.0
            for t in q_terms:
                tf = sum(1 for tok in content_toks if _term_matches_token(t, tok))
                if tf > 0:
                    denom = tf + 1.2 * (0.25 + 0.75 * (dl / avgdl))
                    tf_sat = min(1.0, (tf * 2.2) / denom)
                    content_sum += idf[t] * tf_sat
                if any(_term_matches_token(t, tok) for tok in meta_set):
                    meta_sum += idf[t]

            lex_content = content_sum / total_idf
            lex_meta = meta_sum / total_idf
            # Substring bonus for exact Thai phrases where whitespace tokenization may merge words
            if len(q_text) >= 4 and q_low in str(r["content"]).lower():
                lex_content = min(1.0, lex_content + 0.5)
            lex = min(1.0, 0.75 * lex_content + 0.25 * lex_meta)

            score = round(0.40 * cos + 0.60 * lex, 4)
            if score >= min_score:
                scored.append(
                    {
                        "chunk_id": r["chunk_id"],
                        "doc_id": r["doc_id"],
                        "source_uri": r["source_uri"],
                        "title": r["title"],
                        "section_path": r["section_path"],
                        "content": r["content"],
                        "score": score,
                        "cosine": round(cos, 4),
                        "lexical": round(lex, 4),
                    }
                )
        scored.sort(key=lambda x: x["score"], reverse=True)

        k = max(1, min(int(top_k), 20))
        cap = max(1, int(max_per_doc)) if max_per_doc is not None else (2 if k >= 3 else k)
        selected: List[Dict[str, Any]] = []
        skipped: List[Dict[str, Any]] = []
        per_doc: Dict[str, int] = {}
        for item in scored:
            did = str(item["doc_id"])
            if per_doc.get(did, 0) < cap:
                selected.append(item)
                per_doc[did] = per_doc.get(did, 0) + 1
                if len(selected) >= k:
                    break
            else:
                skipped.append(item)
        if len(selected) < k:
            for item in skipped:
                selected.append(item)
                if len(selected) >= k:
                    break
        return selected

    @staticmethod
    def format_rag_context(hits: List[Dict[str, Any]]) -> str:
        if not hits:
            return ""
        lines = ["Grounded Local Knowledge Base excerpts (cite using [1], [2], ...):"]
        for i, h in enumerate(hits, start=1):
            label = h.get("title") or h.get("source_uri") or "document"
            lines.append(f"[{i}] {label} ({h.get('source_uri', '')})\n{h.get('content', '')}")
        return "\n\n".join(lines)
