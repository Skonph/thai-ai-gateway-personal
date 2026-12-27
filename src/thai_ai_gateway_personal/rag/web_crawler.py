"""SSRF-Hardened, Governed Web URL Crawler for Thai AI Gateway Personal Edition.

Safety invariants:
  - Allows only `http://` and `https://` schemes.
  - Resolves DNS before EVERY request AND every HTTP redirect hop; blocks private,
    loopback, link-local, metadata (169.254.169.254), multicast, reserved & unspecified IPs.
  - Bounded crawl: `max_depth` default 1 (hard cap 2), `max_pages` default 10 (hard cap 25),
    `same_domain_only=True` default, respects `robots.txt`, 10s timeout, 2 MB max body.
  - Passes every extracted page through `pipeline.prepare_ingestion_chunks()` to stop
    indirect prompt injection and redact accidental PII before storing in Local KB.
"""

from __future__ import annotations

import hashlib
import ipaddress
import socket
import urllib.error
import urllib.parse
import urllib.request
import urllib.robotparser
from collections import deque
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any, Callable, Dict, List, Optional, Tuple

from .kb_store import LocalKBStore

USER_AGENT = "ThaiAIGatewayPersonalCrawler/1.0"
DEFAULT_TIMEOUT = 10.0
MAX_RESPONSE_BYTES = 2_000_000
MAX_DEPTH_CAP = 2
MAX_PAGES_CAP = 25
MAX_REDIRECT_HOPS = 5
ALLOWED_CONTENT_TYPES = ("text/html", "text/plain", "text/markdown", "application/xhtml+xml")

DnsResolverFn = Callable[[str, int], List[str]]


class SSRFBlockedError(PermissionError):
    """Raised when a URL fails scheme or private/loopback/metadata IP checks."""


@dataclass
class FetchedPage:
    url: str
    status_code: int
    content_type: str
    body: str
    headers: Dict[str, str]


HttpFetchFn = Callable[[str, float], FetchedPage]


def _default_dns_resolver(host: str, port: int) -> List[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: List[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and sockaddr[0] not in ips:
            ips.append(str(sockaddr[0]))
    return ips


def _is_forbidden_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str.split("%", 1)[0])
    except ValueError:
        return True
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_url_ssrf(
    url: str,
    dns_resolver: Optional[DnsResolverFn] = None,
) -> str:
    """Validate URL scheme and ensure every resolved IP is globally routable & public."""
    raw = (url or "").strip()
    parsed = urllib.parse.urlsplit(raw)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise SSRFBlockedError(f"Unsupported URL scheme '{scheme}'. Only http and https are allowed.")
    host = parsed.hostname
    if not host:
        raise SSRFBlockedError("URL must include a valid hostname.")
    if host.lower() in ("localhost", "localhost.localdomain", "metadata.google.internal"):
        raise SSRFBlockedError(f"Blocked internal hostname: {host}")

    # Direct IP literal check
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
        if _is_forbidden_ip(host):
            raise SSRFBlockedError(f"Blocked non-public IP address: {host}")
        return raw
    except ValueError:
        pass

    port = parsed.port or (443 if scheme == "https" else 80)
    resolver = dns_resolver or _default_dns_resolver
    try:
        resolved_ips = resolver(host, port)
    except OSError as exc:
        raise SSRFBlockedError(f"DNS resolution failed for {host}: {exc}") from exc
    if not resolved_ips:
        raise SSRFBlockedError(f"No IP addresses resolved for {host}")
    for ip_str in resolved_ips:
        if _is_forbidden_ip(ip_str):
            raise SSRFBlockedError(f"Blocked non-public resolved IP {ip_str} for host {host}")
    return raw


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _default_http_fetch(url: str, timeout: float = DEFAULT_TIMEOUT) -> FetchedPage:
    opener = urllib.request.build_opener(_NoRedirectHandler())
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method="GET")
    try:
        with opener.open(req, timeout=timeout) as resp:  # nosec B310
            ctype = str(resp.headers.get("Content-Type") or "text/html").split(";", 1)[0].strip().lower()
            raw_bytes = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(raw_bytes) > MAX_RESPONSE_BYTES:
                raw_bytes = raw_bytes[:MAX_RESPONSE_BYTES]
            headers = {k.lower(): str(v) for k, v in resp.headers.items()}
            return FetchedPage(
                url=url,
                status_code=int(getattr(resp, "status", 200)),
                content_type=ctype,
                body=raw_bytes.decode("utf-8", errors="replace"),
                headers=headers,
            )
    except urllib.error.HTTPError as exc:
        headers = {k.lower(): str(v) for k, v in exc.headers.items()} if exc.headers else {}
        return FetchedPage(
            url=url,
            status_code=int(exc.code),
            content_type=str(headers.get("content-type") or "").split(";", 1)[0].strip().lower(),
            body="",
            headers=headers,
        )


class _ArticleHTMLParser(HTMLParser):
    _SKIP_TAGS = {"script", "style", "noscript", "nav", "footer", "aside", "svg"}

    def __init__(self, base_url: str) -> None:
        super().__init__()
        self.base_url = base_url
        self._skip_depth = 0
        self._in_title = False
        self.title_parts: List[str] = []
        self.text_parts: List[str] = []
        self.links: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        if t in self._SKIP_TAGS:
            self._skip_depth += 1
            return
        if t == "title" and self._skip_depth == 0:
            self._in_title = True
        if t == "a" and self._skip_depth == 0:
            for k, v in attrs:
                if k.lower() == "href" and v:
                    joined = urllib.parse.urljoin(self.base_url, v.strip())
                    clean = urllib.parse.urldefrag(joined)[0]
                    if clean.startswith(("http://", "https://")):
                        self.links.append(clean)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in self._SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if t == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        txt = " ".join(data.split())
        if not txt:
            return
        if self._in_title:
            self.title_parts.append(txt)
        else:
            self.text_parts.append(txt)

    def result(self) -> Tuple[str, str, List[str]]:
        title = " ".join(self.title_parts).strip() or self.base_url
        text = "\n".join(self.text_parts).strip()
        # Preserve link order without duplicates
        seen: set[str] = set()
        uniq_links: List[str] = []
        for lk in self.links:
            if lk not in seen:
                seen.add(lk)
                uniq_links.append(lk)
        return title, text, uniq_links


class WebUrlCrawler:
    """Bounded, SSRF-safe web crawler feeding governed LocalKBStore."""

    def __init__(
        self,
        kb_store: LocalKBStore,
        pipeline: Any,
        http_fetcher: Optional[HttpFetchFn] = None,
        dns_resolver: Optional[DnsResolverFn] = None,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        self.kb_store = kb_store
        self.pipeline = pipeline
        self.http_fetcher: HttpFetchFn = http_fetcher or _default_http_fetch
        self.dns_resolver = dns_resolver
        self.timeout = timeout

    def _fetch_with_ssrf_redirects(self, url: str) -> FetchedPage:
        current = validate_url_ssrf(url, dns_resolver=self.dns_resolver)
        for _ in range(MAX_REDIRECT_HOPS + 1):
            page = self.http_fetcher(current, self.timeout)
            if page.status_code in (301, 302, 303, 307, 308):
                loc = page.headers.get("location") or ""
                if not loc:
                    raise SSRFBlockedError("Redirect response missing Location header")
                next_url = urllib.parse.urljoin(current, loc)
                current = validate_url_ssrf(next_url, dns_resolver=self.dns_resolver)
                continue
            return FetchedPage(
                url=current,
                status_code=page.status_code,
                content_type=page.content_type,
                body=page.body,
                headers=page.headers,
            )
        raise SSRFBlockedError(f"Exceeded max redirect hops ({MAX_REDIRECT_HOPS})")

    def _load_robots(self, origin: str) -> Optional[urllib.robotparser.RobotFileParser]:
        robots_url = f"{origin}/robots.txt"
        try:
            page = self._fetch_with_ssrf_redirects(robots_url)
            if page.status_code == 200 and page.body:
                rp = urllib.robotparser.RobotFileParser()
                rp.parse(page.body.splitlines())
                return rp
        except Exception:
            return None
        return None

    def crawl_url(
        self,
        *,
        start_url: str,
        authorization_header: str,
        max_depth: int = 1,
        max_pages: int = 10,
        same_domain_only: bool = True,
        respect_robots_txt: bool = True,
        strategy: str = "hierarchical",
        force_reindex: bool = False,
    ) -> Dict[str, Any]:
        # Validate start URL first so callers get immediate SSRF error
        clean_start = validate_url_ssrf(start_url, dns_resolver=self.dns_resolver)
        eff_depth = max(0, min(int(max_depth), MAX_DEPTH_CAP))
        eff_pages = max(1, min(int(max_pages), MAX_PAGES_CAP))

        start_parsed = urllib.parse.urlsplit(clean_start)
        start_host = (start_parsed.hostname or "").lower()
        start_origin = f"{start_parsed.scheme}://{start_parsed.netloc}"
        robots = self._load_robots(start_origin) if respect_robots_txt else None

        queue: deque[Tuple[str, int]] = deque([(urllib.parse.urldefrag(clean_start)[0], 0)])
        visited: set[str] = set()

        indexed = 0
        skipped = 0
        failed = 0
        chunks_indexed = 0
        chunks_quarantined = 0
        results: List[Dict[str, Any]] = []

        while queue and (indexed + skipped) < eff_pages:
            url, depth = queue.popleft()
            if url in visited:
                continue
            visited.add(url)

            try:
                validated_url = validate_url_ssrf(url, dns_resolver=self.dns_resolver)
                if robots is not None and not robots.can_fetch(USER_AGENT, validated_url):
                    skipped += 1
                    results.append({"source_uri": validated_url, "status": "disallowed_by_robots"})
                    continue

                page = self._fetch_with_ssrf_redirects(validated_url)
                if page.status_code != 200:
                    failed += 1
                    results.append({"source_uri": page.url, "status": "http_error", "status_code": page.status_code})
                    continue

                ctype = (page.content_type or "text/html").lower()
                if not any(ctype.startswith(allowed) for allowed in ALLOWED_CONTENT_TYPES):
                    skipped += 1
                    results.append({"source_uri": page.url, "status": "skipped_content_type", "content_type": ctype})
                    continue

                if ctype in ("text/plain", "text/markdown"):
                    title = page.url
                    text = page.body[:200_000]
                    links: List[str] = []
                else:
                    parser = _ArticleHTMLParser(page.url)
                    parser.feed(page.body)
                    title, text, links = parser.result()
                    text = text[:200_000]

                if not text.strip():
                    skipped += 1
                    continue

                digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
                if not force_reindex and self.kb_store.get_document_hash(page.url) == digest:
                    skipped += 1
                    results.append({"source_uri": page.url, "status": "unchanged"})
                else:
                    doc_id = f"web-{digest[:12]}"
                    prep = self.pipeline.prepare_ingestion_chunks(
                        authorization_header=authorization_header,
                        content=text,
                        doc_id=doc_id,
                        source=page.url,
                        strategy=strategy,
                        redact_pii=True,
                        screen_compliance=True,
                        endpoint="/v1/kb/crawl/url",
                    )
                    kept = prep.get("chunks") or []
                    q_count = int(prep.get("chunks_quarantined") or 0)
                    pii_count = int(prep.get("pii_redacted_count") or 0)
                    self.kb_store.upsert_document(
                        doc_id=doc_id,
                        source_type="web_url",
                        source_uri=page.url,
                        title=title,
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
                            "source_uri": page.url,
                            "title": title,
                            "status": "indexed",
                            "chunks_kept": len(kept),
                            "chunks_quarantined": q_count,
                            "pii_redacted_count": pii_count,
                        }
                    )

                if depth < eff_depth:
                    for lk in links:
                        if lk in visited:
                            continue
                        lk_host = (urllib.parse.urlsplit(lk).hostname or "").lower()
                        if same_domain_only and lk_host != start_host:
                            continue
                        queue.append((lk, depth + 1))

            except SSRFBlockedError:
                failed += 1
                results.append({"source_uri": url, "status": "blocked_ssrf"})
                if url == urllib.parse.urldefrag(clean_start)[0]:
                    raise
            except Exception as exc:
                failed += 1
                results.append({"source_uri": url, "status": "error", "error": str(exc)})

        job = self.kb_store.record_crawl_job(
            source_type="web_url",
            target=clean_start,
            status="completed",
            pages_indexed=indexed,
            pages_skipped=skipped,
            pages_failed=failed,
            chunks_indexed=chunks_indexed,
            chunks_quarantined=chunks_quarantined,
            details={"max_depth": eff_depth, "max_pages": eff_pages, "same_domain_only": same_domain_only},
        )
        return {
            **job,
            "target": clean_start,
            "max_depth": eff_depth,
            "max_pages": eff_pages,
            "pages_indexed": indexed,
            "pages_skipped": skipped,
            "pages_failed": failed,
            "chunks_indexed": chunks_indexed,
            "chunks_quarantined": chunks_quarantined,
            "results": results,
        }
