"""SSRF-Hardened, Governed Web URL Crawler for Thai AI Gateway Personal Edition.

Safety invariants:
  - Allows only `http://` and `https://` schemes.
  - Rejects any IP where `not ip.is_global` (including CGNAT/Tailscale 100.64.0.0/10,
    RFC1918 private, loopback, link-local, metadata 169.254.169.254, multicast, reserved,
    unspecified, and IPv4-mapped IPv6 equivalents).
  - Pins the resolved public IP directly onto the outbound socket (preserving Host & TLS SNI)
    to eliminate DNS-rebinding TOCTOU between validation and connect.
  - Enforces `same_domain_only` on every HTTP redirect hop (`301`/`302`/`303`/`307`/`308`).
  - Bounded crawl: `max_depth` default 1 (hard cap 2), `max_pages` default 10 (hard cap 25),
    respects `robots.txt`, 10s timeout, 2 MB max body.
  - Passes every extracted page through `pipeline.prepare_ingestion_chunks()` to stop
    indirect prompt injection and redact accidental PII before storing in Local KB.
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import socket
import ssl
import urllib.parse
import urllib.robotparser
from collections import deque
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any, Callable, Dict, List, Optional, Tuple

from .kb_store import LocalKBStore
from .local_crawler import extract_masked_quarantine_excerpts

USER_AGENT = "ThaiAIGatewayPersonalCrawler/1.0"
DEFAULT_TIMEOUT = 10.0
MAX_RESPONSE_BYTES = 2_000_000
MAX_DEPTH_CAP = 2
MAX_PAGES_CAP = 25
MAX_REDIRECT_HOPS = 5
ALLOWED_CONTENT_TYPES = ("text/html", "text/plain", "text/markdown", "application/xhtml+xml")

DnsResolverFn = Callable[[str, int], List[str]]


class SSRFBlockedError(PermissionError):
    """Raised when a URL fails scheme, redirect-domain, or global-IP checks."""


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
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        if not ip.ipv4_mapped.is_global:
            return True
    # Fail-closed: reject non-global ranges (incl. CGNAT/Tailscale 100.64.0.0/10, RFC1918, loopback, link-local)
    return not ip.is_global


def resolve_and_validate_url_ssrf(
    url: str,
    dns_resolver: Optional[DnsResolverFn] = None,
) -> Tuple[str, str]:
    """Validate URL scheme and return `(clean_url, validated_public_ip)`."""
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
        ip_obj = ipaddress.ip_address(host.split("%", 1)[0])
        if _is_forbidden_ip(str(ip_obj)):
            raise SSRFBlockedError(f"Blocked non-public IP address: {host}")
        return raw, str(ip_obj)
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
    return raw, resolved_ips[0]


def validate_url_ssrf(
    url: str,
    dns_resolver: Optional[DnsResolverFn] = None,
) -> str:
    """Validate URL scheme and ensure every resolved IP is globally routable & public."""
    clean_url, _ = resolve_and_validate_url_ssrf(url, dns_resolver=dns_resolver)
    return clean_url


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that dials a pre-validated IP while verifying TLS SNI against the hostname."""

    def __init__(self, host: str, port: int, pinned_ip: str, timeout: float) -> None:
        self._pinned_ip = pinned_ip
        self._sni_host = host
        context = ssl.create_default_context()
        super().__init__(host=host, port=port, timeout=timeout, context=context)

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)
        if self._tunnel_host:
            self.sock = raw_sock
            self._tunnel()
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._sni_host)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that dials a pre-validated IP while preserving the HTTP Host header."""

    def __init__(self, host: str, port: int, pinned_ip: str, timeout: float) -> None:
        self._pinned_ip = pinned_ip
        super().__init__(host=host, port=port, timeout=timeout)

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)


def _default_http_fetch(
    url: str,
    timeout: float = DEFAULT_TIMEOUT,
    pinned_ip: Optional[str] = None,
) -> FetchedPage:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise SSRFBlockedError(f"Unsupported URL scheme '{scheme}'.")
    host = parsed.hostname or ""
    if not host:
        raise SSRFBlockedError("URL missing hostname.")
    port = parsed.port or (443 if scheme == "https" else 80)
    target_ip = pinned_ip or resolve_and_validate_url_ssrf(url)[1]
    path = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
    host_header = parsed.netloc

    conn: http.client.HTTPConnection
    if scheme == "https":
        conn = _PinnedHTTPSConnection(host=host, port=port, pinned_ip=target_ip, timeout=timeout)
    else:
        conn = _PinnedHTTPConnection(host=host, port=port, pinned_ip=target_ip, timeout=timeout)

    try:
        conn.putrequest("GET", path, skip_host=True, skip_accept_encoding=False)
        conn.putheader("Host", host_header)
        conn.putheader("User-Agent", USER_AGENT)
        conn.putheader("Connection", "close")
        conn.endheaders()
        resp = conn.getresponse()
        headers = {k.lower(): str(v) for k, v in resp.getheaders()}
        ctype = str(headers.get("content-type") or "text/html").split(";", 1)[0].strip().lower()
        raw_bytes = resp.read(MAX_RESPONSE_BYTES + 1)
        if len(raw_bytes) > MAX_RESPONSE_BYTES:
            raw_bytes = raw_bytes[:MAX_RESPONSE_BYTES]
        return FetchedPage(
            url=url,
            status_code=int(resp.status),
            content_type=ctype,
            body=raw_bytes.decode("utf-8", errors="replace"),
            headers=headers,
        )
    finally:
        conn.close()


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
        self._custom_fetcher = http_fetcher is not None
        self.http_fetcher: HttpFetchFn = http_fetcher or _default_http_fetch
        self.dns_resolver = dns_resolver
        self.timeout = timeout

    def _fetch_with_ssrf_redirects(self, url: str, allowed_host: Optional[str] = None) -> FetchedPage:
        current, pinned_ip = resolve_and_validate_url_ssrf(url, dns_resolver=self.dns_resolver)
        for _ in range(MAX_REDIRECT_HOPS + 1):
            cur_host = (urllib.parse.urlsplit(current).hostname or "").lower()
            if allowed_host and cur_host != allowed_host.lower():
                raise SSRFBlockedError(f"Blocked cross-domain redirect to '{cur_host}' (expected '{allowed_host}')")

            if self._custom_fetcher:
                page = self.http_fetcher(current, self.timeout)
            else:
                page = _default_http_fetch(current, self.timeout, pinned_ip=pinned_ip)

            if page.status_code in (301, 302, 303, 307, 308):
                loc = page.headers.get("location") or ""
                if not loc:
                    raise SSRFBlockedError("Redirect response missing Location header")
                next_url = urllib.parse.urljoin(current, loc)
                current, pinned_ip = resolve_and_validate_url_ssrf(next_url, dns_resolver=self.dns_resolver)
                next_host = (urllib.parse.urlsplit(current).hostname or "").lower()
                if allowed_host and next_host != allowed_host.lower():
                    raise SSRFBlockedError(
                        f"Blocked cross-domain redirect to '{next_host}' (expected '{allowed_host}')"
                    )
                continue

            return FetchedPage(
                url=current,
                status_code=page.status_code,
                content_type=page.content_type,
                body=page.body,
                headers=page.headers,
            )
        raise SSRFBlockedError(f"Exceeded max redirect hops ({MAX_REDIRECT_HOPS})")

    def _load_robots(self, origin: str, allowed_host: Optional[str]) -> Optional[urllib.robotparser.RobotFileParser]:
        robots_url = f"{origin}/robots.txt"
        try:
            page = self._fetch_with_ssrf_redirects(robots_url, allowed_host=allowed_host)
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
        clean_start = validate_url_ssrf(start_url, dns_resolver=self.dns_resolver)
        eff_depth = max(0, min(int(max_depth), MAX_DEPTH_CAP))
        eff_pages = max(1, min(int(max_pages), MAX_PAGES_CAP))

        start_parsed = urllib.parse.urlsplit(clean_start)
        start_host = (start_parsed.hostname or "").lower()
        allowed_host = start_host if same_domain_only else None
        start_origin = f"{start_parsed.scheme}://{start_parsed.netloc}"
        robots = self._load_robots(start_origin, allowed_host=allowed_host) if respect_robots_txt else None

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

                page = self._fetch_with_ssrf_redirects(validated_url, allowed_host=allowed_host)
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
                    q_details = (
                        extract_masked_quarantine_excerpts(self.pipeline, text, prep.get("quarantined") or [])
                        if q_count > 0
                        else []
                    )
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
                            "quarantined_details": q_details,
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
