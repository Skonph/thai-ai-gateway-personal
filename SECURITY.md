# Security Policy — Thai AI Gateway Personal Edition

## Supported Versions

| Version | Supported | Core Engine Pin |
| :--- | :---: | :--- |
| `1.0.x` | ✅ | `thai-ai-gateway @ v1.5.1` + `policy-v1.0.0` |

## Threat Model & Safe Deployment Boundaries

- **Single-User Loopback Workstation:** Designed to run on a personal PC bound strictly to `127.0.0.1` (`8000` gateway, `3000` Open WebUI, `11434` optional Ollama). Do **not** expose this Personal Edition directly to the public internet or untrusted multi-user LANs — use [`Skonph/thai-ai-gateway`](https://github.com/Skonph/thai-ai-gateway) for multi-tenant enterprise deployments.
- **Authentication & Least Privilege:** Auto-provisions a least-privilege (`role="member"`) virtual API key stored in `./data/personal_key.txt` (`chmod 0600`). Browser UI access issues an `HttpOnly; SameSite=Strict` session cookie; all API routes require either that session cookie or an explicit `Authorization: Bearer <key>` header. Cross-site CSRF requests and untrusted `Host` headers are rejected.
- **Local Path Crawler:** Only reads files inside `ALLOWED_CRAWL_ROOTS`, explicitly excludes `data_dir`, enforces `Path.resolve(strict=True)` symlink checks, caps file size at `10 MB` / `200,000` chars, and hard-blocks sensitive credential files (`.ssh`, `.aws`, `.docker`, `.kube`, `.gnupg`, `.env`, `.netrc`, `.npmrc`, `.pypirc`, `*.pem`, `*.key`, `personal_key.txt`, `*.db`).
- **Web URL Crawler (SSRF Defense):** Allows only `http`/`https`, blocks any IP where `not ip.is_global` (including CGNAT/Tailscale `100.64.0.0/10`, RFC1918, loopback, link-local, metadata `169.254.169.254`, and IPv4-mapped IPv6), pins the validated IP directly onto the outbound socket (preserving Host & TLS SNI), enforces `same_domain_only` on every redirect hop, respects `robots.txt`, and screens all content through `prepare_ingestion_chunks()`.
- **Open WebUI Auth:** `docker-compose.yml` defaults to `WEBUI_AUTH=true`. Set `OPENWEBUI_GATEWAY_KEY` in `.env` to the value inside `./data/personal_key.txt`.

## Coordinated Vulnerability Disclosure (CVD)

Please report security vulnerabilities **privately** (do not open a public issue containing exploit details or real secrets):
1. Open a private advisory via GitHub Security Advisories on [`Skonph/thai-ai-gateway-personal`](https://github.com/Skonph/thai-ai-gateway-personal/security/advisories/new), or
2. Email `skonph@gmail.com` with subject `[SECURITY] thai-ai-gateway-personal`.

We aim to acknowledge reports within **72 hours** and publish a fix or advisory within **14 days**.

## Security Audit History

- `SAR-TGWP-2026-1227-001` — Baseline Audit (`2026-12-27`): Remediated `TGWP-F-01`–`TGWP-F-06` and `TGWP-A-01`.
