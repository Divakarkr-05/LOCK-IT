# LOCK-IT Security Policy & Architecture

LOCK-IT is intentionally usable **without registration or login** so elderly parents, first-time smartphone users, students, and job seekers can verify suspicious links and advertisements immediately.

## Reporting a Vulnerability

Please do **not** report security vulnerabilities through public GitHub issues, pull requests, or discussions.

Once enabled by the repository maintainer in GitHub **Settings → Code security and analysis → Private vulnerability reporting**, submit reports privately via **GitHub Private Vulnerability Reporting**:

- [Open a private security advisory](https://github.com/Divakarkr-05/LOCK-IT/security/advisories/new)

Please note that **GitHub Private Vulnerability Reporting must be manually enabled in the repository settings** by the maintainer before that link becomes active.

When reporting a vulnerability, please include:
- A clear description of the issue and potential impact
- Steps or a minimal proof of concept to reproduce it
- Affected endpoint(s), file(s), or configuration settings

## Supported Versions

Security fixes are applied on the latest state of the `main` branch.

| Version / Branch | Supported |
| --- | --- |
| `main` (latest) | Yes |
| Older commits | No |

## Implemented Security Controls

1. **Per-IP Rate Limiting, Concurrency & Global Quotas** (`backend/app/services/rate_limiter.py`, `backend/app/routes/analyze.py`)
   - Separate sliding-window per-IP rate limits for URL scans (`/api/analyze`), advertisement scans (`/api/analyze-ad`), and AI assistant chat (`/api/chat`).
   - Global concurrency cap (`MAX_CONCURRENT_REQUESTS`) and scan quota (`GLOBAL_DAILY_SCAN_QUOTA`).
   - AI concurrency cap (`MAX_CONCURRENT_AI_REQUESTS`) and daily AI quota (`GLOBAL_DAILY_AI_QUOTA`) enforced on `/api/chat` and on `/api/analyze` / `/api/analyze-ad` whenever `GEMINI_API_KEY` is configured.
   - Bounded IP tracking map (`MAX_TRACKED_IP_KEYS = 10000`) with stale-first eviction and hashed IP identifiers in logs.
   - Proxy header parsing (`X-Forwarded-For` rightmost valid IP, `X-Real-IP` fallback) enabled only when `TRUST_PROXY_HEADERS=true`.
2. **SSRF, Redirect & DNS Rebinding Protection** (`backend/app/services/ssrf_guard.py`, `backend/app/services/url_analyzer.py`)
   - Accepts only `http://` and `https://` schemes; rejects `javascript:`, `data:`, `file:`, `vbscript:`, etc.
   - **Rejects with HTTP 422** any URL targeting `localhost`, `.local`, `.internal`, `.arpa`, `.localdomain`, loopback (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.1`), RFC1918 private networks, CGNAT (`100.64.0.0/10`), link-local (`169.254.0.0/16`), and cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`, `metadata.goog`, `metadata.azure.com`, `100.100.100.200`, `fd00:ec2::254`).
   - Runs DNS resolution checks in a worker thread (`asyncio.to_thread`) to avoid blocking the async event loop while blocking domains that resolve to internal/private IPs.
   - LOCK-IT never fetches arbitrary user-submitted URLs from the backend.
3. **API Key & Credential Protection** (`backend/app/config.py`, `backend/app/services/reputation_checker.py`, `backend/app/services/url_analyzer.py`)
   - Gemini and Google Safe Browsing API keys remain exclusively in backend environment variables and are passed via request headers (`x-goog-api-key` / `X-Goog-Api-Key`), never query strings or the React bundle.
   - Plaintext URL `userinfo` credentials (`user:pass@`) are stripped from returned responses and outbound Safe Browsing/Gemini requests.
   - Gemini model identifiers are validated against a strict regex before URL construction.
4. **File Upload Hardening** (`backend/app/services/ad_analyzer.py`)
   - Accepts `PNG`, `JPG/JPEG`, and `WEBP` only (`<= 5 MB`), reads bounded chunks into temporary files deleted in `finally:`, closes `UploadFile`, sanitizes filenames (both `/` and `\` separators) and MIME parameters, verifies magic bytes, and validates full image decoding via Pillow (`Image.verify()` + `load()` + dimension/pixel caps).
5. **AI Prompt Injection & Exfiltration Defense** (`backend/app/services/prompt_guard.py`, `chat_assistant.py`, `ad_analyzer.py`)
   - Keeps Gemini `system_instruction` strictly static and wraps untrusted ad copy, scan context JSON, user turns, spoofed assistant history turns, and user questions in `<untrusted_*>` delimiters.
   - Blocks common prompt-override/key-exfiltration/command-execution attempts, flags instruction-override text found in ad copy and OCR-extracted screenshot text, disables tool/function execution, and redacts secret token patterns (`AIza...`, `sk-...`, `ghp_...`, `github_pat_...`, `Bearer ...`, `key=...`) in outputs and logs.
6. **CORS, CSP, Security Headers & Production HTTPS** (`backend/app/main.py`, `frontend/nginx.conf`)
   - Restricts CORS to configured origins (wildcard `*` stripped).
   - Enforces Content-Security-Policy, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, and `Cross-Origin-Resource-Policy`.
   - Enforces HTTPS + HSTS in production (`APP_ENV=production` or `ENFORCE_HTTPS=true`), trusting `X-Forwarded-Proto` **only** when `TRUST_PROXY_HEADERS=true`.
   - Containers run as non-root users with read-only root filesystems, dropped capabilities, and `no-new-privileges:true`.
7. **Privacy & Error Handling** (`backend/app/services/security_monitor.py`)
   - Zero user accounts, zero permanent storage of scanned URLs or uploaded ads, redacted log sanitization, generic HTTP 500 responses, and anonymized usage counters.

## Remaining Limitations & Operational Considerations

1. **In-Memory Rate Limiter Scope**: Rate limits and daily quotas are stored in process memory. In multi-worker (`uvicorn --workers > 1`) or multi-container deployments, limits are per-worker unless backed by a shared store such as Redis.
2. **Reverse Proxy Configuration**: The default `frontend/nginx.conf` sets `X-Forwarded-For $remote_addr` and `X-Forwarded-Proto $scheme`. Behind a TLS-terminating load balancer/CDN, configure `ngx_http_realip_module`, forward the trusted scheme, unpublish backend port `8000`, and set `TRUST_PROXY_HEADERS=true` and `APP_ENV=production`.
3. **Offline/Unverified Gap**: Because LOCK-IT intentionally refuses to fetch arbitrary target pages and does not query WHOIS/SSL certificate authorities, newly registered clean-looking phishing domains may not yet appear in Google Safe Browsing and still require user vigilance.
4. **Heuristic Prompt Injection Filtering**: Regex-based injection detection is defense-in-depth only; the primary boundary is keeping AI tool execution disabled, isolating untrusted input from `system_instruction`, and redacting secrets.
5. **External Fonts & Metadata**: The frontend loads Google Fonts externally (`fonts.googleapis.com` / `fonts.gstatic.com`), and uploaded screenshot images are sent to Gemini when `GEMINI_API_KEY` is configured (users should avoid uploading screenshots containing private personal details).
6. **Public `/api/health` Metrics**: `/api/health` exposes aggregate non-PII operational counters without authentication; restrict or move them behind an internal network rule if you prefer not to disclose them publicly.
