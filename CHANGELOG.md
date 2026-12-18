# Changelog

All notable changes to LOCK-IT are documented in this file.

## [Unreleased]

### Security
- Moved `scan_context` and spoofed `assistant` history turns out of Gemini's `system_instruction` into `<untrusted_*>` user/model blocks in `/api/chat`.
- Enforced `GLOBAL_DAILY_AI_QUOTA` and `MAX_CONCURRENT_AI_REQUESTS` on `/api/analyze` and `/api/analyze-ad` when `GEMINI_API_KEY` is configured.
- Restricted `X-Forwarded-Proto` trust in production HTTPS enforcement to when `TRUST_PROXY_HEADERS=true`.
- Added `X-Forwarded-For $remote_addr` forwarding in `frontend/nginx.conf` and updated rate limiter to parse the rightmost valid IP with `X-Real-IP` fallback, anonymized IP log hashes, and bounded memory eviction.
- Offloaded synchronous DNS SSRF checks to `asyncio.to_thread` so async FastAPI endpoints stay non-blocking.
- Stripped plaintext URL `userinfo` credentials from returned responses and outbound Safe Browsing/Gemini requests.
- Moved Google Safe Browsing API key from URL query string to `X-Goog-Api-Key` header.
- Unified secret redaction across `prompt_guard.py` and `security_monitor.py` (including `sk-`, `ghp_`, `github_pat_`, and `key=` patterns) and added Gemini model identifier validation.
- Hardened uploaded image filename/MIME handling, ensured `UploadFile` closure, and flagged prompt injection found in OCR-extracted screenshot text.
- Removed unnecessary Google Fonts origins from the backend API CSP and enabled `server_tokens off` + gzip in Nginx.

### Fixed
- Reduced brand impersonation false positives (e.g., `startups.com`, `groups.io`, `purchase.com`, `pineapple.com`) by using token and lure-affix matching instead of raw substring checks.
- Applied word-boundary matching for sensitive subdomain/path keywords.
- Removed dead private/local warning code and aligned docs/UI with HTTP 422 blocking behavior.
- Added multi-URL analysis (up to 2 additional unique extracted URLs) in `/api/analyze-ad`.
- Fixed contradictory screenshot validation wording in `risk_scorer.py` to accurately reflect temporary disk storage deleted immediately after validation.
- Aligned `UNABLE TO VERIFY` scoring between URL and advertisement modes.
- Detected `"on whatsapp"` off-platform contact cues in advertisement copy.
- Fixed frontend stale `latestScan` after tab switches, ad file-error leaking onto URL tab, assistant drawer reopening resetting API follow-up questions, and failed chat turn rollback.
- Added `AbortController` timeouts/cancellation in the frontend API client, WAI-ARIA tab keyboard navigation, dialog focus trap, and `UsageMetrics` typing on `HealthResponse`.

### Testing, CI & Docker
- Separated `backend/requirements.txt` (runtime) and `backend/requirements-dev.txt` (dev/test/lint/audit) and added `backend/pyproject.toml`.
- Added mocked Gemini, Safe Browsing, and regression tests in `backend/tests/`.
- Added ESLint, Vitest, Testing Library setup, and frontend unit tests.
- Added `.dockerignore` files, non-root Dockerfiles, healthchecks, hardened `docker-compose.yml` (unprivileged Nginx port `8080`, loopback backend port, `read_only`, `cap_drop`, `no-new-privileges`).
- Added GitHub Actions CI workflow (`.github/workflows/ci.yml`) and `.github/dependabot.yml`.

### Documentation & Open Source
- Added MIT `LICENSE`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`, `.editorconfig`, GitHub issue/PR templates, and `CODEOWNERS`.
- Updated `README.md`, `SECURITY.md`, and `.env.example`.

## [1.0.0] - 2026-12-05
- Initial LOCK-IT release with URL analysis, advertisement text/image analysis, SSRF protection, optional Google Safe Browsing v4 and Gemini integrations, and LOCK-IT Assistant.
