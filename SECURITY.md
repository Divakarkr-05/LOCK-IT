# LOCK-IT Security Architecture & Remaining Risk Notes

LOCK-IT is intentionally usable **without registration or login** so elderly parents, first-time smartphone users, students, and job seekers can verify suspicious links and advertisements immediately.

## Implemented Controls

1. **Per-IP Rate Limiting, Concurrency & Global Quotas** (`backend/app/services/rate_limiter.py`)
   - Separate sliding-window per-IP rate limits for URL scans (`/api/analyze`), advertisement scans (`/api/analyze-ad`), and AI assistant chat (`/api/chat`).
   - Global and AI concurrency limits plus rolling 24-hour global usage quotas returning `HTTP 429` with `Retry-After`.
2. **SSRF & DNS Rebinding Protection** (`backend/app/services/ssrf_guard.py`, `backend/app/services/url_analyzer.py`)
   - Accepts only `http://` and `https://` schemes; rejects `javascript:`, `data:`, `file:`, `vbscript:`, etc.
   - Blocks `localhost`, `.local`, `.internal`, loopback (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.1`), RFC1918 private networks, CGNAT (`100.64.0.0/10`), link-local (`169.254.0.0/16`), and cloud metadata destinations (`169.254.169.254`, `metadata.google.internal`, `metadata.goog`, `100.100.100.200`).
   - Validates DNS resolution to block domains resolving to internal/private IPs and validates redirect destinations; LOCK-IT never fetches arbitrary user-submitted URLs from the backend.
3. **API Key & Credential Protection** (`backend/app/config.py`, `.gitignore`, `.env.example`)
   - Gemini and Google Safe Browsing API keys remain exclusively in backend environment variables and are never sent to the React bundle or `/api/health`.
4. **File Upload Hardening** (`backend/app/services/ad_analyzer.py`)
   - Accepts `PNG`, `JPG/JPEG`, and `WEBP` only (`<= 5 MB`), reads bounded chunks into temporary files deleted in `finally:`, verifies magic bytes, and validates full image decoding via Pillow (`Image.verify()` + `load()` + max pixel/dimension caps).
5. **AI Prompt Injection & Exfiltration Defense** (`backend/app/services/prompt_guard.py`, `chat_assistant.py`, `ad_analyzer.py`)
   - Wraps untrusted ad copy and chat questions in `<untrusted_*>` boundaries, blocks system-prompt/key-exfiltration/command-execution attempts, disables all AI tool/function execution, and redacts secret token patterns from outputs.
6. **CORS, CSP, Security Headers & Production HTTPS** (`backend/app/main.py`, `frontend/nginx.conf`)
   - Restricts CORS to configured origins (wildcard `*` stripped), enforces Content-Security-Policy, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, and HTTPS + HSTS in production (`APP_ENV=production` or `ENFORCE_HTTPS=true`).
7. **Privacy & Security Monitoring** (`backend/app/services/security_monitor.py`)
   - Zero user accounts, zero permanent storage of scanned URLs or uploaded ads, redacted log sanitization, generic HTTP 500 error responses, and anonymized usage counters.

## Remaining Vulnerabilities & Operational Considerations

1. **In-Memory Rate Limiter Scope**: Rate limits and daily quotas are stored in process memory. In multi-worker (`uvicorn --workers > 1`) or multi-container deployments, rate limits are per-worker unless backed by a shared store like Redis.
2. **Reverse Proxy IP Spoofing**: When `TRUST_PROXY_HEADERS=true`, `X-Forwarded-For` is trusted. Deployments must strip/overwrite `X-Forwarded-For` at the edge load balancer (Nginx/Cloudflare/ALB) so clients cannot spoof their IP to bypass rate limits.
3. **Offline/Unverified Gap**: Because LOCK-IT intentionally refuses to fetch arbitrary target pages and does not query WHOIS/SSL certificate authorities, newly registered clean-looking phishing domains (`< 24h` old) may not yet appear in Google Safe Browsing and will still require user vigilance.
4. **Optional Third-Party API Availability**: If `GEMINI_API_KEY` or `GOOGLE_SAFE_BROWSING_API_KEY` reaches provider billing quotas or experiences downtime, LOCK-IT falls back to offline heuristics (and returns `UNABLE TO VERIFY` for screenshot-only ad uploads).
5. **Container TLS Termination**: `frontend/nginx.conf` listens on port 80 inside Docker Compose; production deployments must terminate TLS (HTTPS) at an ingress/reverse proxy in front of the containers and set `APP_ENV=production` and `CORS_ORIGINS=https://your-domain`.
