# LOCK-IT

> **Don't Trust the Click. Verify It.**

LOCK-IT is a full-stack website and advertisement security assessment tool designed for everyday users — elderly parents, first-time smartphone users, students, and job seekers — to inspect suspicious links and ad offers **before** sharing personal information or making payments.

---

## Key Features

- **Safe URL Validation & Normalization**: Accepts only `http://` and `https://` URLs; rejects dangerous schemes (`javascript:`, `data:`, `file:`, `vbscript:`, etc.) and strips plaintext URL `userinfo` credentials from responses and outbound checks.
- **Strict SSRF & Private Network Blocking**: LOCK-IT **never** fetches arbitrary user-submitted URLs from the backend and **rejects with HTTP 422** any target pointing to `localhost`, `.local`, `.internal`, RFC1918 private networks, CGNAT, loopback, link-local, cloud metadata endpoints, or DNS records resolving to those ranges.
- **Advertisement Intelligence (Image + Text + Multi-URL)**: Evaluates uploaded ad screenshots (`PNG`, `JPEG`, `WEBP` ≤ 5 MB via Gemini multimodal AI when configured), promotional claims, fake urgency, bait discounts, gift-card/crypto/OTP lures, fake job offers, off-platform contact cues, and up to 3 unique URLs per ad.
- **Heuristic & Impersonation Detection**:
  - Misspelled brand names & typosquatting (Damerau-Levenshtein + homoglyph normalization) with token/lure-affix matching to avoid flagging benign English words
  - Brand names hidden inside subdomains (`paypal.com.verify-user.top`)
  - Raw & obfuscated IP-based URLs (IPv4, IPv6, decimal/hex/octal)
  - Punycode/IDN homograph domains (`xn--`)
  - Userinfo `@` deception (`trusted.com@evil.site`)
  - Known URL shorteners (`bit.ly`, `tinyurl.com`, etc.)
  - High-abuse TLDs, excessive hyphens, deep subdomains, non-standard ports, and credential/download lures
- **Google Safe Browsing v4 Integration** *(optional)*: Verifies URLs via the `X-Goog-Api-Key` header when `GOOGLE_SAFE_BROWSING_API_KEY` is configured.
- **Google Gemini AI Explanations & Assistant** *(optional)*: Produces plain-language explanations and powers the contextual `LOCK-IT Assistant` drawer when `GEMINI_API_KEY` is configured (falls back deterministically offline).
- **Transparent Evidence Model**: Separates **Verified Checks** from **Heuristic Patterns**, never fabricates WHOIS/registration dates, and never claims a website is **100% safe**.

---

## Architecture

```text
LOCK-IT/
├── .github/
│   ├── ISSUE_TEMPLATE/         # Bug report & feature request templates
│   ├── workflows/ci.yml        # Backend, frontend, audit & Docker CI checks
│   ├── CODEOWNERS
│   ├── dependabot.yml
│   └── PULL_REQUEST_TEMPLATE.md
├── backend/                    # Python 3.11+ (3.13 in Docker) + FastAPI + Pydantic
│   ├── app/
│   │   ├── routes/analyze.py   # /api/health, /api/samples, /api/analyze, /api/analyze-ad, /api/chat
│   │   ├── schemas/analysis.py # Pydantic request/response contracts
│   │   ├── services/
│   │   │   ├── ad_analyzer.py         # Image validation, ad claim heuristics & Gemini vision
│   │   │   ├── ai_analyzer.py         # Gemini URL explanations + offline fallback
│   │   │   ├── chat_assistant.py      # Contextual assistant + offline recovery guidance
│   │   │   ├── prompt_guard.py        # Injection detection, untrusted wrappers & redaction
│   │   │   ├── rate_limiter.py        # Sliding-window per-IP limits, quotas & concurrency
│   │   │   ├── reputation_checker.py  # Google Safe Browsing v4 client
│   │   │   ├── risk_scorer.py         # Transparent scoring & response assembly
│   │   │   ├── security_monitor.py    # Redacted logging & usage counters
│   │   │   ├── ssrf_guard.py          # IP/hostname/DNS-rebinding SSRF guard
│   │   │   └── url_analyzer.py        # Offline PSL & heuristic URL inspection
│   │   ├── config.py
│   │   └── main.py
│   ├── tests/
│   │   ├── test_analyze.py
│   │   ├── test_integrations.py
│   │   └── test_security.py
│   ├── Dockerfile
│   ├── pyproject.toml
│   ├── requirements.txt
│   └── requirements-dev.txt
├── frontend/                   # React 19 + TypeScript + Vite 6 + Tailwind CSS v4
│   ├── src/
│   │   ├── components/         # Dashboard cards, gauge, input tabs, LockItAssistant
│   │   ├── pages/HomePage.tsx
│   │   ├── services/api.ts     # Typed API client with timeouts & AbortController
│   │   ├── types/analysis.ts
│   │   └── test/setup.ts
│   ├── Dockerfile              # Non-root nginx-unprivileged on port 8080
│   ├── eslint.config.js
│   ├── nginx.conf
│   ├── package.json
│   └── vitest.config.ts
├── docker-compose.yml
├── .env.example
├── LICENSE                     # MIT License
├── SECURITY.md
├── CONTRIBUTING.md
├── CODE_OF_CONDUCT.md
└── CHANGELOG.md
```

---

## Local Development Setup

### Prerequisites
- Python **3.11+** (Docker image uses **3.13**)
- Node.js **22+** and npm

### 1. Environment Variables *(Optional)*

LOCK-IT works out of the box without API keys. To enable optional Google Gemini and Safe Browsing integrations, copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

- `GEMINI_API_KEY` *(optional)*: Enables Gemini AI explanations, screenshot analysis, and AI assistant replies.
- `GOOGLE_SAFE_BROWSING_API_KEY` *(optional)*: Enables Google Safe Browsing v4 threat lookups.
- `VITE_API_BASE_URL` *(optional)*: Leave empty when using Vite's dev proxy or Docker Compose Nginx.

### 2. Run the Backend (FastAPI)

```bash
cd backend
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
# source .venv/bin/activate

python -m pip install -r requirements-dev.txt
uvicorn app.main:app --reload --port 8000
```

Interactive OpenAPI docs are available at `http://localhost:8000/docs` when `APP_ENV` is not `production`.

### 3. Run the Frontend (React + Vite)

```bash
cd frontend
npm ci
npm run dev
```

Open `http://localhost:5173`. Vite proxies `/api/*` requests to `http://localhost:8000`.

---

## Running Tests & Checks

```bash
# Backend
cd backend
ruff check app tests
pytest -v

# Frontend
cd frontend
npm run typecheck
npm run lint
npm run test:run
npm run build
```

---

## Docker Deployment

```bash
docker compose up --build -d
```

- Frontend (unprivileged Nginx on container port `8080`): `http://localhost:3000`
- Backend API (bound to loopback only): `http://127.0.0.1:8000`

Copying `.env.example` to `.env` is optional for Docker Compose (it uses `required: false`). For production deployments behind a TLS-terminating reverse proxy, remove the host `8000` port mapping, set `APP_ENV=production`, `TRUST_PROXY_HEADERS=true`, and `CORS_ORIGINS=https://your-domain`, and configure your proxy to forward trusted `X-Forwarded-For` / `X-Forwarded-Proto` headers. See [SECURITY.md](SECURITY.md) for details.

---

## Contributing & Security

- Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md).
- For security vulnerabilities, please review [SECURITY.md](SECURITY.md) and avoid opening public issues.

## License

Original LOCK-IT code is released under the [MIT License](LICENSE). Third-party packages and external assets retain their respective licenses.
