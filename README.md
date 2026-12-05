# LOCK-IT

> **Don't Trust the Click. Verify It.**

LOCK-IT is a full-stack AI-powered website security and phishing risk assessment application. It helps everyday users evaluate suspicious links from emails, texts, and ads **before** sharing personal information or making payments.

---

## Key Features

- **Safe URL Validation & Normalization**: Rejects dangerous non-web schemes (`javascript:`, `data:`, `file:`, etc.), normalizes hosts, and detects obfuscated/encoded URLs.
- **Advertisement Intelligence (Image + Text)**: Evaluates uploaded ad screenshots (via Gemini multimodal AI when configured), promotional text claims, fake urgency, bait discounts, gift-card/crypto/OTP requests, and embedded destination links in one unified intelligence engine.
- **SSRF & Redirect Protection**: LOCK-IT **never** blindly fetches arbitrary user-submitted URLs or follows redirects from the backend, and explicitly flags private/local network addresses (`127.0.0.1`, RFC1918, `localhost`, `.local`, `.internal`).
- **Heuristic & Impersonation Detection**:
  - Misspelled brand names & typosquatting (Damerau-Levenshtein + homoglyph normalization)
  - Brand names hidden inside subdomains (`paypal.com.verify-user.top`)
  - Raw & obfuscated IP-based URLs (IPv4, IPv6, decimal/hex/octal)
  - Punycode/IDN homograph domains (`xn--`)
  - Userinfo `@` deception (`trusted.com@evil.site`)
  - Known URL shorteners (`bit.ly`, `tinyurl.com`, etc.)
  - High-abuse TLDs, excessive hyphens, deep subdomains, non-standard ports, and credential/download lures
- **Google Safe Browsing v4 Integration** *(optional)*: Verifies URLs against Google's threat lists when `GOOGLE_SAFE_BROWSING_API_KEY` is configured.
- **Google Gemini AI Explanations** *(optional)*: Generates plain-language explanations and tailored safety recommendations when `GEMINI_API_KEY` is configured (with a deterministic offline fallback if not set).
- **Transparent Evidence Model**: Clearly separates **Verified Checks** from **Heuristic Patterns**, never fabricates WHOIS/registration dates, and reminds users that HTTPS alone does not guarantee legitimacy.

---

## Architecture

```text
LOCK-IT/
├── frontend/                  # React + TypeScript + Vite + Tailwind CSS + Lucide React
│   ├── src/
│   │   ├── components/        # Dashboard UI cards, gauge, findings, domain inspector
│   │   ├── pages/             # HomePage
│   │   ├── services/          # Typed API client
│   │   ├── types/             # TypeScript interfaces
│   │   └── App.tsx
│   ├── Dockerfile
│   ├── nginx.conf
│   └── package.json
├── backend/                   # Python + FastAPI + Pydantic
│   ├── app/
│   │   ├── routes/            # /api/analyze, /api/samples, /api/health
│   │   ├── services/          # url_analyzer, reputation_checker, ai_analyzer, risk_scorer
│   │   ├── schemas/           # Pydantic request/response contracts
│   │   ├── config.py
│   │   └── main.py
│   ├── tests/
│   ├── Dockerfile
│   └── requirements.txt
├── docker-compose.yml
├── .env.example
└── .gitignore
```

---

## Local Development Setup

### 1. Configure Environment Variables

Copy `.env.example` to `.env` in the repository root and optionally add your API keys:

```bash
cp .env.example .env
```

- `GEMINI_API_KEY` *(optional)*: Enables Google Gemini AI explanations.
- `GOOGLE_SAFE_BROWSING_API_KEY` *(optional)*: Enables Google Safe Browsing v4 threat lookups.

> LOCK-IT works out of the box even without external API keys using its offline lexical/heuristic engine and deterministic explanation fallback.

### 2. Run the Backend (FastAPI)

```bash
cd backend
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
# source .venv/bin/activate

python -m pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

Run backend tests:

```bash
cd backend
pytest -v
```

### 3. Run the Frontend (React + Vite)

```bash
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173` in your browser. Vite proxies `/api/*` requests to `http://localhost:8000`.

---

## Docker / Production Deployment

Build and run both services with Docker Compose:

```bash
docker compose up --build -d
```

- Frontend (Nginx): `http://localhost:3000`
- Backend API (FastAPI): `http://localhost:8000`

---

## Security Principles

- Never claims a website is **100% safe**.
- Treats **HTTPS** strictly as transit encryption, not proof of legitimacy.
- Never fabricates WHOIS, domain age, or reputation records.
- Never exposes API keys in responses, logs, or frontend bundles.
- Never fetches arbitrary user-submitted URLs from the backend.
