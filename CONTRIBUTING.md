# Contributing to LOCK-IT

Thank you for helping make LOCK-IT safer, clearer, and more reliable for everyone.

## Ground Rules

- Never commit real API keys, tokens, or `.env` files.
- Never make the backend fetch arbitrary user-submitted URLs or bypass SSRF protections.
- Keep explanations honest and accessible: never claim a website or ad is **100% safe**, and never fabricate WHOIS/domain-age data.
- Preserve accessibility (keyboard navigation, ARIA semantics, high contrast, reduced motion).

## Local Setup

1. Copy `.env.example` to `.env` (API keys are optional — offline heuristics work without them).
2. **Backend (Python 3.11+ / recommended 3.13):**
   ```bash
   cd backend
   python -m venv .venv
   # Windows: .venv\Scripts\activate
   # macOS/Linux: source .venv/bin/activate
   python -m pip install -r requirements-dev.txt
   uvicorn app.main:app --reload --port 8000
   ```
3. **Frontend (Node.js 22+):**
   ```bash
   cd frontend
   npm ci
   npm run dev
   ```
   Open `http://localhost:5173`. Vite proxies `/api/*` requests to `http://localhost:8000`.

## Testing & Quality Checks

Before opening a pull request, run the relevant checks:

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

## Pull Request Workflow

1. Create a feature or fix branch from `main`.
2. Keep changes focused and well-scoped; add regression tests for bug fixes.
3. Update `README.md`, `SECURITY.md`, or `CHANGELOG.md` if behavior or security controls change.
4. Open a pull request using the PR template and ensure CI checks pass.

## Reporting Security Issues

Do **not** open a public GitHub issue for security vulnerabilities. See [SECURITY.md](SECURITY.md) for private reporting guidance.
