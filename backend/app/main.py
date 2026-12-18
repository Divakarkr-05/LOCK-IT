from __future__ import annotations

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse

from app.config import get_settings
from app.routes.analyze import router as analyze_router
from app.services.security_monitor import log_security_event, security_metrics

settings = get_settings()

app = FastAPI(
    title=settings.app_name,
    description="LOCK-IT — AI-powered website and advertisement security assessment API.",
    version="1.0.0",
    docs_url="/docs" if settings.app_env.lower() != "production" else None,
    redoc_url=None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type"],
)

CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "object-src 'none'"
)


@app.middleware("http")
async def enforce_https_and_security_headers(request: Request, call_next) -> Response:
    settings_provider = app.dependency_overrides.get(get_settings, get_settings)
    current_settings = settings_provider()

    # Enforce HTTPS in production; only trust X-Forwarded-Proto behind a trusted proxy.
    if current_settings.should_enforce_https:
        if current_settings.trust_proxy_headers:
            proto = (
                request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
                or request.url.scheme.lower()
            )
        else:
            proto = request.url.scheme.lower()
        if proto != "https":
            log_security_event("insecure_http_blocked_in_prod", f"path={request.url.path}")
            if request.method in ("GET", "HEAD"):
                https_url = str(request.url.replace(scheme="https"))
                return RedirectResponse(url=https_url, status_code=308)
            return JSONResponse(
                status_code=403,
                content={"detail": "HTTPS is required for this endpoint in production."},
            )

    # Log disallowed CORS origin probes when an explicit Origin header is present
    origin = request.headers.get("origin")
    if origin and origin not in current_settings.cors_origin_list:
        log_security_event("unauthorized_origin_probe", f"origin={origin}")

    response = await call_next(request)
    response.headers["Content-Security-Policy"] = CSP_POLICY
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"

    if current_settings.should_enforce_https:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

    return response


@app.exception_handler(Exception)
async def safe_unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Return a generic, safe error message without leaking stack traces or credentials."""
    security_metrics.increment("external_api_errors")
    log_security_event("unhandled_server_error", f"type={type(exc).__name__} path={request.url.path}", severity="error")
    return JSONResponse(
        status_code=500,
        content={"detail": "An unexpected error occurred while processing your request. Please try again."},
    )


app.include_router(analyze_router)
