from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from threading import Lock
from urllib.parse import urlsplit

_SECRET_PATTERN = re.compile(
    r"(AIza[0-9A-Za-z_-]{16,}|Bearer\s+[A-Za-z0-9._-]+|key=[A-Za-z0-9_-]{10,})",
    re.IGNORECASE,
)

logger = logging.getLogger("lockit.security")
if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


def sanitize_for_log(value: str, max_len: int = 120) -> str:
    """Strip secrets, control chars, and long query payloads before logging."""
    cleaned = re.sub(r"[\r\n\t]+", " ", value).strip()
    cleaned = _SECRET_PATTERN.sub("[REDACTED]", cleaned)
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len] + "..."
    return cleaned


def sanitize_url_for_log(url: str) -> str:
    """Log only scheme and host without query parameters or userinfo credentials."""
    try:
        parsed = urlsplit(url.strip())
        if parsed.hostname:
            return f"{parsed.scheme or 'unknown'}://{parsed.hostname}"
    except Exception:
        pass
    return "[invalid-url]"


@dataclass
class UsageMetrics:
    """Aggregated, privacy-safe API consumption and security event counters."""

    url_scans: int = 0
    ad_scans: int = 0
    chat_requests: int = 0
    rate_limited_requests: int = 0
    ssrf_blocked: int = 0
    upload_rejected: int = 0
    prompt_injections_flagged: int = 0
    external_api_errors: int = 0
    _lock: Lock = field(default_factory=Lock, repr=False)

    def increment(self, field_name: str) -> None:
        with self._lock:
            current = getattr(self, field_name, 0)
            setattr(self, field_name, current + 1)

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return {
                "url_scans": self.url_scans,
                "ad_scans": self.ad_scans,
                "chat_requests": self.chat_requests,
                "rate_limited_requests": self.rate_limited_requests,
                "ssrf_blocked": self.ssrf_blocked,
                "upload_rejected": self.upload_rejected,
                "prompt_injections_flagged": self.prompt_injections_flagged,
                "external_api_errors": self.external_api_errors,
            }

    def reset(self) -> None:
        with self._lock:
            self.url_scans = 0
            self.ad_scans = 0
            self.chat_requests = 0
            self.rate_limited_requests = 0
            self.ssrf_blocked = 0
            self.upload_rejected = 0
            self.prompt_injections_flagged = 0
            self.external_api_errors = 0


security_metrics = UsageMetrics()


def log_security_event(event: str, detail: str = "", severity: str = "warning") -> None:
    """Emit a privacy-safe security monitoring log entry."""
    safe_detail = sanitize_for_log(detail) if detail else ""
    msg = f"event={event}" + (f" detail={safe_detail}" if safe_detail else "")
    if severity == "error":
        logger.error(msg)
    elif severity == "info":
        logger.info(msg)
    else:
        logger.warning(msg)
