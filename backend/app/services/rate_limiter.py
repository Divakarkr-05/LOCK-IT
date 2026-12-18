from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import time
from collections import defaultdict, deque
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from threading import Lock

from fastapi import HTTPException, Request

from app.config import Settings
from app.services.security_monitor import log_security_event, security_metrics

DAY_SECONDS = 86400.0
MAX_TRACKED_IP_KEYS = 10000


def _anonymize_ip_for_log(client_ip: str) -> str:
    """Return a short non-reversible hash for rate-limit log correlation without storing raw IPs."""
    return hashlib.sha256(client_ip.encode("utf-8", errors="ignore")).hexdigest()[:12]


def _validate_ip_token(raw: str) -> str | None:
    candidate = raw.strip()
    if not candidate:
        return None
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


class RateLimitAndQuotaManager:
    """
    In-memory per-IP sliding-window rate limiter, global daily quota guard,
    and async request concurrency limiter.
    """

    def __init__(self) -> None:
        self._lock = Lock()
        self._ip_windows: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._global_scans: deque[float] = deque()
        self._global_ai: deque[float] = deque()
        self._active_requests = 0
        self._active_ai_requests = 0

    def reset(self) -> None:
        with self._lock:
            self._ip_windows.clear()
            self._global_scans.clear()
            self._global_ai.clear()
            self._active_requests = 0
            self._active_ai_requests = 0

    @staticmethod
    def extract_client_ip(request: Request, trust_proxy_headers: bool) -> str:
        if trust_proxy_headers:
            forwarded = request.headers.get("x-forwarded-for", "")
            if forwarded:
                # Use rightmost valid hop so client-spoofed leftmost entries cannot bypass limits.
                for token in reversed(forwarded.split(",")):
                    valid_ip = _validate_ip_token(token)
                    if valid_ip is not None:
                        return valid_ip
            real_ip = _validate_ip_token(request.headers.get("x-real-ip", ""))
            if real_ip is not None:
                return real_ip
        return request.client.host if request.client else "unknown"

    def _prune_deque(self, dq: deque[float], cutoff: float) -> None:
        while dq and dq[0] <= cutoff:
            dq.popleft()

    def _evict_if_over_capacity(self, window_cutoff: float) -> None:
        if len(self._ip_windows) <= MAX_TRACKED_IP_KEYS:
            return
        # First drop stale/empty keys.
        stale_keys = [
            k for k, v in self._ip_windows.items() if not v or v[-1] <= window_cutoff
        ]
        for stale in stale_keys:
            del self._ip_windows[stale]
        # If still over cap during an active distributed flood, evict oldest-activity entries.
        if len(self._ip_windows) > MAX_TRACKED_IP_KEYS:
            overflow = len(self._ip_windows) - MAX_TRACKED_IP_KEYS
            oldest_keys = sorted(
                self._ip_windows.keys(),
                key=lambda k: self._ip_windows[k][-1] if self._ip_windows[k] else 0.0,
            )[:overflow]
            for old_key in oldest_keys:
                del self._ip_windows[old_key]

    def check_and_record(
        self,
        *,
        bucket: str,
        client_ip: str,
        per_ip_limit: int,
        window_seconds: int,
        is_ai_call: bool,
        global_scan_quota: int,
        global_ai_quota: int,
    ) -> None:
        now = time.monotonic()
        window_cutoff = now - window_seconds
        day_cutoff = now - DAY_SECONDS

        with self._lock:
            key = (bucket, client_ip)
            ip_dq = self._ip_windows[key]
            self._prune_deque(ip_dq, window_cutoff)
            if len(ip_dq) >= per_ip_limit:
                retry_after = max(1, int(window_seconds - (now - ip_dq[0])))
                security_metrics.increment("rate_limited_requests")
                log_security_event(
                    "rate_limit_exceeded",
                    f"bucket={bucket} client={_anonymize_ip_for_log(client_ip)}",
                )
                raise HTTPException(
                    status_code=429,
                    detail="Too many requests from your connection. Please wait a moment and try again.",
                    headers={"Retry-After": str(retry_after)},
                )

            if is_ai_call:
                self._prune_deque(self._global_ai, day_cutoff)
                if len(self._global_ai) >= global_ai_quota:
                    security_metrics.increment("rate_limited_requests")
                    log_security_event("global_ai_quota_exceeded", f"bucket={bucket}")
                    raise HTTPException(
                        status_code=429,
                        detail="Daily AI assistant usage capacity has been reached. Please try again later.",
                        headers={"Retry-After": "3600"},
                    )
            else:
                self._prune_deque(self._global_scans, day_cutoff)
                if len(self._global_scans) >= global_scan_quota:
                    security_metrics.increment("rate_limited_requests")
                    log_security_event("global_scan_quota_exceeded", f"bucket={bucket}")
                    raise HTTPException(
                        status_code=429,
                        detail="Daily scanning capacity has been reached. Please try again later.",
                        headers={"Retry-After": "3600"},
                    )

            ip_dq.append(now)
            if is_ai_call:
                self._global_ai.append(now)
            else:
                self._global_scans.append(now)

            self._evict_if_over_capacity(window_cutoff)

    def check_and_record_ai_quota(self, *, bucket: str, global_ai_quota: int) -> None:
        """Charge an outbound Gemini AI call on non-chat endpoints against the global daily AI quota."""
        now = time.monotonic()
        day_cutoff = now - DAY_SECONDS
        with self._lock:
            self._prune_deque(self._global_ai, day_cutoff)
            if len(self._global_ai) >= global_ai_quota:
                security_metrics.increment("rate_limited_requests")
                log_security_event("global_ai_quota_exceeded", f"bucket={bucket}")
                raise HTTPException(
                    status_code=429,
                    detail="Daily AI usage capacity has been reached. Please try again later.",
                    headers={"Retry-After": "3600"},
                )
            self._global_ai.append(now)

    @asynccontextmanager
    async def acquire_concurrency_slot(
        self,
        *,
        is_ai_call: bool,
        max_concurrent_requests: int,
        max_concurrent_ai_requests: int,
    ) -> AsyncIterator[None]:
        with self._lock:
            if self._active_requests >= max_concurrent_requests:
                security_metrics.increment("rate_limited_requests")
                log_security_event("concurrency_limit_exceeded", "scope=global")
                raise HTTPException(
                    status_code=429,
                    detail="Server is busy handling checks right now. Please try again in a few seconds.",
                    headers={"Retry-After": "5"},
                )
            if is_ai_call and self._active_ai_requests >= max_concurrent_ai_requests:
                security_metrics.increment("rate_limited_requests")
                log_security_event("concurrency_limit_exceeded", "scope=ai")
                raise HTTPException(
                    status_code=429,
                    detail="AI assistant is handling several requests right now. Please try again in a few seconds.",
                    headers={"Retry-After": "5"},
                )
            self._active_requests += 1
            if is_ai_call:
                self._active_ai_requests += 1

        try:
            await asyncio.sleep(0)
            yield
        finally:
            with self._lock:
                self._active_requests = max(0, self._active_requests - 1)
                if is_ai_call:
                    self._active_ai_requests = max(0, self._active_ai_requests - 1)

    @asynccontextmanager
    async def acquire_ai_slot(self, *, max_concurrent_ai_requests: int) -> AsyncIterator[None]:
        """Acquire an AI-only concurrency slot when already holding a global request slot."""
        with self._lock:
            if self._active_ai_requests >= max_concurrent_ai_requests:
                security_metrics.increment("rate_limited_requests")
                log_security_event("concurrency_limit_exceeded", "scope=ai")
                raise HTTPException(
                    status_code=429,
                    detail="AI analysis is handling several requests right now. Please try again in a few seconds.",
                    headers={"Retry-After": "5"},
                )
            self._active_ai_requests += 1

        try:
            await asyncio.sleep(0)
            yield
        finally:
            with self._lock:
                self._active_ai_requests = max(0, self._active_ai_requests - 1)


rate_limiter = RateLimitAndQuotaManager()


def enforce_endpoint_limits(
    request: Request,
    settings: Settings,
    bucket: str,
) -> tuple[int, bool]:
    """Validate per-IP rate limits and global quotas for the specified endpoint bucket."""
    client_ip = rate_limiter.extract_client_ip(request, settings.trust_proxy_headers)
    if bucket == "url":
        per_ip_limit = settings.url_rate_limit_per_ip
        is_ai_call = False
    elif bucket == "ad":
        per_ip_limit = settings.ad_rate_limit_per_ip
        is_ai_call = False
    else:
        per_ip_limit = settings.chat_rate_limit_per_ip
        is_ai_call = True

    rate_limiter.check_and_record(
        bucket=bucket,
        client_ip=client_ip,
        per_ip_limit=per_ip_limit,
        window_seconds=settings.rate_limit_window_seconds,
        is_ai_call=is_ai_call,
        global_scan_quota=settings.global_daily_scan_quota,
        global_ai_quota=settings.global_daily_ai_quota,
    )
    return per_ip_limit, is_ai_call
