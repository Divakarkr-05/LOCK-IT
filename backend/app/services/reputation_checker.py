from __future__ import annotations

import httpx

from app.schemas.analysis import ReputationResult
from app.services.security_monitor import log_security_event, security_metrics

SAFE_BROWSING_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"


async def check_url_reputation(
    normalized_url: str,
    api_key: str,
    is_private_or_local: bool = False,
    timeout_seconds: float = 6.0,
) -> ReputationResult:
    """
    Query Google Safe Browsing v4 when API credentials are configured.

    Defense-in-depth: skips private/local URLs if called directly (routes already
    reject them with HTTP 422), and never exposes API keys in URLs, payloads, or errors.
    """
    if is_private_or_local:
        return ReputationResult(
            status="unavailable",
            verified=False,
            threat_types=[],
            summary=(
                "External reputation lookup skipped because this URL points to a private, local, "
                "or non-public network address."
            ),
        )

    cleaned_key = api_key.strip()
    if not cleaned_key:
        return ReputationResult(
            status="unavailable",
            verified=False,
            threat_types=[],
            summary=(
                "Google Safe Browsing API credentials are not configured. Assessment relies on "
                "structural URL heuristics and AI analysis."
            ),
        )

    payload = {
        "client": {"clientId": "lock-it-security-app", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": normalized_url}],
        },
    }

    try:
        async with httpx.AsyncClient(timeout=timeout_seconds) as client:
            response = await client.post(
                SAFE_BROWSING_ENDPOINT,
                headers={
                    "Content-Type": "application/json",
                    "X-Goog-Api-Key": cleaned_key,
                },
                json=payload,
            )

        if response.status_code != 200:
            security_metrics.increment("external_api_errors")
            log_security_event("safe_browsing_http_error", f"status={response.status_code}", severity="error")
            return ReputationResult(
                status="error",
                verified=False,
                threat_types=[],
                summary=(
                    f"Google Safe Browsing lookup returned HTTP {response.status_code}. "
                    "External reputation could not be verified for this request."
                ),
            )

        data = response.json()
        matches = data.get("matches", [])
        if matches:
            threat_types = sorted({str(m.get("threatType", "UNKNOWN")) for m in matches})
            return ReputationResult(
                status="threat_detected",
                verified=True,
                threat_types=threat_types,
                summary=(
                    "Google Safe Browsing flagged this URL under threat categories: "
                    + ", ".join(threat_types)
                    + "."
                ),
            )

        return ReputationResult(
            status="checked_clean",
            verified=True,
            threat_types=[],
            summary=(
                "Google Safe Browsing found no known threat matches at the time of inspection. "
                "Note: Newly created phishing links may not appear in threat lists yet."
            ),
        )
    except httpx.TimeoutException:
        security_metrics.increment("external_api_errors")
        log_security_event("safe_browsing_timeout", "timeout", severity="error")
        return ReputationResult(
            status="error",
            verified=False,
            threat_types=[],
            summary="Google Safe Browsing lookup timed out. External reputation remains unverified.",
        )
    except Exception as exc:
        # Deliberately omit raw exception details to avoid leaking request URLs/keys.
        security_metrics.increment("external_api_errors")
        log_security_event("safe_browsing_exception", f"type={type(exc).__name__}", severity="error")
        return ReputationResult(
            status="error",
            verified=False,
            threat_types=[],
            summary="Google Safe Browsing lookup failed due to a network or service error.",
        )
