from __future__ import annotations

import asyncio

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile

from app.config import Settings, get_settings
from app.schemas.analysis import (
    AnalyzeRequest,
    AnalyzeResponse,
    ChatRequest,
    ChatResponse,
    Finding,
    ReputationResult,
)
from app.services.ad_analyzer import (
    AdValidationError,
    analyze_ad_claims_offline,
    analyze_advertisement_with_ai,
    process_uploaded_image,
)
from app.services.ai_analyzer import generate_ai_assessment
from app.services.chat_assistant import generate_assistant_reply
from app.services.rate_limiter import enforce_endpoint_limits, rate_limiter
from app.services.reputation_checker import check_url_reputation
from app.services.risk_scorer import (
    build_ad_analysis_response,
    build_analysis_response,
    compute_ad_score_and_category,
    compute_score_and_category,
)
from app.services.security_monitor import security_metrics
from app.services.url_analyzer import UrlAnalysisResult, UrlValidationError, analyze_url_patterns

router = APIRouter(prefix="/api", tags=["URL & Advertisement Analysis"])

SAMPLE_URLS = [
    {
        "label": "Real website (GitHub)",
        "url": "https://github.com/login",
        "description": "Legitimate brand website using HTTPS",
    },
    {
        "label": "Fake PayPal text link",
        "url": "https://paypa1-secure-verify.xyz/account/login",
        "description": "Lookalike spelling and urgent login trick",
    },
    {
        "label": "Fake job offer link",
        "url": "https://microsoft-careers-hiring.xyz/offer-letter/verify",
        "description": "Fake company recruitment portal targeting job seekers",
    },
    {
        "label": "Disguised bank link",
        "url": "https://paypal.com.account-update-check.top/signin",
        "description": "Real company name hidden at the front of an unrelated site",
    },
    {
        "label": "Number-only web address",
        "url": "http://93.184.216.34:8080/wallet/verify-seed",
        "description": "Unencrypted HTTP with raw numbers instead of a website name",
    },
    {
        "label": "Shortened link",
        "url": "https://bit.ly/3xSampleLink",
        "description": "Hides where the link actually goes",
    },
]

SAMPLE_ADS = [
    {
        "label": "Fake job offer (Job seekers)",
        "ad_text": "Hiring immediately! Work from home data entry job, no interview required, daily payout! Pay a small refundable registration fee for your offer letter. Message HR on WhatsApp or apply at https://amazon-careers-portal.xyz/apply",
        "claimed_url": "https://amazon-careers-portal.xyz/apply",
        "description": "Upfront registration fee + no interview + fake brand career link",
    },
    {
        "label": "Student giveaway scam",
        "ad_text": "Congratulations Student! You won a free iPhone and scholarship reward! Claim within 24 hours by paying a small fee via gift card at https://app1e-student-grant.top/claim",
        "claimed_url": "https://app1e-student-grant.top/claim",
        "description": "Free prize lure + urgent 24-hour deadline + gift card request",
    },
    {
        "label": "Urgent parcel text (Elders)",
        "ad_text": "DHL Final Notice: Your package is suspended. Verify immediately and enter OTP to reschedule delivery at https://dhl.com.parcel-fee-update.click/confirm",
        "claimed_url": "https://dhl.com.parcel-fee-update.click/confirm",
        "description": "Scary urgent threat + one-time code request + fake link",
    },
    {
        "label": "Crypto investment ad",
        "ad_text": "URGENT! Double your crypto with guaranteed profit and 10x return! Act now, offer ends today. DM to claim at https://binance-airdrop-claim.xyz/wallet",
        "claimed_url": "https://binance-airdrop-claim.xyz/wallet",
        "description": "Guaranteed profit promise + pressure to act fast",
    },
    {
        "label": "Real newsletter offer",
        "ad_text": "Save 20% on GitHub Team annual plans this week. Review official pricing and features at https://github.com/pricing",
        "claimed_url": "https://github.com/pricing",
        "description": "Normal promotion linking to an official website",
    },
]


@router.get("/health")
async def health_check(settings: Settings = Depends(get_settings)) -> dict:
    """Return service status, integration availability (never keys), and anonymized usage metrics."""
    return {
        "status": "ok",
        "service": "LOCK-IT API",
        "integrations": {
            "gemini_ai_configured": bool(settings.gemini_api_key.strip()),
            "safe_browsing_configured": bool(settings.google_safe_browsing_api_key.strip()),
        },
        "usage": security_metrics.snapshot(),
    }


@router.get("/samples")
async def get_sample_urls() -> dict:
    """Return demonstration URLs and advertisement samples covering multiple risk profiles."""
    return {"samples": SAMPLE_URLS, "ad_samples": SAMPLE_ADS}


@router.post("/analyze", response_model=AnalyzeResponse)
async def analyze_url(
    request: Request,
    payload: AnalyzeRequest,
    settings: Settings = Depends(get_settings),
) -> AnalyzeResponse:
    """Validate, inspect, score, and explain the risk of a submitted website URL."""
    enforce_endpoint_limits(request, settings, bucket="url")
    async with rate_limiter.acquire_concurrency_slot(
        is_ai_call=False,
        max_concurrent_requests=settings.max_concurrent_requests,
        max_concurrent_ai_requests=settings.max_concurrent_ai_requests,
    ):
        security_metrics.increment("url_scans")
        try:
            url_result = await asyncio.to_thread(
                analyze_url_patterns,
                payload.url,
                max_length=settings.max_url_length,
                check_dns=settings.enable_dns_ssrf_check,
            )
        except UrlValidationError as exc:
            raise HTTPException(
                status_code=422,
                detail=str(exc),
            ) from exc

        reputation = await check_url_reputation(
            normalized_url=url_result.domain_info.normalized_url,
            api_key=settings.google_safe_browsing_api_key,
            is_private_or_local=url_result.domain_info.is_private_or_local,
            timeout_seconds=settings.api_timeout_seconds,
        )

        risk_score, risk_category, risk_level_badge, warning_signs, score_components = (
            compute_score_and_category(url_result=url_result, reputation=reputation)
        )

        if settings.gemini_api_key.strip():
            rate_limiter.check_and_record_ai_quota(
                bucket="url",
                global_ai_quota=settings.global_daily_ai_quota,
            )
            async with rate_limiter.acquire_ai_slot(
                max_concurrent_ai_requests=settings.max_concurrent_ai_requests,
            ):
                ai_analysis = await generate_ai_assessment(
                    api_key=settings.gemini_api_key,
                    model=settings.gemini_model,
                    risk_score=risk_score,
                    risk_category=risk_category,
                    domain_info=url_result.domain_info,
                    warning_signs=warning_signs,
                    security_observations=url_result.security_observations,
                    reputation=reputation,
                    timeout_seconds=settings.api_timeout_seconds,
                )
        else:
            ai_analysis = await generate_ai_assessment(
                api_key=settings.gemini_api_key,
                model=settings.gemini_model,
                risk_score=risk_score,
                risk_category=risk_category,
                domain_info=url_result.domain_info,
                warning_signs=warning_signs,
                security_observations=url_result.security_observations,
                reputation=reputation,
                timeout_seconds=settings.api_timeout_seconds,
            )

        return build_analysis_response(
            url_result=url_result,
            reputation=reputation,
            ai_analysis=ai_analysis,
            risk_score=risk_score,
            risk_category=risk_category,
            risk_level_badge=risk_level_badge,
            warning_signs=warning_signs,
            score_components=score_components,
        )


@router.post("/analyze-ad", response_model=AnalyzeResponse)
async def analyze_advertisement(
    request: Request,
    ad_text: str = Form(default=""),
    claimed_url: str = Form(default=""),
    image: UploadFile | None = File(default=None),
    settings: Settings = Depends(get_settings),
) -> AnalyzeResponse:
    """
    Analyze an advertisement screenshot image, promotional copy, and optional destination URL
    through LOCK-IT's claim analysis, domain check, and unified intelligence engine.
    """
    enforce_endpoint_limits(request, settings, bucket="ad")
    async with rate_limiter.acquire_concurrency_slot(
        is_ai_call=False,
        max_concurrent_requests=settings.max_concurrent_requests,
        max_concurrent_ai_requests=settings.max_concurrent_ai_requests,
    ):
        security_metrics.increment("ad_scans")
        cleaned_text = ad_text.strip()
        cleaned_url = claimed_url.strip()

        image_bytes: bytes | None = None
        image_mime: str | None = None
        image_filename: str | None = None

        if image is not None and (image.filename or (image.size is not None and image.size > 0)):
            try:
                image_bytes, image_mime, image_filename = await process_uploaded_image(
                    upload=image,
                    max_bytes=settings.max_image_bytes,
                )
            except AdValidationError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc

        if not cleaned_text and not cleaned_url and image_bytes is None:
            raise HTTPException(
                status_code=422,
                detail="Please provide advertisement text, upload a screenshot image, or enter the ad's destination URL.",
            )

        if len(cleaned_text) > 10000:
            raise HTTPException(
                status_code=422,
                detail="Advertisement text exceeds maximum allowed length of 10,000 characters.",
            )

        ad_result = analyze_ad_claims_offline(
            ad_text=cleaned_text,
            claimed_url=cleaned_url or None,
            has_image=image_bytes is not None,
            image_filename=image_filename,
            image_mime=image_mime,
        )

        # Validate explicit claimed_url strictly if user entered one.
        url_result: UrlAnalysisResult | None = None
        if cleaned_url:
            try:
                url_result = await asyncio.to_thread(
                    analyze_url_patterns,
                    cleaned_url,
                    max_length=settings.max_url_length,
                    check_dns=settings.enable_dns_ssrf_check,
                )
            except UrlValidationError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
        elif ad_result.primary_url_to_check:
            try:
                url_result = await asyncio.to_thread(
                    analyze_url_patterns,
                    ad_result.primary_url_to_check,
                    max_length=settings.max_url_length,
                    check_dns=settings.enable_dns_ssrf_check,
                )
            except UrlValidationError:
                url_result = None

        if url_result is not None:
            reputation = await check_url_reputation(
                normalized_url=url_result.domain_info.normalized_url,
                api_key=settings.google_safe_browsing_api_key,
                is_private_or_local=url_result.domain_info.is_private_or_local,
                timeout_seconds=settings.api_timeout_seconds,
            )
        else:
            reputation = ReputationResult(
                status="unavailable",
                verified=False,
                threat_types=[],
                summary="No destination URL was available for Google Safe Browsing verification.",
            )

        # Also inspect up to 2 additional unique extracted URLs in multi-URL ads.
        additional_url_warnings: list[Finding] = []
        primary_seen = {
            u for u in (cleaned_url, ad_result.primary_url_to_check) if u
        }
        if url_result is not None:
            primary_seen.add(url_result.domain_info.normalized_url)
        extra_candidates: list[str] = []
        for candidate in ad_result.extracted_urls:
            if candidate not in primary_seen and candidate not in extra_candidates:
                extra_candidates.append(candidate)
            if len(extra_candidates) >= 2:
                break

        for idx, extra_url in enumerate(extra_candidates, start=2):
            try:
                extra_result = await asyncio.to_thread(
                    analyze_url_patterns,
                    extra_url,
                    max_length=settings.max_url_length,
                    check_dns=settings.enable_dns_ssrf_check,
                )
            except UrlValidationError:
                additional_url_warnings.append(
                    Finding(
                        id=f"ad_blocked_extra_url_{idx}",
                        title=f"Additional ad link (#{idx}) uses a blocked or unsafe target",
                        description=(
                            "Another link embedded inside the advertisement targeted a disallowed scheme, "
                            "private/local address, or invalid destination and was blocked without connecting."
                        ),
                        severity="high",
                        source="VERIFIED",
                        category="ssrf_protection",
                        score_impact=30,
                        evidence=f"Embedded link #{idx} rejected by URL safety validation",
                    )
                )
                continue

            extra_rep = await check_url_reputation(
                normalized_url=extra_result.domain_info.normalized_url,
                api_key=settings.google_safe_browsing_api_key,
                is_private_or_local=extra_result.domain_info.is_private_or_local,
                timeout_seconds=settings.api_timeout_seconds,
            )
            if extra_rep.status == "threat_detected" and reputation.status != "threat_detected":
                reputation = extra_rep
            extra_host = extra_result.domain_info.registrable_domain or extra_result.domain_info.host
            for w in extra_result.warning_signs:
                additional_url_warnings.append(
                    Finding(
                        id=f"extra_url_{idx}_{w.id}",
                        title=f"[Link #{idx}: {extra_host}] {w.title}",
                        description=w.description,
                        severity=w.severity,
                        source=w.source,
                        category=w.category,
                        score_impact=w.score_impact,
                        evidence=w.evidence,
                    )
                )

        if settings.gemini_api_key.strip():
            rate_limiter.check_and_record_ai_quota(
                bucket="ad",
                global_ai_quota=settings.global_daily_ai_quota,
            )
            async with rate_limiter.acquire_ai_slot(
                max_concurrent_ai_requests=settings.max_concurrent_ai_requests,
            ):
                ai_analysis, ai_warnings, ai_tactics, ai_brands, extracted_image_text = (
                    await analyze_advertisement_with_ai(
                        api_key=settings.gemini_api_key,
                        model=settings.gemini_model,
                        ad_text=cleaned_text,
                        image_bytes=image_bytes,
                        image_mime=image_mime,
                        ad_result=ad_result,
                        url_result=url_result,
                        reputation=reputation,
                        timeout_seconds=settings.api_timeout_seconds,
                    )
                )
        else:
            ai_analysis, ai_warnings, ai_tactics, ai_brands, extracted_image_text = (
                await analyze_advertisement_with_ai(
                    api_key=settings.gemini_api_key,
                    model=settings.gemini_model,
                    ad_text=cleaned_text,
                    image_bytes=image_bytes,
                    image_mime=image_mime,
                    ad_result=ad_result,
                    url_result=url_result,
                    reputation=reputation,
                    timeout_seconds=settings.api_timeout_seconds,
                )
            )

        if image_bytes is not None and ai_analysis.status == "completed":
            ad_result.ad_info.image_analyzed_by_ai = True
        if not ad_result.ad_info.text_excerpt and extracted_image_text:
            ad_result.ad_info.text_excerpt = extracted_image_text[:240]
        for tactic in ai_tactics:
            if tactic not in ad_result.ad_info.detected_tactics:
                ad_result.ad_info.detected_tactics.append(tactic)
        for brand in ai_brands:
            if brand not in ad_result.ad_info.claimed_brands:
                ad_result.ad_info.claimed_brands.append(brand)

        risk_score, risk_category, risk_level_badge, warning_signs, score_components = (
            compute_ad_score_and_category(
                ad_result=ad_result,
                url_result=url_result,
                ai_warnings=ai_warnings,
                reputation=reputation,
                additional_url_warnings=additional_url_warnings,
            )
        )

        return build_ad_analysis_response(
            ad_info=ad_result.ad_info,
            ad_observations=ad_result.security_observations,
            url_result=url_result,
            reputation=reputation,
            ai_analysis=ai_analysis,
            risk_score=risk_score,
            risk_category=risk_category,
            risk_level_badge=risk_level_badge,
            warning_signs=warning_signs,
            score_components=score_components,
        )


@router.post("/chat", response_model=ChatResponse)
async def chat_with_assistant(
    request: Request,
    payload: ChatRequest,
    settings: Settings = Depends(get_settings),
) -> ChatResponse:
    """Answer user questions about online safety and the latest scan result."""
    enforce_endpoint_limits(request, settings, bucket="chat")
    async with rate_limiter.acquire_concurrency_slot(
        is_ai_call=True,
        max_concurrent_requests=settings.max_concurrent_requests,
        max_concurrent_ai_requests=settings.max_concurrent_ai_requests,
    ):
        security_metrics.increment("chat_requests")
        return await generate_assistant_reply(
            api_key=settings.gemini_api_key,
            model=settings.gemini_model,
            message=payload.message,
            history=payload.history,
            scan_context=payload.scan_context,
            timeout_seconds=settings.api_timeout_seconds,
        )
