from __future__ import annotations

from datetime import datetime, timezone

from app.schemas.analysis import (
    AdInfo,
    AiAnalysisResult,
    AnalyzeResponse,
    EvidenceSummary,
    Finding,
    ReputationResult,
    RiskCategory,
    RiskLevelBadge,
    ScoreComponent,
)
from app.services.ad_analyzer import AdAnalysisResult
from app.services.url_analyzer import UrlAnalysisResult

SAFETY_DISCLAIMER = (
    "No automated tool can guarantee a website or advertisement is 100% safe. HTTPS encryption only protects "
    "data in transit and does not prove legitimacy. Always verify offers and logins through official websites."
)


def _aggregate_findings_and_reputation(
    initial_warnings: list[Finding],
    reputation: ReputationResult,
) -> tuple[int, list[Finding], list[ScoreComponent]]:
    """Shared scoring core that sums warning impacts, adds Safe Browsing hits, and enforces >=5 baseline."""
    warning_signs = list(initial_warnings)
    score_components: list[ScoreComponent] = []
    raw_score = 0

    for finding in warning_signs:
        if finding.score_impact > 0:
            raw_score += finding.score_impact
            score_components.append(
                ScoreComponent(
                    label=finding.title,
                    points=finding.score_impact,
                    source=finding.source,
                )
            )

    if reputation.status == "threat_detected":
        threat_points = 75
        raw_score += threat_points
        warning_signs.insert(
            0,
            Finding(
                id="safe_browsing_threat_match",
                title="Flagged by Google Safe Browsing threat database",
                description=reputation.summary,
                severity="critical",
                source="VERIFIED",
                category="reputation",
                score_impact=threat_points,
                evidence=", ".join(reputation.threat_types) or "Threat match",
            ),
        )
        score_components.insert(
            0,
            ScoreComponent(
                label="Google Safe Browsing threat match",
                points=threat_points,
                source="VERIFIED",
            ),
        )

    # Never report 0/100 to avoid implying "100% safe".
    baseline_points = 5
    if raw_score == 0:
        raw_score = baseline_points
        score_components.append(
            ScoreComponent(
                label="Baseline residual uncertainty (no site or ad is 100% risk-free)",
                points=baseline_points,
                source="HEURISTIC",
            )
        )

    return max(5, min(100, raw_score)), warning_signs, score_components


def _append_reputation_observation(
    observations: list[Finding],
    reputation: ReputationResult,
) -> list[Finding]:
    result = list(observations)
    if reputation.status == "checked_clean":
        result.insert(
            0,
            Finding(
                id="safe_browsing_clean",
                title="No match in Google Safe Browsing threat lists",
                description=reputation.summary,
                severity="info",
                source="VERIFIED",
                category="reputation",
                score_impact=0,
                evidence="Verified via Google Safe Browsing v4",
            ),
        )
    elif reputation.status in ("unavailable", "error"):
        result.append(
            Finding(
                id="safe_browsing_unverified",
                title="External threat-list verification unavailable",
                description=reputation.summary,
                severity="info",
                source="VERIFIED",
                category="reputation",
                score_impact=0,
                evidence=f"Status: {reputation.status}",
            )
        )
    return result


def compute_score_and_category(
    url_result: UrlAnalysisResult,
    reputation: ReputationResult,
) -> tuple[int, RiskCategory, RiskLevelBadge, list[Finding], list[ScoreComponent]]:
    """Compute transparent 0-100 risk score and final category for a submitted URL."""
    final_score, warning_signs, score_components = _aggregate_findings_and_reputation(
        url_result.warning_signs, reputation
    )
    info = url_result.domain_info

    if reputation.status == "threat_detected":
        final_score = max(final_score, 90)
        category: RiskCategory = "HIGH RISK"
        badge: RiskLevelBadge = "high"
    elif final_score >= 60:
        category = "HIGH RISK"
        badge = "high"
    elif (
        not url_result.is_known_official_brand_domain
        and any(finding.id == "suspicious_tld" for finding in warning_signs)
    ):
        # A clean threat-list lookup only means no known match was found; it
        # does not establish that an unfamiliar high-abuse-TLD domain is genuine.
        final_score = max(final_score, 35)
        category = "UNABLE TO VERIFY"
        badge = "unknown"
    elif info.is_url_shortener:
        final_score = max(final_score, 45)
        category = "UNABLE TO VERIFY"
        badge = "unknown"
    elif final_score >= 30:
        category = "SUSPICIOUS"
        badge = "medium"
    elif not reputation.verified and not url_result.is_known_official_brand_domain:
        # Missing reputation evidence is not a clean bill of health. Keep known
        # official domains usable, but label unfamiliar destinations unverifiable.
        final_score = max(final_score, 35)
        category = "UNABLE TO VERIFY"
        badge = "unknown"
    else:
        category = "LIKELY LEGITIMATE"
        badge = "low"

    return final_score, category, badge, warning_signs, score_components


def compute_ad_score_and_category(
    ad_result: AdAnalysisResult,
    url_result: UrlAnalysisResult | None,
    ai_warnings: list[Finding],
    reputation: ReputationResult,
) -> tuple[int, RiskCategory, RiskLevelBadge, list[Finding], list[ScoreComponent]]:
    """Compute unified 0-100 risk score and category for an advertisement (image/text + optional URL)."""
    combined_warnings = list(ad_result.warning_signs)
    if url_result:
        combined_warnings.extend(url_result.warning_signs)
    combined_warnings.extend(ai_warnings)

    final_score, warning_signs, score_components = _aggregate_findings_and_reputation(
        combined_warnings, reputation
    )

    if reputation.status == "threat_detected":
        final_score = max(final_score, 90)
        category: RiskCategory = "HIGH RISK"
        badge: RiskLevelBadge = "high"
    elif final_score >= 60:
        category = "HIGH RISK"
        badge = "high"
    elif (
        url_result
        and not url_result.is_known_official_brand_domain
        and any(finding.id == "suspicious_tld" for finding in url_result.warning_signs)
    ):
        final_score = max(final_score, 35)
        category = "UNABLE TO VERIFY"
        badge = "unknown"
    elif url_result and url_result.domain_info.is_url_shortener:
        final_score = max(final_score, 45)
        category = "UNABLE TO VERIFY"
        badge = "unknown"
    elif final_score >= 30:
        category = "SUSPICIOUS"
        badge = "medium"
    elif (
        url_result
        and not url_result.is_known_official_brand_domain
        and any(finding.id == "suspicious_tld" for finding in url_result.warning_signs)
    ):
        # Unfamiliar high-abuse TLDs remain unverified even when the external
        # threat list has no known match.
        final_score = max(final_score, 35)
        category = "UNABLE TO VERIFY"
        badge = "unknown"
    elif (
        url_result
        and not reputation.verified
        and not url_result.is_known_official_brand_domain
    ):
        final_score = max(final_score, 35)
        category = "UNABLE TO VERIFY"
        badge = "unknown"
    elif ad_result.ad_info.has_image and not ad_result.ad_info.image_analyzed_by_ai:
        final_score = max(final_score, 35)
        category = "UNABLE TO VERIFY"
        badge = "unknown"
    else:
        category = "LIKELY LEGITIMATE"
        badge = "low"

    return final_score, category, badge, warning_signs, score_components


def build_analysis_response(
    url_result: UrlAnalysisResult,
    reputation: ReputationResult,
    ai_analysis: AiAnalysisResult,
    risk_score: int,
    risk_category: RiskCategory,
    risk_level_badge: RiskLevelBadge,
    warning_signs: list[Finding],
    score_components: list[ScoreComponent],
) -> AnalyzeResponse:
    """Assemble the complete, explainable AnalyzeResponse payload for URL analysis."""
    info = url_result.domain_info
    host_label = info.registrable_domain or info.host

    security_observations = _append_reputation_observation(url_result.security_observations, reputation)

    verified_checks: list[str] = [
        f"Parsed and normalized URL structure safely without connecting to '{info.host}'.",
        f"Inspected transport scheme ({info.scheme}://)"
        + (" — inferred https:// because no protocol was provided." if info.scheme_inferred else "."),
    ]
    if reputation.verified:
        verified_checks.append(f"Google Safe Browsing v4 lookup completed ({reputation.status}).")

    heuristic_checks: list[str] = [
        "Evaluated domain spelling and subdomains for brand impersonation and typosquatting.",
        "Checked for raw/obfuscated IP addresses, Punycode (xn--), URL shorteners, and high-abuse TLDs.",
        "Scanned path, query, port, and userinfo (@) for phishing or deceptive structures.",
    ]

    unverified_gaps: list[str] = [
        "Domain registration date, WHOIS ownership, and SSL certificate issuer were not queried.",
        "Live webpage content and JavaScript behavior were intentionally not fetched to prevent SSRF and drive-by exposure.",
    ]
    if not reputation.verified:
        unverified_gaps.insert(0, f"Google Safe Browsing external reputation check was not verified ({reputation.status}).")
    if info.is_url_shortener:
        unverified_gaps.insert(0, "Final redirect destination behind the URL shortener was not expanded.")

    headlines = {
        "LIKELY LEGITIMATE": f"{host_label} shows low structural risk signals",
        "SUSPICIOUS": f"{host_label} shows suspicious patterns — proceed with caution",
        "HIGH RISK": f"High risk detected for {host_label} — avoid sharing data",
        "UNABLE TO VERIFY": f"Unable to fully verify {host_label} — destination or reputation unconfirmed",
    }

    recommended_actions = list(ai_analysis.recommended_actions) or [
        "Verify the exact domain name before entering any credentials or payment details.",
        "Type trusted organization websites manually instead of clicking unexpected links.",
    ]

    return AnalyzeResponse(
        analysis_mode="url",
        risk_score=risk_score,
        risk_category=risk_category,
        risk_level_badge=risk_level_badge,
        headline=headlines[risk_category],
        summary=ai_analysis.plain_language_summary,
        safety_disclaimer=SAFETY_DISCLAIMER,
        domain_info=info,
        ad_info=None,
        warning_signs=warning_signs,
        security_observations=security_observations,
        reputation=reputation,
        ai_analysis=ai_analysis,
        evidence=EvidenceSummary(
            verified_checks=verified_checks,
            heuristic_checks=heuristic_checks,
            unverified_gaps=unverified_gaps,
            score_breakdown=score_components,
        ),
        recommended_actions=recommended_actions,
        analyzed_at=datetime.now(timezone.utc).isoformat(),
    )


def build_ad_analysis_response(
    ad_info: AdInfo,
    ad_observations: list[Finding],
    url_result: UrlAnalysisResult | None,
    reputation: ReputationResult,
    ai_analysis: AiAnalysisResult,
    risk_score: int,
    risk_category: RiskCategory,
    risk_level_badge: RiskLevelBadge,
    warning_signs: list[Finding],
    score_components: list[ScoreComponent],
) -> AnalyzeResponse:
    """Assemble the unified AnalyzeResponse payload for Advertisement image/text analysis."""
    combined_observations = list(ad_observations)
    if url_result:
        combined_observations.extend(url_result.security_observations)
    combined_observations = _append_reputation_observation(combined_observations, reputation)

    verified_checks: list[str] = []
    if ad_info.has_image:
        verified_checks.append(
            f"Validated uploaded screenshot ({ad_info.image_mime_type}) in memory without writing to disk."
        )
    if url_result:
        verified_checks.append(
            f"Safely parsed embedded/claimed URL '{url_result.domain_info.normalized_url}' without fetching the site."
        )
    if reputation.verified:
        verified_checks.append(f"Google Safe Browsing v4 lookup completed ({reputation.status}).")
    if not verified_checks:
        verified_checks.append("Processed advertisement copy safely in memory without opening external links.")

    heuristic_checks: list[str] = [
        "Scanned advertisement claims for unrealistic returns/prizes, urgency pressure, bait pricing, and risky payment requests.",
        "Checked for brand claims paired with free webmail addresses or off-platform chat channels.",
    ]
    if url_result:
        heuristic_checks.append("Evaluated the ad's destination URL for brand impersonation, typosquatting, and risky structures.")

    unverified_gaps: list[str] = [
        "Merchant business registration, fulfillment history, and third-party customer reviews were not queried.",
    ]
    if ad_info.has_image and not ad_info.image_analyzed_by_ai:
        unverified_gaps.insert(
            0,
            "Uploaded screenshot image was not visually inspected because Gemini AI credentials are unavailable or errored.",
        )
    if url_result and not reputation.verified:
        unverified_gaps.insert(
            0,
            f"Google Safe Browsing external reputation check on the ad link was not verified ({reputation.status}).",
        )
    elif not url_result:
        unverified_gaps.append("No destination URL was provided or extracted for domain/reputation verification.")

    headlines = {
        "LIKELY LEGITIMATE": "Advertisement shows low fraud signals in available text/links",
        "SUSPICIOUS": "Suspicious advertisement claims detected — verify before acting",
        "HIGH RISK": "High-risk scam indicators detected in advertisement",
        "UNABLE TO VERIFY": "Unable to fully verify advertisement — visual or link verification incomplete",
    }

    recommended_actions = list(ai_analysis.recommended_actions) or [
        "Verify the advertiser independently through their official website before paying or sharing data.",
        "Never send gift cards, crypto, or one-time passcodes in response to an advertisement.",
    ]

    return AnalyzeResponse(
        analysis_mode="advertisement",
        risk_score=risk_score,
        risk_category=risk_category,
        risk_level_badge=risk_level_badge,
        headline=headlines[risk_category],
        summary=ai_analysis.plain_language_summary,
        safety_disclaimer=SAFETY_DISCLAIMER,
        domain_info=url_result.domain_info if url_result else None,
        ad_info=ad_info,
        warning_signs=warning_signs,
        security_observations=combined_observations,
        reputation=reputation,
        ai_analysis=ai_analysis,
        evidence=EvidenceSummary(
            verified_checks=verified_checks,
            heuristic_checks=heuristic_checks,
            unverified_gaps=unverified_gaps,
            score_breakdown=score_components,
        ),
        recommended_actions=recommended_actions,
        analyzed_at=datetime.now(timezone.utc).isoformat(),
    )
