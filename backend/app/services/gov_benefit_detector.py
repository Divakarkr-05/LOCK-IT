from __future__ import annotations

import re

from app.schemas.analysis import Finding
from app.services.url_analyzer import UrlAnalysisResult


_GOVERNMENT_REFERENCE = re.compile(
    r"\b(?:government\s+of\s+india|govt\.?\s+of\s+india|"
    r"prime\s+minister(?:\s+narendra\s+modi)?|pm\s+(?:narendra\s+)?modi|narendra\s+modi)\b",
    re.IGNORECASE,
)
_CASH_BENEFIT_CLAIM = re.compile(
    r"\b(?:cash\s+benefit|cash\s+assistance|cash\s+grant|financial\s+assistance|"
    r"government\s+benefit|relief\s+payment|relief\s+fund|direct\s+benefit)\b|"
    r"₹\s?[0-9][0-9,]*(?:\.[0-9]{1,2})?",
    re.IGNORECASE,
)
_MASS_ELIGIBILITY = re.compile(
    r"\b(?:all\s+indian\s+citizens|all\s+citizens|every\s+indian|"
    r"every\s+citizen|all\s+residents|everybody|everyone)\b",
    re.IGNORECASE,
)

# These public suffixes are restricted to eligible government/official entities.
# This is a conservative allowlist, not a complete directory of Indian government sites.
_GOVERNMENT_SUFFIXES = (".gov.in", ".nic.in", ".gov", ".go.in", ".mil.in")
_KNOWN_GOVERNMENT_DOMAINS = {
    "india.gov.in",
    "mygov.in",
    "pmindia.gov.in",
    "uidai.gov.in",
}


def _is_recognized_government_host(host: str) -> bool:
    normalized = host.lower().strip(".")
    return normalized in _KNOWN_GOVERNMENT_DOMAINS or normalized.endswith(_GOVERNMENT_SUFFIXES)


def detect_government_benefit_impersonation(
    message: str,
    url_result: UrlAnalysisResult | None,
) -> list[Finding]:
    """
    Flag broad government cash-benefit claims that are not linked to a recognized
    government domain. The detector is contextual and deliberately does not
    classify a URL as fraudulent based on its TLD alone.
    """
    cleaned = message.strip()
    if not cleaned:
        return []

    government_match = _GOVERNMENT_REFERENCE.search(cleaned)
    benefit_match = _CASH_BENEFIT_CLAIM.search(cleaned)
    eligibility_match = _MASS_ELIGIBILITY.search(cleaned)

    if not (government_match and benefit_match and eligibility_match):
        return []

    destination = None
    if url_result is not None:
        destination = url_result.domain_info.host
        if _is_recognized_government_host(destination):
            return []

    if destination:
        title = "Possible government cash-benefit impersonation"
        description = (
            "This message claims that a government authority is offering money to a broad group of citizens, "
            "but the supplied destination is not on a recognized government domain. This combination is a strong "
            "scam indicator. Do not use the link; verify the scheme independently through an official government portal."
        )
        severity = "critical"
        score_impact = 44
        evidence = (
            f"Government reference: '{government_match.group(0)}'; "
            f"benefit claim: '{benefit_match.group(0)}'; destination host: '{destination}'"
        )
    else:
        title = "Unverified mass government-benefit claim"
        description = (
            "The message promises a cash benefit from a government authority to a broad group of citizens, "
            "but no recognized government destination was available to verify the claim. Confirm it through an "
            "official government portal before sharing information or forwarding the message."
        )
        severity = "high"
        score_impact = 30
        evidence = (
            f"Government reference: '{government_match.group(0)}'; "
            f"benefit claim: '{benefit_match.group(0)}'; broad eligibility: '{eligibility_match.group(0)}'"
        )

    return [
        Finding(
            id="government_cash_benefit_impersonation",
            title=title,
            description=description,
            severity=severity,
            source="HEURISTIC",
            category="government_impersonation",
            score_impact=score_impact,
            evidence=evidence,
        )
    ]
