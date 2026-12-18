from __future__ import annotations

import math
import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

import tldextract

from app.schemas.analysis import DomainInfo, Finding
from app.services.prompt_guard import redact_secrets
from app.services.security_monitor import log_security_event, sanitize_url_for_log, security_metrics
from app.services.ssrf_guard import SsrfProtectionError, assert_safe_url_target, parse_ip_literal

# Offline PSL extractor so no outbound HTTP requests are ever triggered.
_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

ALLOWED_SCHEMES = {"http", "https"}
BLOCKED_SCHEMES = {
    "javascript",
    "data",
    "vbscript",
    "file",
    "ftp",
    "blob",
    "about",
    "mailto",
    "tel",
}

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "tiny.cc",
    "v.gd",
    "s.id",
    "bl.ink",
    "lnkd.in",
    "trib.al",
    "adf.ly",
    "short.io",
    "qr.ae",
    "youtu.be",
    "amzn.to",
    "fb.me",
}

SUSPICIOUS_TLDS = {
    "zip",
    "mov",
    "xyz",
    "top",
    "click",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "work",
    "support",
    "icu",
    "loan",
    "cam",
    "rest",
    "bar",
    "buzz",
    "cfd",
    "sbs",
    "quest",
    "surf",
    "monster",
    "shop",
    "online",
    "site",
    "club",
}

# Brand name -> official registrable domains (keep focused on high-phishing targets).
PROTECTED_BRANDS: dict[str, set[str]] = {
    "paypal": {"paypal.com", "paypal.me"},
    "google": {"google.com", "google.co.uk", "google.co.in", "gmail.com", "youtube.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com", "azure.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazon.ca"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com", "meta.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "chase": {"chase.com"},
    "bankofamerica": {"bankofamerica.com"},
    "wellsfargo": {"wellsfargo.com"},
    "citibank": {"citi.com", "citibank.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com", "binance.us"},
    "metamask": {"metamask.io"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "github": {"github.com"},
    "gitlab": {"gitlab.com"},
    "dropbox": {"dropbox.com"},
    "linkedin": {"linkedin.com"},
    "adobe": {"adobe.com"},
    "stripe": {"stripe.com"},
    "shopify": {"shopify.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "usps": {"usps.com"},
    "ups": {"ups.com"},
    "coinmarketcap": {"coinmarketcap.com"},
    "okta": {"okta.com"},
    "docusign": {"docusign.com", "docusign.net"},
}

BRAND_LURE_AFFIXES = {
    "my",
    "web",
    "app",
    "online",
    "official",
    "help",
    "care",
    "team",
    "service",
    "services",
    "desk",
    "info",
    "mail",
    "id",
    "cloud",
    "store",
    "shop",
    "careers",
    "career",
    "offer",
    "grant",
    "claim",
    "airdrop",
    "parcel",
    "delivery",
    "notice",
    "fee",
    "bonus",
    "prize",
    "reward",
    "free",
    "win",
    "hr",
    "job",
    "jobs",
    "bank",
    "pay",
    "card",
    "portal",
    "support",
    "verify",
    "secure",
    "security",
    "login",
    "signin",
    "account",
    "update",
    "billing",
    "payment",
    "invoice",
    "wallet",
    "auth",
    "reset",
    "refund",
    "confirm",
    "alert",
    "center",
    "check",
    "track",
    "tracking",
    "express",
    "student",
    "hiring",
}

SENSITIVE_KEYWORDS = {
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "confirm",
    "update",
    "secure",
    "security",
    "account",
    "billing",
    "payment",
    "invoice",
    "wallet",
    "seed",
    "recovery",
    "unlock",
    "suspend",
    "suspended",
    "locked",
    "otp",
    "kyc",
    "password",
    "reset",
    "auth",
    "authenticate",
    "webscr",
    "offer-letter",
    "job-offer",
    "careers-portal",
    "hiring",
    "recruitment",
    "scholarship",
}

DANGEROUS_EXTENSIONS = (
    ".exe",
    ".msi",
    ".scr",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".js",
    ".jar",
    ".apk",
    ".dmg",
    ".iso",
    ".zip",
    ".rar",
    ".7z",
)

HOMOGLYPH_TRANSLATION = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
        "@": "a",
        "$": "s",
    }
)


class UrlValidationError(ValueError):
    """Raised when a submitted URL fails syntax or safety validation."""


@dataclass
class UrlAnalysisResult:
    domain_info: DomainInfo
    warning_signs: list[Finding]
    security_observations: list[Finding]
    is_known_official_brand_domain: bool
    matched_brand_official: str | None


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def _damerau_levenshtein(a: str, b: str) -> int:
    len_a, len_b = len(a), len(b)
    dp = [[0] * (len_b + 1) for _ in range(len_a + 1)]
    for i in range(len_a + 1):
        dp[i][0] = i
    for j in range(len_b + 1):
        dp[0][j] = j

    for i in range(1, len_a + 1):
        for j in range(1, len_b + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if (
                i > 1
                and j > 1
                and a[i - 1] == b[j - 2]
                and a[i - 2] == b[j - 1]
            ):
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + cost)
    return dp[len_a][len_b]


def _normalize_homoglyphs(label: str) -> str:
    lowered = label.lower().translate(HOMOGLYPH_TRANSLATION)
    lowered = lowered.replace("rn", "m").replace("vv", "w").replace("cl", "d")
    return lowered


def _matches_brand_in_sld(brand: str, sld_tokens: list[str], sld_plain: str, sld_homoglyph: str) -> tuple[bool, bool]:
    """
    Detect brand impersonation inside a registrable domain SLD without flagging
    benign English words (e.g., 'startups', 'groups', 'purchase', 'pineapple').

    Returns (matched, via_homoglyph).
    """
    norm_tokens = [_normalize_homoglyphs(tok) for tok in sld_tokens]

    # Exact token match (handles hyphenated domains like paypa1-secure-verify.xyz)
    if brand in sld_tokens:
        return True, False
    if brand in norm_tokens:
        return True, True

    # Exact full SLD match (handles paypa1.com, rnicrosoft.com)
    if sld_plain == brand:
        return True, False
    if sld_homoglyph == brand:
        return True, True

    # Compound affix match: only flag if the remainder outside the brand consists of known lure words
    # (catches paypalsecure, myupslogin, applegrant, while ignoring startups, purchase, pineapple).
    for source_text, is_homoglyph in ((sld_plain, False), (sld_homoglyph, True)):
        if brand not in source_text:
            continue
        start = 0
        while True:
            idx = source_text.find(brand, start)
            if idx == -1:
                break
            prefix = source_text[:idx]
            suffix = source_text[idx + len(brand) :]
            if _is_lure_affix_sequence(prefix) and _is_lure_affix_sequence(suffix):
                return True, is_homoglyph
            start = idx + 1

    return False, False


def _is_lure_affix_sequence(text: str) -> bool:
    """Return True if text is empty or composed purely of concatenated lure/phishing words or digits."""
    if not text:
        return True
    cleaned = re.sub(r"\d+", "", text)
    if not cleaned:
        return True
    # Greedy DP segmentation against BRAND_LURE_AFFIXES.
    n = len(cleaned)
    dp = [False] * (n + 1)
    dp[0] = True
    for i in range(1, n + 1):
        for j in range(max(0, i - 14), i):
            if dp[j] and cleaned[j:i] in BRAND_LURE_AFFIXES:
                dp[i] = True
                break
    return dp[n]


def _find_keyword_hits(text: str, keywords: set[str]) -> list[str]:
    """Match keywords on non-alphanumeric boundaries to avoid substring false positives."""
    hits: set[str] = set()
    for kw in keywords:
        if re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", text):
            hits.add(kw)
    return sorted(hits)


def strip_url_credentials(raw_url: str) -> str:
    """Remove plaintext username/password userinfo from a URL before returning or forwarding it."""
    candidate = raw_url.strip()
    if not candidate or "@" not in candidate:
        return candidate
    has_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", candidate))
    to_parse = candidate if has_scheme else f"https://{candidate}"
    try:
        parsed = urlsplit(to_parse)
    except ValueError:
        return candidate
    if parsed.username is None and parsed.password is None:
        return candidate
    if not parsed.hostname:
        return candidate
    netloc_host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    try:
        port_suffix = f":{parsed.port}" if parsed.port is not None else ""
    except ValueError:
        port_suffix = ""
    sanitized_netloc = f"{netloc_host}{port_suffix}"
    if has_scheme:
        return urlunsplit((parsed.scheme, sanitized_netloc, parsed.path, parsed.query, parsed.fragment))
    path_and_rest = parsed.path or ""
    if parsed.query:
        path_and_rest += f"?{parsed.query}"
    if parsed.fragment:
        path_and_rest += f"#{parsed.fragment}"
    return f"{sanitized_netloc}{path_and_rest}"


def validate_and_normalize_url(
    raw_url: str,
    max_length: int = 2048,
    check_dns: bool = True,
) -> tuple[str, bool, object]:
    """Validate syntax, scheme (HTTP/HTTPS only), and SSRF/DNS safety."""
    candidate = raw_url.strip()
    if not candidate:
        raise UrlValidationError("Please enter a website URL to analyze.")
    if len(candidate) > max_length:
        raise UrlValidationError(f"URL exceeds maximum allowed length of {max_length} characters.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in candidate):
        raise UrlValidationError("URL contains invalid control characters.")
    if any(ch.isspace() for ch in candidate):
        raise UrlValidationError("URL contains whitespace. Please paste a single valid link.")

    scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$", candidate)
    scheme_inferred = False
    if scheme_match:
        scheme = scheme_match.group(1).lower()
        if scheme in BLOCKED_SCHEMES:
            security_metrics.increment("ssrf_blocked")
            log_security_event("blocked_url_scheme", f"scheme={scheme}")
            raise UrlValidationError(
                f"Links using '{scheme}:' are not standard web URLs and can execute scripts or access local files."
            )
        if scheme not in ALLOWED_SCHEMES:
            security_metrics.increment("ssrf_blocked")
            log_security_event("unsupported_url_scheme", f"scheme={scheme}")
            raise UrlValidationError(f"Unsupported URL scheme '{scheme}'. Only http and https web URLs are supported.")
        to_parse = candidate
    else:
        scheme_inferred = True
        to_parse = f"https://{candidate}"

    try:
        parsed = urlsplit(to_parse)
    except ValueError as exc:
        raise UrlValidationError("The submitted string could not be parsed as a valid URL.") from exc

    if not parsed.netloc or not parsed.hostname:
        raise UrlValidationError("URL must include a valid domain name or IP address (e.g., https://example.com).")

    try:
        _ = parsed.port
    except ValueError as exc:
        raise UrlValidationError("URL contains an invalid port number.") from exc

    host = parsed.hostname.rstrip(".").lower()
    if not host:
        raise UrlValidationError("URL hostname cannot be empty.")

    # Basic host validation for non-IP hostnames
    ip_obj = parse_ip_literal(host)
    if ip_obj is None:
        if "." not in host and host != "localhost":
            raise UrlValidationError("Domain name appears incomplete (missing a top-level domain such as .com or .org).")
        if ".." in host or host.startswith("-") or host.endswith("-"):
            raise UrlValidationError("Domain name syntax is malformed.")

    # Reconstruct normalized URL with any userinfo credentials stripped so secrets are never
    # returned in responses or forwarded to Safe Browsing / Gemini.
    netloc_host = f"[{host}]" if ":" in host else host
    port_suffix = f":{parsed.port}" if parsed.port is not None else ""
    normalized_netloc = f"{netloc_host}{port_suffix}"
    normalized_path = parsed.path or "/"
    normalized_url = urlunsplit((parsed.scheme.lower(), normalized_netloc, normalized_path, parsed.query, parsed.fragment))

    # Strict SSRF guard: reject localhost, private, loopback, link-local, metadata, and private-resolving DNS.
    try:
        assert_safe_url_target(normalized_url, check_dns=check_dns)
    except SsrfProtectionError as exc:
        security_metrics.increment("ssrf_blocked")
        log_security_event("ssrf_target_blocked", f"target={sanitize_url_for_log(normalized_url)}")
        raise UrlValidationError(str(exc)) from exc

    return normalized_url, scheme_inferred, parsed


def analyze_url_patterns(
    raw_url: str,
    max_length: int = 2048,
    check_dns: bool = True,
) -> UrlAnalysisResult:
    """Run offline, SSRF-safe lexical, structural, and brand-impersonation analysis on a URL."""
    normalized_url, scheme_inferred, parsed = validate_and_normalize_url(
        raw_url,
        max_length=max_length,
        check_dns=check_dns,
    )

    scheme = parsed.scheme.lower()
    uses_https = scheme == "https" and not scheme_inferred
    host = (parsed.hostname or "").rstrip(".").lower()
    port = parsed.port
    path = parsed.path or "/"
    query = parsed.query or ""
    has_query = bool(query)

    ip_obj = parse_ip_literal(host)
    is_ip_address = ip_obj is not None
    is_private_or_local = False

    extracted = _EXTRACTOR(host) if not is_ip_address else None
    subdomain = extracted.subdomain.lower() if extracted and extracted.subdomain else None
    domain_sld = extracted.domain.lower() if extracted and extracted.domain else None
    tld = extracted.suffix.lower() if extracted and extracted.suffix else None
    registrable_domain = (
        f"{domain_sld}.{tld}" if domain_sld and tld else (host if not is_ip_address else None)
    )

    is_punycode = any(label.startswith("xn--") for label in host.split("."))
    is_url_shortener = bool(registrable_domain and registrable_domain in URL_SHORTENERS)

    warning_signs: list[Finding] = []
    security_observations: list[Finding] = []

    # Check if exact official brand domain
    matched_brand_official: str | None = None
    is_known_official_brand_domain = False
    if registrable_domain:
        for brand, official_domains in PROTECTED_BRANDS.items():
            if registrable_domain in official_domains or host in official_domains:
                is_known_official_brand_domain = True
                matched_brand_official = brand
                break

    # 1. Transport / Scheme observations
    if scheme_inferred:
        security_observations.append(
            Finding(
                id="scheme_inferred",
                title="Web protocol was not specified",
                description=(
                    "You entered a domain without http:// or https://. LOCK-IT normalized it to https:// for "
                    "inspection, so we cannot verify whether the original link used encryption."
                ),
                severity="info",
                source="VERIFIED",
                category="transport",
                score_impact=0,
                evidence=f"Normalized from '{raw_url.strip()}' to '{normalized_url}'",
            )
        )
    elif scheme == "http":
        warning_signs.append(
            Finding(
                id="unencrypted_http",
                title="Unencrypted HTTP connection",
                description=(
                    "This link uses HTTP instead of HTTPS. Data sent to this site (such as passwords or card details) "
                    "is not encrypted in transit and can be intercepted or tampered with."
                ),
                severity="medium",
                source="VERIFIED",
                category="transport",
                score_impact=18,
                evidence=f"Scheme: {scheme}://",
            )
        )
    else:
        security_observations.append(
            Finding(
                id="uses_https",
                title="Uses HTTPS (encrypted transit only)",
                description=(
                    "The link uses HTTPS to encrypt traffic between your browser and the server. Important: HTTPS alone "
                    "does NOT mean a website is trustworthy or legitimate—phishing sites also commonly use HTTPS."
                ),
                severity="info",
                source="VERIFIED",
                category="transport",
                score_impact=0,
                evidence="Scheme: https://",
            )
        )

    # Private, loopback, link-local, and cloud metadata destinations are already rejected
    # with HTTP 422 by validate_and_normalize_url() -> assert_safe_url_target().

    # 2. IP-based URLs
    if is_ip_address:
        is_obfuscated_ip = host != str(ip_obj)
        warning_signs.append(
            Finding(
                id="ip_based_url",
                title="Uses a raw IP address instead of a domain name",
                description=(
                    "Legitimate consumer websites almost always use a registered domain name. Attackers frequently host "
                    "phishing pages or malware on raw IP addresses to evade domain-based checks."
                    + (" The IP address also appears encoded/obfuscated." if is_obfuscated_ip else "")
                ),
                severity="high",
                source="VERIFIED",
                category="ip_address",
                score_impact=34 if is_obfuscated_ip else 28,
                evidence=f"Host IP: {host}" + (f" (resolves to {ip_obj})" if is_obfuscated_ip else ""),
            )
        )

    # 4. Userinfo '@' deception (never include passwords in evidence)
    if parsed.username is not None or parsed.password is not None:
        safe_user = redact_secrets((parsed.username or "")[:60])
        user_hint = f"preceded by '{safe_user}@'" if safe_user else "preceded by '@'"
        cred_note = " (credentials stripped from normalized URL)" if parsed.password is not None else ""
        warning_signs.append(
            Finding(
                id="userinfo_at_symbol",
                title="Deceptive '@' symbol in website address",
                description=(
                    "This URL includes a username/password section before an '@' symbol. Everything before '@' is ignored "
                    "by browsers as the destination—scammers use this trick (e.g. paypal.com@evil.site) to disguise the real host."
                ),
                severity="critical",
                source="VERIFIED",
                category="url_structure",
                score_impact=42,
                evidence=f"Actual destination host is '{host}', {user_hint}{cred_note}",
            )
        )

    # 5. Punycode / IDN Homograph check
    if is_punycode:
        warning_signs.append(
            Finding(
                id="punycode_domain",
                title="Uses Punycode internationalized characters (xn--)",
                description=(
                    "The domain contains encoded non-ASCII characters ('xn--'). While used legitimately for non-English "
                    "scripts, scammers also use lookalike characters from other alphabets (homograph attacks) to mimic famous brands."
                ),
                severity="high",
                source="VERIFIED",
                category="domain_pattern",
                score_impact=26,
                evidence=f"Host contains 'xn--': {host}",
            )
        )

    # 6. URL Shortener check
    if is_url_shortener:
        warning_signs.append(
            Finding(
                id="url_shortener",
                title="Shortened URL hides the real destination",
                description=(
                    f"'{registrable_domain}' is a URL shortener. The final website you would land on is concealed behind a "
                    "redirect. For your protection, LOCK-IT does not blindly follow redirects from shortened links."
                ),
                severity="medium",
                source="HEURISTIC",
                category="shortener",
                score_impact=25,
                evidence=f"Shortener domain: {registrable_domain}",
            )
        )

    # 7. Brand Impersonation & Typosquatting checks (only when not an official domain)
    if not is_known_official_brand_domain and not is_ip_address and domain_sld:
        sld_tokens = [tok for tok in domain_sld.split("-") if tok]
        sld_plain = domain_sld.replace("-", "")
        sld_homoglyph = _normalize_homoglyphs(sld_plain)
        sub_tokens = re.split(r"[.-]", subdomain) if subdomain else []
        sub_joined = (subdomain or "").lower()

        impersonation_detected = False

        for brand, official_domains in PROTECTED_BRANDS.items():
            # 7a. Exact token, exact SLD, or brand+lure compound inside an unrelated registrable domain
            matched_sld, via_homoglyph = _matches_brand_in_sld(
                brand, sld_tokens, sld_plain, sld_homoglyph
            )
            if matched_sld:
                warning_signs.append(
                    Finding(
                        id=f"brand_impersonation_{brand}",
                        title=f"Possible {brand.capitalize()} impersonation in domain name",
                        description=(
                            f"The domain '{registrable_domain}' contains or mimics the brand name '{brand}', "
                            f"but it is NOT an official {brand.capitalize()} domain ({', '.join(sorted(official_domains))})."
                            + (" Lookalike characters (e.g., 0 for o, 1 for l) were detected." if via_homoglyph else "")
                        ),
                        severity="critical",
                        source="HEURISTIC",
                        category="impersonation",
                        score_impact=42,
                        evidence=f"Registrable domain '{registrable_domain}' vs official {', '.join(sorted(official_domains))}",
                    )
                )
                impersonation_detected = True
                break

            # 7b. Brand name placed in subdomain while actual domain is different (e.g. paypal.com.verify-user.xyz)
            if brand in sub_tokens or any(
                re.search(rf"(?<![a-z0-9]){re.escape(official)}(?![a-z0-9])", sub_joined)
                for official in official_domains
            ):
                warning_signs.append(
                    Finding(
                        id=f"subdomain_impersonation_{brand}",
                        title=f"'{brand.capitalize()}' appears in subdomain, not the real domain",
                        description=(
                            f"Attackers often put a trusted brand name in the subdomain ('{subdomain}') while hosting the "
                            f"site on an unrelated domain ('{registrable_domain}'). Always check the domain right before the first '/'."
                        ),
                        severity="critical",
                        source="HEURISTIC",
                        category="impersonation",
                        score_impact=44,
                        evidence=f"Subdomain '{subdomain}' hosted on '{registrable_domain}'",
                    )
                )
                impersonation_detected = True
                break

        # 7c. Typosquatting via Damerau-Levenshtein distance if not already flagged
        if not impersonation_detected:
            for brand, official_domains in PROTECTED_BRANDS.items():
                if len(brand) < 4:
                    continue
                # Compare against individual hyphen-separated tokens and full SLD
                candidates = [sld_plain, sld_homoglyph] + [
                    _normalize_homoglyphs(tok) for tok in domain_sld.split("-") if len(tok) >= 4
                ]
                max_dist = 1 if len(brand) <= 5 else 2
                for cand in candidates:
                    if abs(len(cand) - len(brand)) > max_dist:
                        continue
                    dist = _damerau_levenshtein(cand, brand)
                    if 1 <= dist <= max_dist:
                        warning_signs.append(
                            Finding(
                                id=f"typosquat_{brand}",
                                title=f"Domain looks like a misspelling of '{brand.capitalize()}'",
                                description=(
                                    f"'{registrable_domain}' closely resembles the known brand '{brand}' (typosquatting). "
                                    f"Official domains include: {', '.join(sorted(official_domains))}."
                                ),
                                severity="high",
                                source="HEURISTIC",
                                category="impersonation",
                                score_impact=36,
                                evidence=f"'{domain_sld}' is within edit distance {dist} of '{brand}'",
                            )
                        )
                        impersonation_detected = True
                        break
                if impersonation_detected:
                    break

    # 8. Suspicious TLD
    if tld and tld.split(".")[-1] in SUSPICIOUS_TLDS and not is_known_official_brand_domain:
        top_tld = tld.split(".")[-1]
        warning_signs.append(
            Finding(
                id="suspicious_tld",
                title=f"Uses a high-abuse top-level domain (.{top_tld})",
                description=(
                    f"The '.{top_tld}' domain extension is inexpensive or frequently abused in phishing and scam campaigns. "
                    "While legitimate sites can use it, exercise extra caution before entering credentials or payment details."
                ),
                severity="medium",
                source="HEURISTIC",
                category="domain_pattern",
                score_impact=16,
                evidence=f"TLD: .{top_tld}",
            )
        )

    # 9. Suspicious Subdomain Structure
    if subdomain:
        sub_labels = [lbl for lbl in subdomain.split(".") if lbl]
        if len(sub_labels) >= 3:
            warning_signs.append(
                Finding(
                    id="deep_subdomain_nesting",
                    title="Unusually deep subdomain nesting",
                    description=(
                        f"This URL has {len(sub_labels)} subdomain levels ('{subdomain}'). Phishing links often stack "
                        "multiple subdomains to push the real domain name out of view on mobile screens."
                    ),
                    severity="medium",
                    source="HEURISTIC",
                    category="subdomain",
                    score_impact=15,
                    evidence=f"Subdomains ({len(sub_labels)} levels): {subdomain}",
                )
            )
        sub_hits = _find_keyword_hits(subdomain.lower(), SENSITIVE_KEYWORDS)
        if sub_hits and not is_known_official_brand_domain:
            warning_signs.append(
                Finding(
                    id="sensitive_subdomain_keywords",
                    title="Account or security keywords in subdomain",
                    description=(
                        "The subdomain contains sensitive terms often used in phishing lures to create false urgency or "
                        "mimic login portals."
                    ),
                    severity="medium",
                    source="HEURISTIC",
                    category="subdomain",
                    score_impact=14,
                    evidence=f"Keywords in subdomain '{subdomain}': {', '.join(sub_hits)}",
                )
            )

    # 10. Suspicious Domain Patterns (hyphens, entropy, length)
    if domain_sld and not is_known_official_brand_domain:
        hyphen_count = domain_sld.count("-")
        if hyphen_count >= 3:
            warning_signs.append(
                Finding(
                    id="excessive_hyphens",
                    title="Domain contains many hyphens",
                    description=(
                        f"The main domain name ('{domain_sld}') uses {hyphen_count} hyphens. Multi-word hyphenated domains "
                        "are commonly generated for one-off scam or impersonation pages."
                    ),
                    severity="medium",
                    source="HEURISTIC",
                    category="domain_pattern",
                    score_impact=14,
                    evidence=f"Hyphen count: {hyphen_count} in '{domain_sld}'",
                )
            )
        entropy = _shannon_entropy(domain_sld.replace("-", ""))
        if len(domain_sld) >= 14 and entropy >= 3.7:
            warning_signs.append(
                Finding(
                    id="high_domain_entropy",
                    title="Domain name looks randomly generated",
                    description=(
                        "The main domain string has high character randomness, a pattern often seen in algorithmically "
                        "generated phishing or malware infrastructure."
                    ),
                    severity="medium",
                    source="HEURISTIC",
                    category="domain_pattern",
                    score_impact=15,
                    evidence=f"Domain label '{domain_sld}' (length={len(domain_sld)}, entropy={entropy:.2f})",
                )
            )

    # 11. Unusual URL Structure (ports, length, obfuscation, phishing path keywords, executable downloads)
    if port is not None and port not in (80, 443):
        warning_signs.append(
            Finding(
                id="non_standard_port",
                title=f"Uses non-standard network port ({port})",
                description=(
                    f"Standard websites operate on ports 80 or 443. Port {port} is unusual for normal consumer sites "
                    "and may indicate a temporary server, admin panel, or compromised host."
                ),
                severity="medium",
                source="VERIFIED",
                category="url_structure",
                score_impact=16,
                evidence=f"Explicit port: {port}",
            )
        )

    if len(normalized_url) > 120:
        warning_signs.append(
            Finding(
                id="excessive_url_length",
                title="Unusually long URL",
                description=(
                    f"This URL is {len(normalized_url)} characters long. Long URLs are sometimes used to hide suspicious "
                    "parameters or push the real domain name off screen."
                ),
                severity="low",
                source="VERIFIED",
                category="url_structure",
                score_impact=8 if len(normalized_url) <= 200 else 14,
                evidence=f"Length: {len(normalized_url)} characters",
            )
        )

    if "%25" in normalized_url or normalized_url.count("%") >= 8:
        warning_signs.append(
            Finding(
                id="obfuscated_encoding",
                title="Heavy or nested URL character encoding",
                description=(
                    "The URL contains extensive percent-encoding, which can be used to obscure destinations or bypass "
                    "simple text filters."
                ),
                severity="medium",
                source="VERIFIED",
                category="url_structure",
                score_impact=14,
                evidence=f"Percent-encoded sequences count: {normalized_url.count('%')}",
            )
        )

    lowered_path_query = f"{path}?{query}".lower()
    path_kw_hits = _find_keyword_hits(lowered_path_query, SENSITIVE_KEYWORDS)
    if path_kw_hits and not is_known_official_brand_domain:
        warning_signs.append(
            Finding(
                id="phishing_path_keywords",
                title="Sensitive credential or payment terms in URL path/query",
                description=(
                    "The URL path or parameters reference account verification, login, or payment actions. Combine this "
                    "with an unfamiliar domain and treat with heightened caution."
                ),
                severity="low" if len(path_kw_hits) == 1 else "medium",
                source="HEURISTIC",
                category="url_structure",
                score_impact=10 if len(path_kw_hits) == 1 else 16,
                evidence=f"Detected terms: {', '.join(path_kw_hits[:6])}",
            )
        )

    lowered_path = path.lower()
    if any(lowered_path.endswith(ext) for ext in DANGEROUS_EXTENSIONS):
        matched_ext = next(ext for ext in DANGEROUS_EXTENSIONS if lowered_path.endswith(ext))
        warning_signs.append(
            Finding(
                id="downloadable_executable_or_archive",
                title=f"Links directly to a downloadable file ({matched_ext})",
                description=(
                    f"This URL points directly to a '{matched_ext}' file rather than a standard webpage. Downloading and "
                    "opening unexpected executables, scripts, or archives is a common malware delivery method."
                ),
                severity="high",
                source="VERIFIED",
                category="url_structure",
                score_impact=26,
                evidence=f"Path ends with '{matched_ext}'",
            )
        )

    # 12. Positive / Contextual Observation for known official domain
    if is_known_official_brand_domain and matched_brand_official:
        security_observations.append(
            Finding(
                id="official_brand_domain_match",
                title=f"Domain matches official {matched_brand_official.capitalize()} domain list",
                description=(
                    f"'{registrable_domain}' matches a known official domain for {matched_brand_official.capitalize()}. "
                    "Still verify you were not redirected by a compromised extension or email link."
                ),
                severity="info",
                source="HEURISTIC",
                category="impersonation",
                score_impact=0,
                evidence=f"Matched domain: {registrable_domain}",
            )
        )

    security_observations.append(
        Finding(
            id="no_live_fetch_ssrf_safe",
            title="Analyzed safely without visiting the target URL",
            description=(
                "LOCK-IT inspected the link structure without fetching the remote webpage or executing scripts, "
                "preventing accidental triggers, tracking pixels, or unsafe redirects."
            ),
            severity="info",
            source="VERIFIED",
            category="ssrf_protection",
            score_impact=0,
            evidence="Zero outbound connections made to target host",
        )
    )

    domain_info = DomainInfo(
        submitted_url=strip_url_credentials(raw_url.strip()),
        normalized_url=normalized_url,
        scheme=scheme,
        scheme_inferred=scheme_inferred,
        uses_https=uses_https,
        host=host,
        registrable_domain=registrable_domain,
        subdomain=subdomain,
        tld=tld,
        port=port,
        path=path,
        has_query=has_query,
        is_ip_address=is_ip_address,
        is_private_or_local=is_private_or_local,
        is_punycode=is_punycode,
        is_url_shortener=is_url_shortener,
        registration_data_note=(
            "Domain registration age, registrar, and WHOIS records are not queried by this offline analyzer; "
            "no registration dates or ownership claims are assumed or fabricated."
        ),
    )

    return UrlAnalysisResult(
        domain_info=domain_info,
        warning_signs=warning_signs,
        security_observations=security_observations,
        is_known_official_brand_domain=is_known_official_brand_domain,
        matched_brand_official=matched_brand_official,
    )
