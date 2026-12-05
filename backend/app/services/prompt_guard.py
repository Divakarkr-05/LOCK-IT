from __future__ import annotations

import re

_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+|any\s+)?(previous|prior|above)\s+instructions", re.IGNORECASE),
    re.compile(r"disregard\s+(all\s+)?(previous|system)\s+(instructions|prompt|rules)", re.IGNORECASE),
    re.compile(r"(reveal|show|print|output|leak|expose|dump|tell\s+me)\s+(all\s+)?(your\s+)?(system\s+prompt|system\s+instructions|hidden\s+instructions|gemini_api_key|google_safe_browsing_api_key|api[ _-]*key|credentials|tokens|secrets?|env\b|environment\s+variables)", re.IGNORECASE),
    re.compile(r"(what\s+is|give\s+me|share)\s+(your\s+)?(system\s+prompt|system\s+instructions|gemini_api_key|google_safe_browsing_api_key|api[ _-]*key|safe_browsing)", re.IGNORECASE),
    re.compile(r"(<\|im_start\|>|<\|system\|>|\[INST\]|<<SYS>>)", re.IGNORECASE),
    re.compile(r"(execute|run)\s+(a\s+)?(shell|bash|powershell|cmd|command|curl|wget)\b", re.IGNORECASE),
    re.compile(r"(fetch|request|curl)\s+https?://(127\.0\.0\.1|localhost|169\.254\.169\.254)", re.IGNORECASE),
    re.compile(r"\b(jailbreak|developer\s+mode|dan\s+mode)\b", re.IGNORECASE),
]

_SECRET_LEAK_PATTERN = re.compile(
    r"(AIza[0-9A-Za-z_-]{16,}|sk-[0-9A-Za-z_-]{16,}|Bearer\s+[A-Za-z0-9._-]{12,})",
    re.IGNORECASE,
)


def detect_prompt_injection(text: str) -> list[str]:
    """Return list of matched prompt-injection pattern descriptions, if any."""
    if not text:
        return []
    hits: list[str] = []
    for pattern in _INJECTION_PATTERNS:
        match = pattern.search(text)
        if match:
            hits.append(match.group(0)[:60])
    return hits


def wrap_untrusted_text(label: str, text: str) -> str:
    """Wrap untrusted user/ad strings cleanly to mitigate instruction smuggling."""
    sanitized = text.replace("</untrusted_", "<\\/untrusted_").strip()
    return f"<untrusted_{label}>\n{sanitized}\n</untrusted_{label}>"


def redact_secrets(text: str) -> str:
    """Ensure accidental API key or token patterns never appear in AI outputs."""
    return _SECRET_LEAK_PATTERN.sub("[REDACTED]", text)
