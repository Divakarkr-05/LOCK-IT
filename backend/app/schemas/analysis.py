from typing import Literal
from pydantic import BaseModel, Field, field_validator


RiskCategory = Literal[
    "LIKELY LEGITIMATE",
    "SUSPICIOUS",
    "HIGH RISK",
    "UNABLE TO VERIFY",
]

RiskLevelBadge = Literal["low", "medium", "high", "unknown"]
FindingSource = Literal["VERIFIED", "HEURISTIC", "AI_ANALYSIS"]
Severity = Literal["low", "medium", "high", "critical", "info"]
AnalysisMode = Literal["url", "advertisement"]


class AnalyzeRequest(BaseModel):
    """Incoming URL analysis request."""

    url: str = Field(..., min_length=1, max_length=2048, description="Website URL to analyze.")

    @field_validator("url")
    @classmethod
    def strip_url(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Please enter a website URL.")
        return cleaned


class Finding(BaseModel):
    """Individual warning sign or security observation."""

    id: str
    title: str
    description: str
    severity: Severity
    source: FindingSource
    category: str
    score_impact: int = 0
    evidence: str | None = None


class DomainInfo(BaseModel):
    """Parsed structural metadata about the submitted URL."""

    submitted_url: str
    normalized_url: str
    scheme: str
    scheme_inferred: bool
    uses_https: bool
    host: str
    registrable_domain: str | None = None
    subdomain: str | None = None
    tld: str | None = None
    port: int | None = None
    path: str
    has_query: bool
    is_ip_address: bool
    is_private_or_local: bool
    is_punycode: bool
    is_url_shortener: bool
    registration_data_note: str


class ReputationResult(BaseModel):
    """Result from external threat-intelligence lookup (Google Safe Browsing)."""

    provider: str = "Google Safe Browsing v4"
    status: Literal["checked_clean", "threat_detected", "unavailable", "error"]
    verified: bool
    threat_types: list[str] = Field(default_factory=list)
    summary: str


class AiAnalysisResult(BaseModel):
    """Result from Gemini AI contextual assessment."""

    enabled: bool
    model: str | None = None
    status: Literal["completed", "unavailable", "error"]
    plain_language_summary: str
    impersonation_assessment: str | None = None
    key_takeaways: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    disclaimer: str


class ScoreComponent(BaseModel):
    """Transparent contribution to the overall numeric risk score."""

    label: str
    points: int
    source: FindingSource


class EvidenceSummary(BaseModel):
    """Separates verified findings, heuristic predictions, and unverified gaps."""

    verified_checks: list[str] = Field(default_factory=list)
    heuristic_checks: list[str] = Field(default_factory=list)
    unverified_gaps: list[str] = Field(default_factory=list)
    score_breakdown: list[ScoreComponent] = Field(default_factory=list)


class AdInfo(BaseModel):
    """Structured metadata and claim analysis summary for submitted advertisements."""

    has_text: bool
    has_image: bool
    image_filename: str | None = None
    image_mime_type: str | None = None
    image_analyzed_by_ai: bool = False
    text_excerpt: str | None = None
    extracted_urls: list[str] = Field(default_factory=list)
    claimed_brands: list[str] = Field(default_factory=list)
    detected_tactics: list[str] = Field(default_factory=list)
    claim_analysis_note: str


class WebsiteInspection(BaseModel):
    status: Literal[\"completed\", \"unavailable\", \"blocked\", \"error\"]
    requested_url: str | None = None
    final_url: str | None = None
    redirect_chain: list[str] = Field(default_factory=list)
    http_status: int | None = None
    content_type: str | None = None
    title: str | None = None
    meta_description: str | None = None
    page_text_excerpt: str | None = None
    forms: list[dict] = Field(default_factory=list)
    links: list[str] = Field(default_factory=list)
    inspection_method: str | None = None
    limitations: list[str] = Field(default_factory=list)
    message: str | None = None


class AnalyzeResponse(BaseModel):
    """Complete risk assessment payload returned to the dashboard."""

    analysis_mode: AnalysisMode = "url"
    risk_score: int = Field(..., ge=0, le=100)
    risk_category: RiskCategory
    risk_level_badge: RiskLevelBadge
    headline: str
    summary: str
    safety_disclaimer: str
    domain_info: DomainInfo | None = None
    website_inspection: WebsiteInspection | None = None
    ad_info: AdInfo | None = None
    warning_signs: list[Finding] = Field(default_factory=list)
    security_observations: list[Finding] = Field(default_factory=list)
    reputation: ReputationResult
    ai_analysis: AiAnalysisResult
    evidence: EvidenceSummary
    recommended_actions: list[str] = Field(default_factory=list)
    analyzed_at: str


class ChatMessage(BaseModel):
    """Single message turn in the LOCK-IT Assistant conversation."""

    role: Literal["user", "assistant"]
    content: str = Field(..., min_length=1, max_length=2000)


class ChatRequest(BaseModel):
    """Incoming chat prompt with conversation history and optional latest scan context."""

    message: str = Field(..., min_length=1, max_length=1500)
    history: list[ChatMessage] = Field(default_factory=list, max_length=16)
    scan_context: AnalyzeResponse | None = None

    @field_validator("message")
    @classmethod
    def strip_message(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Please enter a question for LOCK-IT Assistant.")
        return cleaned


class ChatResponse(BaseModel):
    """Reply from LOCK-IT Assistant with contextual follow-up questions."""

    reply: str
    suggested_questions: list[str] = Field(default_factory=list)
    used_ai: bool = False
    model: str | None = None

