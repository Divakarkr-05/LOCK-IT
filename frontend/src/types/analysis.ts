export type RiskCategory =
  | 'LIKELY LEGITIMATE'
  | 'SUSPICIOUS'
  | 'HIGH RISK'
  | 'UNABLE TO VERIFY';

export type RiskLevelBadge = 'low' | 'medium' | 'high' | 'unknown';
export type FindingSource = 'VERIFIED' | 'HEURISTIC' | 'AI_ANALYSIS';
export type Severity = 'low' | 'medium' | 'high' | 'critical' | 'info';
export type AnalysisMode = 'url' | 'advertisement';

export interface Finding {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  source: FindingSource;
  category: string;
  score_impact: number;
  evidence: string | null;
}

export interface DomainInfo {
  submitted_url: string;
  normalized_url: string;
  scheme: string;
  scheme_inferred: boolean;
  uses_https: boolean;
  host: string;
  registrable_domain: string | null;
  subdomain: string | null;
  tld: string | null;
  port: number | null;
  path: string;
  has_query: boolean;
  is_ip_address: boolean;
  is_private_or_local: boolean;
  is_punycode: boolean;
  is_url_shortener: boolean;
  registration_data_note: string;
}

export interface ReputationResult {
  provider: string;
  status: 'checked_clean' | 'threat_detected' | 'unavailable' | 'error';
  verified: boolean;
  threat_types: string[];
  summary: string;
}

export interface AiAnalysisResult {
  enabled: boolean;
  model: string | null;
  status: 'completed' | 'unavailable' | 'error';
  plain_language_summary: string;
  impersonation_assessment: string | null;
  key_takeaways: string[];
  recommended_actions: string[];
  disclaimer: string;
}

export interface ScoreComponent {
  label: string;
  points: number;
  source: FindingSource;
}

export interface EvidenceSummary {
  verified_checks: string[];
  heuristic_checks: string[];
  unverified_gaps: string[];
  score_breakdown: ScoreComponent[];
}

export interface AdInfo {
  has_text: boolean;
  has_image: boolean;
  image_filename: string | null;
  image_mime_type: string | null;
  image_analyzed_by_ai: boolean;
  text_excerpt: string | null;
  extracted_urls: string[];
  claimed_brands: string[];
  detected_tactics: string[];
  claim_analysis_note: string;
}

export interface WebsiteInspection {
  status: 'completed' | 'unavailable' | 'blocked' | 'error';
  requested_url: string | null;
  final_url: string | null;
  redirect_chain: string[];
  http_status: number | null;
  content_type: string | null;
  title: string | null;
  meta_description: string | null;
  page_text_excerpt: string | null;
  forms: Array<{ action: string; method: string; fields: Array<{ type: string; name: string }> }>;
  links: string[];
  inspection_method: string | null;
  limitations: string[];
  message: string | null;
}

export interface AnalyzeResponse {
  analysis_mode: AnalysisMode;
  risk_score: number;
  risk_category: RiskCategory;
  risk_level_badge: RiskLevelBadge;
  headline: string;
  summary: string;
  safety_disclaimer: string;
  domain_info: DomainInfo | null;
  website_inspection: WebsiteInspection | null;
  ad_info: AdInfo | null;
  warning_signs: Finding[];
  security_observations: Finding[];
  reputation: ReputationResult;
  ai_analysis: AiAnalysisResult;
  evidence: EvidenceSummary;
  recommended_actions: string[];
  analyzed_at: string;
}

export interface SampleUrlItem {
  label: string;
  url: string;
  description: string;
}

export interface SampleAdItem {
  label: string;
  ad_text: string;
  claimed_url: string;
  description: string;
}

export interface HealthResponse {
  status: string;
  service: string;
  integrations: {
    gemini_ai_configured: boolean;
    safe_browsing_configured: boolean;
  };
}

export interface ChatMessage {
  role: 'user' | 'assistant';
  content: string;
}

export interface ChatResponse {
  reply: string;
  suggested_questions: string[];
  used_ai: boolean;
  model: string | null;
}
