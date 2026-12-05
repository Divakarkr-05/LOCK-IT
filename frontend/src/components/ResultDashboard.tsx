import { Clock } from 'lucide-react';
import type { AnalyzeResponse } from '../types/analysis';
import { AdInfoCard } from './AdInfoCard';
import { DomainInfoCard } from './DomainInfoCard';
import { EvidenceCard } from './EvidenceCard';
import { FindingsSection } from './FindingsSection';
import { RecommendationsCard } from './RecommendationsCard';
import { RiskScoreGauge } from './RiskScoreGauge';

interface ResultDashboardProps {
  result: AnalyzeResponse;
}

export function ResultDashboard({ result }: ResultDashboardProps) {
  const formattedTime = new Date(result.analyzed_at).toLocaleString();

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2 px-1 text-sm font-medium text-[#475569]">
        <span>
          {result.analysis_mode === 'advertisement'
            ? 'Advertisement safety report'
            : 'Website link safety report'}
        </span>
        <span className="inline-flex items-center gap-1.5">
          <Clock className="h-4 w-4" aria-hidden="true" />
          Checked {formattedTime}
        </span>
      </div>

      {/* 1. Clear Verdict & Risk Score */}
      <RiskScoreGauge
        score={result.risk_score}
        category={result.risk_category}
        headline={result.headline}
        summary={result.summary}
        disclaimer={result.safety_disclaimer}
      />

      {/* 2. Immediate Action Steps */}
      <RecommendationsCard actions={result.recommended_actions} riskCategory={result.risk_category} />

      {/* 3. Plain-language Warning Signs & Observations */}
      <FindingsSection
        warningSigns={result.warning_signs}
        securityObservations={result.security_observations}
      />

      {/* 4. Structured Details & Evidence */}
      {result.ad_info && <AdInfoCard adInfo={result.ad_info} />}
      {result.domain_info && <DomainInfoCard domainInfo={result.domain_info} />}

      <EvidenceCard
        reputation={result.reputation}
        aiAnalysis={result.ai_analysis}
        evidence={result.evidence}
      />
    </div>
  );
}
