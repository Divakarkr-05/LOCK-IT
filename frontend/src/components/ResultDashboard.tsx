import { Clock, Globe, AlertTriangle, CheckCircle2 } from 'lucide-react';
import type { AnalyzeResponse } from '../types/analysis';
import { AdInfoCard } from './AdInfoCard';
import { DomainInfoCard } from './DomainInfoCard';
import { EvidenceCard } from './EvidenceCard';
import { FindingsSection } from './FindingsSection';
import { RecommendationsCard } from './RecommendationsCard';
import { RiskScoreGauge } from './RiskScoreGauge';

import type { WebsiteInspection } from '../types/analysis';

function WebsiteInspectionCard({ inspection }: { inspection: WebsiteInspection }) {
  const completed = inspection.status === 'completed';
  return (
    <section className="rounded-2xl border-2 border-[#CBD5E1] bg-white p-6 sm:p-8">
      <div className="mb-4 flex items-center gap-2.5">
        <Globe className="h-6 w-6 text-[#1D4ED8]" aria-hidden="true" />
        <h3 className="font-display text-2xl font-bold text-[#0F172A]">Live website inspection</h3>
      </div>
      <div className={`mb-4 flex items-center gap-2 rounded-xl border p-3 text-sm font-bold ${completed ? 'border-[#86EFAC] bg-[#F0FDF4] text-[#15803D]' : 'border-[#FCD34D] bg-[#FFFBEB] text-[#92400E]'}`}>
        {completed ? <CheckCircle2 className="h-5 w-5" /> : <AlertTriangle className="h-5 w-5" />}
        {completed ? 'Website HTML fetched and inspected' : `Inspection ${inspection.status}`}
      </div>
      {inspection.message && <p className="mb-3 text-sm text-[#475569]">{inspection.message}</p>}
      {completed && <>
        <dl className="grid gap-3 sm:grid-cols-2">
          <div className="rounded-xl bg-[#F8FAFC] p-3"><dt className="text-xs font-bold text-[#64748B]">Page title</dt><dd className="mt-1 break-words text-sm font-semibold text-[#0F172A]">{inspection.title || 'Not provided'}</dd></div>
          <div className="rounded-xl bg-[#F8FAFC] p-3"><dt className="text-xs font-bold text-[#64748B]">HTTP status</dt><dd className="mt-1 text-sm font-semibold text-[#0F172A]">{inspection.http_status ?? 'Unknown'}</dd></div>
          <div className="rounded-xl bg-[#F8FAFC] p-3 sm:col-span-2"><dt className="text-xs font-bold text-[#64748B]">Final destination</dt><dd className="mt-1 break-all text-sm text-[#1E3A8A]">{inspection.final_url}</dd></div>
        </dl>
        {inspection.meta_description && <p className="mt-3 text-sm text-[#334155]">{inspection.meta_description}</p>}
        {inspection.page_text_excerpt && <div className="mt-3 rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-4"><h4 className="mb-1 text-sm font-bold text-[#0F172A]">Page content observed</h4><p className="text-sm leading-relaxed text-[#334155]">{inspection.page_text_excerpt}</p></div>}
        <div className="mt-3 text-sm text-[#475569]">Detected forms: {inspection.forms.length} · Links sampled: {inspection.links.length}</div>
      </>}
      {inspection.limitations.length > 0 && <ul className="mt-3 list-disc space-y-1 pl-5 text-xs text-[#64748B]">{inspection.limitations.map((item, i) => <li key={i}>{item}</li>)}</ul>}
      <p className="mt-4 text-xs text-[#64748B]">Static HTML inspection only. JavaScript was not executed, and successful fetching does not establish that a site is trustworthy.</p>
    </section>
  );
}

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
      {result.website_inspection && <WebsiteInspectionCard inspection={result.website_inspection} />}

      <EvidenceCard
        reputation={result.reputation}
        aiAnalysis={result.ai_analysis}
        evidence={result.evidence}
      />
    </div>
  );
}
