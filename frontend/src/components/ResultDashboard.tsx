import { useState } from 'react';
import { Clock, Globe, AlertTriangle, CheckCircle2, ShieldAlert, FileText, Link2 } from 'lucide-react';
import type { AnalyzeResponse, WebsiteInspection } from '../types/analysis';
import { AdInfoCard } from './AdInfoCard';
import { DomainInfoCard } from './DomainInfoCard';
import { EvidenceCard } from './EvidenceCard';
import { FindingsSection } from './FindingsSection';
import { RecommendationsCard } from './RecommendationsCard';
import { RiskScoreGauge } from './RiskScoreGauge';

function getFormSignals(form: WebsiteInspection['forms'][number]) {
  const fields = form.fields ?? [];
  const sensitive = fields.filter((field) => {
    const descriptor = `${field.type} ${field.name}`.toLowerCase();
    return /password|passwd|otp|one.?time|verification.?code|cvv|cvc|card|account.?number|upi|pin/.test(descriptor);
  });
  const hasPassword = fields.some((field) => field.type.toLowerCase() === 'password');
  const hasPayment = fields.some((field) => /cvv|cvc|card|upi|payment/.test(`${field.type} ${field.name}`.toLowerCase()));
  const hasOtp = fields.some((field) => /otp|one.?time|verification.?code/.test(`${field.type} ${field.name}`.toLowerCase()));
  return {
    sensitive,
    label: hasPayment ? 'Payment-related field' : hasOtp ? 'OTP-related field' : hasPassword ? 'Password field' : sensitive.length ? 'Sensitive-looking field name' : 'No sensitive field pattern detected',
    risky: sensitive.length > 0,
  };
}

function cleanExcerpt(value: string) {
  return value.replace(/\s+/g, ' ').trim();
}

function WebsiteInspectionCard({ inspection }: { inspection: WebsiteInspection }) {
  const [showTechnicalEvidence, setShowTechnicalEvidence] = useState(false);
  const completed = inspection.status === 'completed';
  const excerpt = cleanExcerpt(inspection.page_text_excerpt || '');
  const forms = inspection.forms ?? [];
  const suspiciousForms = forms.map((form, index) => ({ form, index, signals: getFormSignals(form) })).filter((item) => item.signals.risky);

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
          {inspection.redirect_chain.length > 0 && <div className="rounded-xl bg-[#F8FAFC] p-3 sm:col-span-2"><dt className="text-xs font-bold text-[#64748B]">Redirects observed</dt><dd className="mt-2 space-y-1 text-sm text-[#334155]">{inspection.redirect_chain.map((url, index) => <p key={`${url}-${index}`} className="break-all">{index + 1}. {url}</p>)}</dd></div>}
        </dl>
        {inspection.meta_description && <p className="mt-3 text-sm text-[#334155]">{inspection.meta_description}</p>}

        <div className="mt-4 rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-4">
          <div className="mb-2 flex items-center gap-2">
            <FileText className="h-4 w-4 text-[#1D4ED8]" aria-hidden="true" />
            <h4 className="text-sm font-bold text-[#0F172A]">Main page content</h4>
          </div>
          <p className="text-sm leading-relaxed text-[#334155]">{excerpt ? excerpt.slice(0, 650) : 'No readable page text was extracted.'}{excerpt.length > 650 ? '…' : ''}</p>
          <p className="mt-2 text-xs text-[#64748B]">Navigation, footer, hidden and script content are excluded where identifiable in the HTML.</p>
        </div>

        <div className="mt-4 grid gap-3 sm:grid-cols-2">
          <div className="rounded-xl border border-[#E2E8F0] p-4">
            <p className="text-xs font-bold uppercase tracking-wide text-[#64748B]">Forms detected</p>
            <p className="mt-1 text-2xl font-bold text-[#0F172A]">{forms.length}</p>
            <p className="text-xs text-[#64748B]">{suspiciousForms.length} with sensitive-looking field patterns</p>
          </div>
          <div className="rounded-xl border border-[#E2E8F0] p-4">
            <p className="text-xs font-bold uppercase tracking-wide text-[#64748B]">Links sampled</p>
            <p className="mt-1 text-2xl font-bold text-[#0F172A]">{inspection.links.length}</p>
            <p className="text-xs text-[#64748B]">Link destinations available in technical evidence</p>
          </div>
        </div>

        {forms.length > 0 && <div className="mt-4">
          <h4 className="mb-2 flex items-center gap-2 text-sm font-bold text-[#0F172A]"><ShieldAlert className="h-4 w-4 text-[#B45309]" /> Form observations</h4>
          <div className="space-y-2">
            {forms.map((form, index) => {
              const signals = getFormSignals(form);
              return <div key={index} className="rounded-xl border border-[#E2E8F0] p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-[#0F172A]">Form {index + 1} · {form.method.toUpperCase()}</span>
                  <span className={`rounded-md px-2 py-1 text-xs font-bold ${signals.risky ? 'bg-[#FFF7ED] text-[#9A3412]' : 'bg-[#F1F5F9] text-[#475569]'}`}>{signals.label}</span>
                </div>
                <p className="mt-1 break-all text-xs text-[#64748B]">Action: {form.action || '(same page / unspecified)'}</p>
                <p className="mt-1 text-xs text-[#475569]">Field types: {form.fields.map((field) => field.type).join(', ') || 'Not reported'}</p>
              </div>;
            })}
          </div>
          <p className="mt-2 text-xs text-[#64748B]">These are pattern-based observations, not proof of fraud. LOCK-IT does not submit forms or collect field values.</p>
        </div>}
      </>}
      {inspection.limitations.length > 0 && <ul className="mt-3 list-disc space-y-1 pl-5 text-xs text-[#64748B]">{inspection.limitations.map((item, i) => <li key={i}>{item}</li>)}</ul>}
      <p className="mt-4 text-xs text-[#64748B]">Static HTML inspection only. JavaScript was not executed, and successful fetching does not establish that a site is trustworthy.</p>

      {completed && <div className="mt-4 border-t border-[#E2E8F0] pt-4">
        <button type="button" onClick={() => setShowTechnicalEvidence((current) => !current)} aria-expanded={showTechnicalEvidence} className="flex w-full items-center justify-between gap-3 rounded-lg text-left text-sm font-bold text-[#1D4ED8] hover:text-[#1E40AF]">
          <span className="inline-flex items-center gap-2"><Link2 className="h-4 w-4" /> {showTechnicalEvidence ? 'Hide' : 'Show'} technical evidence</span>
          <span aria-hidden="true">{showTechnicalEvidence ? '−' : '+'}</span>
        </button>
        {showTechnicalEvidence && <div className="mt-3 space-y-3">
          <div className="rounded-xl bg-[#F8FAFC] p-3"><h4 className="mb-1 text-xs font-bold text-[#475569]">Full extracted page text</h4><p className="max-h-64 overflow-y-auto whitespace-pre-wrap break-words text-xs leading-relaxed text-[#334155]">{excerpt || 'No page text available.'}</p></div>
          <div className="rounded-xl bg-[#F8FAFC] p-3"><h4 className="mb-2 text-xs font-bold text-[#475569]">Sampled links</h4>{inspection.links.length ? <ul className="max-h-48 space-y-1 overflow-y-auto">{inspection.links.map((link, index) => <li key={index} className="break-all text-xs text-[#1E3A8A]">{link}</li>)}</ul> : <p className="text-xs text-[#64748B]">No links were extracted.</p>}</div>
          <div className="rounded-xl bg-[#F8FAFC] p-3"><h4 className="mb-1 text-xs font-bold text-[#475569]">Inspection method</h4><p className="text-xs text-[#334155]">{inspection.inspection_method || 'Not reported'}</p></div>
        </div>}
      </div>}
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

      <RiskScoreGauge
        score={result.risk_score}
        category={result.risk_category}
        headline={result.headline}
        summary={result.summary}
        disclaimer={result.safety_disclaimer}
      />

      <RecommendationsCard actions={result.recommended_actions} riskCategory={result.risk_category} />

      <FindingsSection
        warningSigns={result.warning_signs}
        securityObservations={result.security_observations}
      />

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
