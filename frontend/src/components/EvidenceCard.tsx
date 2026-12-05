import { CheckCircle2, Database, FileSearch, HelpCircle, Sparkles } from 'lucide-react';
import type { AiAnalysisResult, EvidenceSummary, ReputationResult } from '../types/analysis';

interface EvidenceCardProps {
  reputation: ReputationResult;
  aiAnalysis: AiAnalysisResult;
  evidence: EvidenceSummary;
}

export function EvidenceCard({ reputation, aiAnalysis, evidence }: EvidenceCardProps) {
  const repBadge =
    reputation.status === 'threat_detected'
      ? 'border-[#FCA5A5] bg-[#FEF2F2] text-[#B91C1C]'
      : reputation.status === 'checked_clean'
      ? 'border-[#86EFAC] bg-[#F0FDF4] text-[#15803D]'
      : 'border-[#CBD5E1] bg-[#F1F5F9] text-[#334155]';

  return (
    <section className="rounded-2xl border-2 border-[#CBD5E1] bg-white p-6 sm:p-8">
      <div className="mb-5 flex items-center gap-2.5">
        <FileSearch className="h-6 w-6 text-[#1D4ED8]" aria-hidden="true" />
        <h3 className="font-display text-2xl font-bold text-[#0F172A]">
          How we reached this result
        </h3>
      </div>

      <div className="space-y-4">
        {/* Google Safe Browsing */}
        <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-base font-bold text-[#0F172A]">
              <Database className="h-5 w-5 text-[#1D4ED8]" aria-hidden="true" />
              {reputation.provider}
            </div>
            <span className={`rounded-lg border px-2.5 py-1 text-sm font-bold ${repBadge}`}>
              {reputation.verified ? 'Checked' : 'Not available'}
            </span>
          </div>
          <p className="mt-2 text-base leading-relaxed text-[#334155]">{reputation.summary}</p>
        </div>

        {/* AI Explanation */}
        <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-base font-bold text-[#0F172A]">
              <Sparkles className="h-5 w-5 text-[#1D4ED8]" aria-hidden="true" />
              Plain-language review
            </div>
            <span className="rounded-lg border border-[#CBD5E1] bg-white px-2.5 py-1 text-sm font-medium text-[#334155]">
              {aiAnalysis.status === 'completed'
                ? `Gemini AI (${aiAnalysis.model})`
                : 'Built-in safety rules'}
            </span>
          </div>
          {aiAnalysis.impersonation_assessment && (
            <p className="mt-2 text-base leading-relaxed text-[#334155]">
              <strong className="text-[#0F172A]">Lookalike check:</strong>{' '}
              {aiAnalysis.impersonation_assessment}
            </p>
          )}
          <p className="mt-2 text-sm text-[#475569]">{aiAnalysis.disclaimer}</p>
        </div>

        {/* Score Breakdown */}
        <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-4">
          <h4 className="mb-3 text-base font-bold text-[#0F172A]">What added to the risk score</h4>
          <ul className="space-y-2 text-sm">
            {evidence.score_breakdown.map((comp, idx) => (
              <li
                key={idx}
                className="flex items-center justify-between gap-3 rounded-lg border border-[#E2E8F0] bg-white px-3.5 py-2.5"
              >
                <span className="text-base text-[#0F172A]">{comp.label}</span>
                <div className="flex shrink-0 items-center gap-2">
                  <span className="rounded-md border border-[#CBD5E1] bg-[#F8FAFC] px-2 py-0.5 text-sm text-[#475569]">
                    {comp.source === 'VERIFIED'
                      ? 'Confirmed'
                      : comp.source === 'AI_ANALYSIS'
                      ? 'AI review'
                      : 'Pattern'}
                  </span>
                  <span className="text-base font-bold text-[#B45309]">+{comp.points}</span>
                </div>
              </li>
            ))}
          </ul>
        </div>

        {/* What was checked vs what was not checked */}
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-4">
            <div className="mb-2 flex items-center gap-1.5 text-base font-bold text-[#15803D]">
              <CheckCircle2 className="h-5 w-5" aria-hidden="true" />
              Checks completed
            </div>
            <ul className="space-y-2 text-sm leading-relaxed text-[#334155]">
              {evidence.verified_checks.map((item, idx) => (
                <li key={`v-${idx}`}>- {item}</li>
              ))}
              {evidence.heuristic_checks.map((item, idx) => (
                <li key={`h-${idx}`}>- {item}</li>
              ))}
            </ul>
          </div>

          <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-4">
            <div className="mb-2 flex items-center gap-1.5 text-base font-bold text-[#0369A1]">
              <HelpCircle className="h-5 w-5" aria-hidden="true" />
              What we could not check
            </div>
            <ul className="space-y-2 text-sm leading-relaxed text-[#334155]">
              {evidence.unverified_gaps.map((gap, idx) => (
                <li key={idx}>- {gap}</li>
              ))}
            </ul>
          </div>
        </div>
      </div>
    </section>
  );
}
