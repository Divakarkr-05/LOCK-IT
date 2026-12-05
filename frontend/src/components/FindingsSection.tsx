import { AlertOctagon, AlertTriangle, CheckCircle2, Eye, ShieldAlert } from 'lucide-react';
import type { Finding, FindingSource, Severity } from '../types/analysis';

interface FindingsSectionProps {
  warningSigns: Finding[];
  securityObservations: Finding[];
}

function SourceTag({ source }: { source: FindingSource }) {
  const labels: Record<FindingSource, string> = {
    VERIFIED: 'Confirmed check',
    HEURISTIC: 'Pattern warning',
    AI_ANALYSIS: 'AI review',
  };
  return (
    <span className="rounded-lg border border-[#CBD5E1] bg-[#F1F5F9] px-2.5 py-1 text-sm font-medium text-[#334155]">
      {labels[source]}
    </span>
  );
}

function SeverityTag({ severity }: { severity: Severity }) {
  const styles: Record<Severity, { bg: string; label: string }> = {
    critical: { bg: 'border-[#FCA5A5] bg-[#FEF2F2] text-[#B91C1C]', label: 'Severe concern' },
    high: { bg: 'border-[#FCA5A5] bg-[#FEF2F2] text-[#B91C1C]', label: 'High concern' },
    medium: { bg: 'border-[#FCD34D] bg-[#FFFBEB] text-[#B45309]', label: 'Caution' },
    low: { bg: 'border-[#FDE68A] bg-[#FEFCE8] text-[#854D0E]', label: 'Minor note' },
    info: { bg: 'border-[#CBD5E1] bg-[#F8FAFC] text-[#334155]', label: 'Note' },
  };
  const cfg = styles[severity];
  return (
    <span className={`rounded-lg border px-2.5 py-1 text-sm font-bold ${cfg.bg}`}>
      {cfg.label}
    </span>
  );
}

export function FindingsSection({ warningSigns, securityObservations }: FindingsSectionProps) {
  return (
    <div className="space-y-6">
      {/* Warning Signs */}
      <section className="rounded-2xl border-2 border-[#CBD5E1] bg-white p-6 sm:p-8">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="h-6 w-6 text-[#B91C1C]" aria-hidden="true" />
            <h3 className="font-display text-2xl font-bold text-[#0F172A]">
              Warning signs found ({warningSigns.length})
            </h3>
          </div>
        </div>

        {warningSigns.length === 0 ? (
          <div className="flex items-start gap-3 rounded-xl border border-[#86EFAC] bg-[#F0FDF4] p-4 text-base text-[#14532D]">
            <CheckCircle2 className="mt-0.5 h-6 w-6 shrink-0 text-[#15803D]" aria-hidden="true" />
            <div>
              <p className="font-bold">No major warning signs were found in the address or wording.</p>
              <p className="mt-1 text-sm leading-relaxed text-[#166534]">
                Still take a moment to make sure you recognize the company before sharing personal or payment details.
              </p>
            </div>
          </div>
        ) : (
          <ul className="space-y-4">
            {warningSigns.map((item) => (
              <li
                key={item.id}
                className="rounded-xl border border-[#CBD5E1] bg-[#F8FAFC] p-4 sm:p-5"
              >
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="flex items-start gap-2.5">
                    {item.severity === 'critical' || item.severity === 'high' ? (
                      <AlertOctagon className="mt-0.5 h-5 w-5 shrink-0 text-[#B91C1C]" aria-hidden="true" />
                    ) : (
                      <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-[#B45309]" aria-hidden="true" />
                    )}
                    <span className="text-lg font-bold text-[#0F172A]">{item.title}</span>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityTag severity={item.severity} />
                    <SourceTag source={item.source} />
                  </div>
                </div>
                <p className="mt-2.5 max-w-2xl text-base leading-relaxed text-[#334155]">
                  {item.description}
                </p>
                {item.evidence && (
                  <p className="mt-2.5 rounded-lg border border-[#E2E8F0] bg-white px-3 py-2 text-sm text-[#475569]">
                    <strong className="text-[#0F172A]">What we saw:</strong> {item.evidence}
                  </p>
                )}
              </li>
            ))}
          </ul>
        )}
      </section>

      {/* Helpful Security Notes */}
      <section className="rounded-2xl border-2 border-[#CBD5E1] bg-white p-6 sm:p-8">
        <div className="mb-4 flex items-center gap-2.5">
          <Eye className="h-6 w-6 text-[#1D4ED8]" aria-hidden="true" />
          <h3 className="font-display text-2xl font-bold text-[#0F172A]">
            Other things we noticed ({securityObservations.length})
          </h3>
        </div>

        <ul className="space-y-3">
          {securityObservations.map((obs) => (
            <li
              key={obs.id}
              className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-base font-bold text-[#0F172A]">{obs.title}</span>
                <SourceTag source={obs.source} />
              </div>
              <p className="mt-2 max-w-2xl text-base leading-relaxed text-[#334155]">
                {obs.description}
              </p>
              {obs.evidence && (
                <p className="mt-2 text-sm text-[#475569]">
                  <strong className="text-[#0F172A]">Detail:</strong> {obs.evidence}
                </p>
              )}
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}
