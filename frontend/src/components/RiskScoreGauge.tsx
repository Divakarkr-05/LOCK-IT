import { AlertTriangle, HelpCircle, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { RiskCategory } from '../types/analysis';

interface RiskScoreGaugeProps {
  score: number;
  category: RiskCategory;
  headline: string;
  summary: string;
  disclaimer: string;
}

const CATEGORY_STYLES: Record<
  RiskCategory,
  {
    bannerBg: string;
    bannerBorder: string;
    badgeBg: string;
    badgeText: string;
    barColor: string;
    plainLabel: string;
  }
> = {
  'LIKELY LEGITIMATE': {
    bannerBg: 'bg-[#F0FDF4]',
    bannerBorder: 'border-[#86EFAC]',
    badgeBg: 'bg-[#15803D]',
    badgeText: 'text-white',
    barColor: 'bg-[#15803D]',
    plainLabel: 'Low concern (Likely legitimate)',
  },
  SUSPICIOUS: {
    bannerBg: 'bg-[#FFFBEB]',
    bannerBorder: 'border-[#FCD34D]',
    badgeBg: 'bg-[#B45309]',
    badgeText: 'text-white',
    barColor: 'bg-[#D97706]',
    plainLabel: 'Be careful (Suspicious)',
  },
  'HIGH RISK': {
    bannerBg: 'bg-[#FEF2F2]',
    bannerBorder: 'border-[#FCA5A5]',
    badgeBg: 'bg-[#B91C1C]',
    badgeText: 'text-white',
    barColor: 'bg-[#DC2626]',
    plainLabel: 'Stop and do not trust (High risk)',
  },
  'UNABLE TO VERIFY': {
    bannerBg: 'bg-[#F0F9FF]',
    bannerBorder: 'border-[#7DD3FC]',
    badgeBg: 'bg-[#0369A1]',
    badgeText: 'text-white',
    barColor: 'bg-[#0284C7]',
    plainLabel: 'Could not check everything (Unable to verify)',
  },
};

function CategoryIcon({ category }: { category: RiskCategory }) {
  if (category === 'LIKELY LEGITIMATE') return <ShieldCheck className="h-6 w-6" aria-hidden="true" />;
  if (category === 'SUSPICIOUS') return <AlertTriangle className="h-6 w-6" aria-hidden="true" />;
  if (category === 'HIGH RISK') return <ShieldAlert className="h-6 w-6" aria-hidden="true" />;
  return <HelpCircle className="h-6 w-6" aria-hidden="true" />;
}

export function RiskScoreGauge({
  score,
  category,
  headline,
  summary,
  disclaimer,
}: RiskScoreGaugeProps) {
  const style = CATEGORY_STYLES[category];
  const clampedScore = Math.max(0, Math.min(100, score));

  return (
    <section
      aria-label="Safety check result"
      className={`rounded-2xl border-2 ${style.bannerBorder} ${style.bannerBg} p-6 sm:p-8`}
    >
      <div className="flex flex-wrap items-center justify-between gap-4">
        <span
          className={`inline-flex items-center gap-2 rounded-xl px-4 py-2 text-base font-bold ${style.badgeBg} ${style.badgeText}`}
        >
          <CategoryIcon category={category} />
          {style.plainLabel}
        </span>

        <div className="rounded-xl border border-[#CBD5E1] bg-white px-4 py-2 text-base font-bold text-[#0F172A]">
          Risk score: <span className="text-xl">{clampedScore}</span> out of 100
        </div>
      </div>

      {/* Clear horizontal risk meter */}
      <div className="mt-5">
        <div
          className="h-4 w-full overflow-hidden rounded-full border border-[#CBD5E1] bg-white"
          role="progressbar"
          aria-valuenow={clampedScore}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-label={`Risk score ${clampedScore} out of 100`}
        >
          <div
            className={`h-full rounded-full ${style.barColor}`}
            style={{ width: `${clampedScore}%` }}
          />
        </div>
        <div className="mt-1.5 flex justify-between text-sm font-medium text-[#475569]">
          <span>0 (Lower risk)</span>
          <span>50 (Caution)</span>
          <span>100 (Danger)</span>
        </div>
      </div>

      <h3 className="font-display mt-6 text-2xl font-bold leading-snug text-[#0F172A] sm:text-3xl">
        {headline}
      </h3>

      <p className="mt-3 max-w-2xl text-lg leading-relaxed text-[#1E293B]">{summary}</p>

      <div className="mt-5 rounded-xl border border-[#CBD5E1] bg-white p-4 text-sm leading-relaxed text-[#334155]">
        <strong className="text-[#0F172A]">Keep in mind:</strong> {disclaimer}
      </div>
    </section>
  );
}
