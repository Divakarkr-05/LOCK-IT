import { LifeBuoy, ShieldCheck } from 'lucide-react';
import type { RiskCategory } from '../types/analysis';

interface RecommendationsCardProps {
  actions: string[];
  riskCategory: RiskCategory;
}

export function RecommendationsCard({ actions, riskCategory }: RecommendationsCardProps) {
  const showEmergencyOpenByDefault = riskCategory === 'HIGH RISK';

  return (
    <section
      aria-label="What you should do next"
      className="rounded-2xl border-2 border-[#CBD5E1] bg-white p-6 sm:p-8"
    >
      <div className="mb-4 flex items-center gap-2.5">
        <ShieldCheck className="h-6 w-6 text-[#15803D]" aria-hidden="true" />
        <h3 className="font-display text-2xl font-bold text-[#0F172A]">
          What you should do next
        </h3>
      </div>

      <ol className="space-y-3">
        {actions.map((action, idx) => (
          <li
            key={idx}
            className="flex items-start gap-4 rounded-xl border border-[#CBD5E1] bg-[#F8FAFC] p-4 text-base leading-relaxed text-[#0F172A]"
          >
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-[#1D4ED8] text-sm font-bold text-white">
              {idx + 1}
            </span>
            <span className="pt-0.5">{action}</span>
          </li>
        ))}
      </ol>

      <details
        open={showEmergencyOpenByDefault}
        className="mt-5 rounded-xl border border-[#CBD5E1] bg-[#F8FAFC] p-4"
      >
        <summary className="flex cursor-pointer items-center gap-2 text-base font-bold text-[#0F172A]">
          <LifeBuoy className="h-5 w-5 shrink-0 text-[#1D4ED8]" aria-hidden="true" />
          Already clicked, replied, or paid? Here is what to do right now
        </summary>
        <ul className="mt-3 space-y-2 border-t border-[#E2E8F0] pt-3 text-base leading-relaxed text-[#334155]">
          <li>
            <strong className="text-[#0F172A]">Stop replying:</strong> Do not send any more money, gift cards, or verification codes, even if they threaten you.
          </li>
          <li>
            <strong className="text-[#0F172A]">If you typed a password:</strong> Go directly to the real website or app and change your password right away.
          </li>
          <li>
            <strong className="text-[#0F172A]">If you shared card, bank, or UPI details:</strong> Call the phone number printed on the back of your bank card immediately to freeze your card.
          </li>
          <li>
            <strong className="text-[#0F172A]">Talk to someone you trust:</strong> Ask a family member, friend, or your bank before taking any further steps.
          </li>
        </ul>
      </details>
    </section>
  );
}
