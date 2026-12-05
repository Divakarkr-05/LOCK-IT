import { Image as ImageIcon, Info, Link2, Megaphone, Tag } from 'lucide-react';
import type { AdInfo } from '../types/analysis';

interface AdInfoCardProps {
  adInfo: AdInfo;
}

export function AdInfoCard({ adInfo }: AdInfoCardProps) {
  return (
    <section className="rounded-2xl border-2 border-[#CBD5E1] bg-white p-6 sm:p-8">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <Megaphone className="h-6 w-6 text-[#1D4ED8]" aria-hidden="true" />
          <h3 className="font-display text-2xl font-bold text-[#0F172A]">
            Advertisement details
          </h3>
        </div>
        {adInfo.has_image && (
          <span
            className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1 text-sm font-bold ${
              adInfo.image_analyzed_by_ai
                ? 'border-[#93C5FD] bg-[#EFF6FF] text-[#1D4ED8]'
                : 'border-[#FCD34D] bg-[#FFFBEB] text-[#B45309]'
            }`}
          >
            <ImageIcon className="h-4 w-4" aria-hidden="true" />
            {adInfo.image_analyzed_by_ai
              ? 'Picture checked by AI'
              : 'Picture could not be read automatically'}
          </span>
        )}
      </div>

      {adInfo.text_excerpt && (
        <div className="mb-5 rounded-xl border border-[#CBD5E1] bg-[#F8FAFC] p-4">
          <div className="text-sm font-bold text-[#334155]">Message checked</div>
          <p className="mt-1.5 whitespace-pre-wrap text-base leading-relaxed text-[#0F172A]">
            {adInfo.text_excerpt}
          </p>
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-4">
          <div className="flex items-center gap-1.5 text-sm font-bold text-[#334155]">
            <Tag className="h-4 w-4 text-[#1D4ED8]" aria-hidden="true" />
            Companies mentioned
          </div>
          <div className="mt-2 flex flex-wrap gap-2">
            {adInfo.claimed_brands.length > 0 ? (
              adInfo.claimed_brands.map((brand) => (
                <span
                  key={brand}
                  className="rounded-lg border border-[#CBD5E1] bg-white px-3 py-1 text-sm font-bold text-[#0F172A]"
                >
                  {brand}
                </span>
              ))
            ) : (
              <span className="text-base text-[#475569]">None mentioned</span>
            )}
          </div>
        </div>

        <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-4">
          <div className="flex items-center gap-1.5 text-sm font-bold text-[#334155]">
            <Link2 className="h-4 w-4 text-[#1D4ED8]" aria-hidden="true" />
            Links found in the ad
          </div>
          <div className="mt-2 space-y-1.5">
            {adInfo.extracted_urls.length > 0 ? (
              adInfo.extracted_urls.map((link) => (
                <div key={link} className="break-all text-sm font-medium text-[#1E3A8A]">
                  {link}
                </div>
              ))
            ) : (
              <span className="text-base text-[#475569]">No links found</span>
            )}
          </div>
        </div>
      </div>

      {adInfo.detected_tactics.length > 0 && (
        <div className="mt-5">
          <div className="mb-2 text-sm font-bold text-[#334155]">Sales or pressure tactics noticed</div>
          <div className="flex flex-wrap gap-2">
            {adInfo.detected_tactics.map((tactic) => (
              <span
                key={tactic}
                className="rounded-lg border border-[#FCD34D] bg-[#FFFBEB] px-3 py-1.5 text-sm font-bold text-[#92400E]"
              >
                {tactic}
              </span>
            ))}
          </div>
        </div>
      )}

      <div className="mt-5 flex items-start gap-2.5 rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-4 text-sm leading-relaxed text-[#475569]">
        <Info className="mt-0.5 h-5 w-5 shrink-0 text-[#475569]" aria-hidden="true" />
        <span>{adInfo.claim_analysis_note}</span>
      </div>
    </section>
  );
}
