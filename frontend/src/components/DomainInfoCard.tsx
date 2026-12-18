import { Globe, Info, Lock, LockOpen } from 'lucide-react';
import type { DomainInfo } from '../types/analysis';

interface DomainInfoCardProps {
  domainInfo: DomainInfo;
}

function StatusRow({ label, yes }: { label: string; yes: boolean }) {
  return (
    <span
      className={`inline-flex items-center rounded-lg border px-3 py-1.5 text-sm font-bold ${
        yes
          ? 'border-[#FCD34D] bg-[#FFFBEB] text-[#92400E]'
          : 'border-[#CBD5E1] bg-[#F8FAFC] text-[#334155]'
      }`}
    >
      {label}: {yes ? 'Yes' : 'No'}
    </span>
  );
}

export function DomainInfoCard({ domainInfo }: DomainInfoCardProps) {
  return (
    <section className="rounded-2xl border-2 border-[#CBD5E1] bg-white p-6 sm:p-8">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <Globe className="h-6 w-6 text-[#1D4ED8]" aria-hidden="true" />
          <h3 className="font-display text-2xl font-bold text-[#0F172A]">
            Website address breakdown
          </h3>
        </div>
        <span
          className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1 text-sm font-bold ${
            domainInfo.uses_https
              ? 'border-[#86EFAC] bg-[#F0FDF4] text-[#15803D]'
              : domainInfo.scheme === 'https'
              ? 'border-[#7DD3FC] bg-[#F0F9FF] text-[#0369A1]'
              : 'border-[#FCD34D] bg-[#FFFBEB] text-[#B45309]'
          }`}
        >
          {domainInfo.scheme === 'https' ? (
            <Lock className="h-4 w-4" aria-hidden="true" />
          ) : (
            <LockOpen className="h-4 w-4" aria-hidden="true" />
          )}
          {domainInfo.scheme.toUpperCase()}
          {domainInfo.scheme_inferred ? ' (Assumed)' : ''}
        </span>
      </div>

      <div className="mb-5 rounded-xl border border-[#CBD5E1] bg-[#F8FAFC] p-4">
        <div className="text-sm font-bold text-[#334155]">Full website address checked</div>
        <div className="mt-1 break-all text-base font-medium text-[#1E3A8A]">
          {domainInfo.normalized_url}
        </div>
      </div>

      <dl className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3.5">
          <dt className="text-sm font-bold text-[#475569]">Main website name</dt>
          <dd className="mt-1 break-all text-base font-bold text-[#0F172A]">
            {domainInfo.registrable_domain ?? 'None (uses numbers instead)'}
          </dd>
        </div>

        <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3.5">
          <dt className="text-sm font-bold text-[#475569]">Prefix before main name</dt>
          <dd className="mt-1 break-all text-base text-[#0F172A]">
            {domainInfo.subdomain ?? 'None'}
          </dd>
        </div>

        <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3.5">
          <dt className="text-sm font-bold text-[#475569]">Website ending (like .com or .xyz)</dt>
          <dd className="mt-1 text-base text-[#0F172A]">
            {domainInfo.tld ? `.${domainInfo.tld}` : 'None'}
          </dd>
        </div>

        <div className="rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-3.5">
          <dt className="text-sm font-bold text-[#475569]">Extra web address part</dt>
          <dd className="mt-1 break-all text-base text-[#0F172A]">{domainInfo.path}</dd>
        </div>
      </dl>

      <div className="mt-5 flex flex-wrap gap-2.5">
        <StatusRow label="Uses raw numbers instead of a name" yes={domainInfo.is_ip_address} />
        <StatusRow label="Shortened link" yes={domainInfo.is_url_shortener} />
        <StatusRow label="Disguised lookalike letters" yes={domainInfo.is_punycode} />
        <span className="inline-flex items-center rounded-lg border border-[#CBD5E1] bg-[#F8FAFC] px-3 py-1.5 text-sm font-bold text-[#334155]">
          Private or local addresses: Blocked automatically
        </span>
      </div>

      <div className="mt-5 flex items-start gap-2.5 rounded-xl border border-[#E2E8F0] bg-[#F8FAFC] p-4 text-sm leading-relaxed text-[#475569]">
        <Info className="mt-0.5 h-5 w-5 shrink-0 text-[#475569]" aria-hidden="true" />
        <span>{domainInfo.registration_data_note}</span>
      </div>
    </section>
  );
}
