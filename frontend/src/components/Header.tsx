import { ShieldCheck } from 'lucide-react';
import type { HealthResponse } from '../types/analysis';

interface HeaderProps {
  health: HealthResponse | null;
}

export function Header({ health }: HeaderProps) {
  const safeBrowsingActive = health?.integrations.safe_browsing_configured ?? false;
  const geminiActive = health?.integrations.gemini_ai_configured ?? false;

  return (
    <header className="border-b-2 border-[#CBD5E1] bg-white">
      <div className="mx-auto flex max-w-4xl flex-col gap-3 px-5 py-5 sm:flex-row sm:items-center sm:justify-between sm:px-8">
        <div className="flex items-center gap-3.5">
          <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl border-2 border-[#1D4ED8] bg-[#EFF6FF] text-[#1D4ED8]">
            <ShieldCheck className="h-7 w-7" aria-hidden="true" />
          </div>
          <div>
            <h1 className="font-display text-2xl font-bold tracking-tight text-[#0F172A]">
              LOCK-IT
            </h1>
            <p className="text-sm text-[#475569]">Don&apos;t trust the click. Verify it first.</p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 text-sm">
          <span
            className={`inline-flex items-center rounded-lg border px-3 py-1.5 font-medium ${
              safeBrowsingActive
                ? 'border-[#86EFAC] bg-[#F0FDF4] text-[#15803D]'
                : 'border-[#CBD5E1] bg-[#F8FAFC] text-[#334155]'
            }`}
          >
            {safeBrowsingActive ? 'Google threat check active' : 'Pattern link check active'}
          </span>
          <span
            className={`inline-flex items-center rounded-lg border px-3 py-1.5 font-medium ${
              geminiActive
                ? 'border-[#93C5FD] bg-[#EFF6FF] text-[#1D4ED8]'
                : 'border-[#CBD5E1] bg-[#F8FAFC] text-[#334155]'
            }`}
          >
            {geminiActive ? 'AI helper active' : 'Standard helper active'}
          </span>
        </div>
      </div>
    </header>
  );
}
