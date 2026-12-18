import { useEffect, useRef, useState } from 'react';
import { Briefcase, HeartHandshake, Lock, ShieldCheck } from 'lucide-react';
import { Header } from '../components/Header';
import { ResultDashboard } from '../components/ResultDashboard';
import { UrlInputPanel } from '../components/UrlInputPanel';
import {
  analyzeAdvertisement,
  analyzeUrl,
  ApiError,
  fetchHealth,
  fetchSamples,
} from '../services/api';
import type {
  AnalysisMode,
  AnalyzeResponse,
  HealthResponse,
  SampleAdItem,
  SampleUrlItem,
} from '../types/analysis';

const DEFAULT_SAMPLES: SampleUrlItem[] = [
  {
    label: 'Real website (GitHub)',
    url: 'https://github.com/login',
    description: 'Legitimate brand website using HTTPS',
  },
  {
    label: 'Fake PayPal text link',
    url: 'https://paypa1-secure-verify.xyz/account/login',
    description: 'Lookalike spelling and urgent login trick',
  },
  {
    label: 'Fake job offer link',
    url: 'https://microsoft-careers-hiring.xyz/offer-letter/verify',
    description: 'Fake company recruitment portal targeting job seekers',
  },
  {
    label: 'Shortened link',
    url: 'https://bit.ly/3xSampleLink',
    description: 'Hides where the link actually goes',
  },
];

const DEFAULT_AD_SAMPLES: SampleAdItem[] = [
  {
    label: 'Fake job offer (Job seekers)',
    ad_text:
      'Hiring immediately! Work from home data entry job, no interview required, daily payout! Pay a small refundable registration fee for your offer letter. Message HR on WhatsApp or apply at https://amazon-careers-portal.xyz/apply',
    claimed_url: 'https://amazon-careers-portal.xyz/apply',
    description: 'Upfront registration fee + no interview + fake brand career link',
  },
  {
    label: 'Student giveaway scam',
    ad_text:
      'Congratulations Student! You won a free iPhone and scholarship reward! Claim within 24 hours by paying a small fee via gift card at https://app1e-student-grant.top/claim',
    claimed_url: 'https://app1e-student-grant.top/claim',
    description: 'Free prize lure + urgent 24-hour deadline + gift card request',
  },
  {
    label: 'Urgent parcel text (Elders)',
    ad_text:
      'DHL Final Notice: Your package is suspended. Verify immediately and enter OTP to reschedule delivery at https://dhl.com.parcel-fee-update.click/confirm',
    claimed_url: 'https://dhl.com.parcel-fee-update.click/confirm',
    description: 'Scary urgent threat + one-time code request + fake link',
  },
];

interface HomePageProps {
  onScanComplete?: (scan: AnalyzeResponse | null) => void;
}

export function HomePage({ onScanComplete }: HomePageProps) {
  const [mode, setMode] = useState<AnalysisMode>('url');
  const [url, setUrl] = useState('');
  const [adText, setAdText] = useState('');
  const [adUrl, setAdUrl] = useState('');
  const [adImage, setAdImage] = useState<File | null>(null);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<AnalyzeResponse | null>(null);
  const [samples, setSamples] = useState<SampleUrlItem[]>(DEFAULT_SAMPLES);
  const [adSamples, setAdSamples] = useState<SampleAdItem[]>(DEFAULT_AD_SAMPLES);
  const [health, setHealth] = useState<HealthResponse | null>(null);

  const activeRequestRef = useRef<AbortController | null>(null);
  const resultsRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    void fetchSamples().then((loaded) => {
      if (loaded.samples.length > 0) setSamples(loaded.samples);
      if (loaded.ad_samples.length > 0) setAdSamples(loaded.ad_samples);
    });
    void fetchHealth().then((status) => setHealth(status));
    return () => {
      activeRequestRef.current?.abort();
    };
  }, []);

  const handleModeChange = (nextMode: AnalysisMode) => {
    if (nextMode !== mode) {
      activeRequestRef.current?.abort();
      activeRequestRef.current = null;
      setLoading(false);
      setMode(nextMode);
      setError(null);
      setResult(null);
      onScanComplete?.(null);
    }
  };

  const handleAnalyzeUrl = async (overrideUrl?: string) => {
    const target = (overrideUrl ?? url).trim();
    if (!target) {
      setError('Please enter a website address first.');
      return;
    }

    activeRequestRef.current?.abort();
    const controller = new AbortController();
    activeRequestRef.current = controller;

    setLoading(true);
    setError(null);

    try {
      const response = await analyzeUrl(target, controller.signal);
      if (controller.signal.aborted) return;
      setResult(response);
      onScanComplete?.(response);
      window.setTimeout(() => {
        resultsRef.current?.focus({ preventScroll: false });
      }, 0);
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError('Could not connect to the LOCK-IT checking service. Make sure the backend server is running.');
      }
    } finally {
      if (activeRequestRef.current === controller) {
        activeRequestRef.current = null;
        setLoading(false);
      }
    }
  };

  const handleAnalyzeAd = async (override?: { adText: string; claimedUrl: string }) => {
    const targetText = (override?.adText ?? adText).trim();
    const targetUrl = (override?.claimedUrl ?? adUrl).trim();
    const targetImage = override ? null : adImage;

    if (!targetText && !targetUrl && !targetImage) {
      setError('Please paste the ad wording, upload a picture, or enter the link inside the ad.');
      return;
    }

    activeRequestRef.current?.abort();
    const controller = new AbortController();
    activeRequestRef.current = controller;

    setLoading(true);
    setError(null);

    try {
      const response = await analyzeAdvertisement(
        {
          adText: targetText,
          claimedUrl: targetUrl,
          imageFile: targetImage,
        },
        controller.signal
      );
      if (controller.signal.aborted) return;
      setResult(response);
      onScanComplete?.(response);
      window.setTimeout(() => {
        resultsRef.current?.focus({ preventScroll: false });
      }, 0);
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError('Could not connect to the LOCK-IT checking service. Make sure the backend server is running.');
      }
    } finally {
      if (activeRequestRef.current === controller) {
        activeRequestRef.current = null;
        setLoading(false);
      }
    }
  };

  return (
    <div className="flex min-h-screen flex-col">
      <Header health={health} />

      <main className="mx-auto w-full max-w-4xl flex-1 space-y-6 px-4 py-6 sm:px-8 sm:py-9">
        {/* Calm Pause Reassurance for scared / rushed visitors */}
        <div className="flex items-start gap-3 rounded-2xl border border-[#93C5FD] bg-[#EFF6FF] px-5 py-4 text-base text-[#1E3A8A]">
          <HeartHandshake className="mt-0.5 h-6 w-6 shrink-0 text-[#1D4ED8]" aria-hidden="true" />
          <p className="leading-relaxed">
            <strong className="text-[#0F172A]">Take a breath before you tap or pay.</strong>{' '}
            Checking a link or ad here is completely safe and never opens the suspicious website.
          </p>
        </div>

        <UrlInputPanel
          mode={mode}
          onModeChange={handleModeChange}
          url={url}
          onUrlChange={setUrl}
          onSubmitUrl={handleAnalyzeUrl}
          adText={adText}
          onAdTextChange={setAdText}
          adUrl={adUrl}
          onAdUrlChange={setAdUrl}
          adImage={adImage}
          onAdImageChange={setAdImage}
          onSubmitAd={handleAnalyzeAd}
          loading={loading}
          error={error}
          samples={samples}
          adSamples={adSamples}
        />

        {loading && (
          <div
            role="status"
            aria-live="polite"
            className="rounded-2xl border-2 border-[#CBD5E1] bg-white p-8 text-center"
          >
            <div className="mx-auto mb-3 h-9 w-9 animate-spin rounded-full border-4 border-[#1D4ED8] border-t-transparent" />
            <p className="text-lg font-bold text-[#0F172A]">
              {mode === 'advertisement'
                ? 'Checking the advertisement and its links...'
                : 'Checking the website address safely...'}
            </p>
            <p className="mt-1 text-base text-[#475569]">
              Nothing is being opened or downloaded onto your phone or computer.
            </p>
          </div>
        )}

        {!loading && result && (
          <div ref={resultsRef} tabIndex={-1} className="outline-none">
            <ResultDashboard result={result} />
          </div>
        )}

        {!loading && !result && (
          <section
            aria-label="Common scams LOCK-IT helps you spot"
            className="grid grid-cols-1 gap-4 md:grid-cols-3"
          >
            <div className="rounded-2xl border-2 border-[#CBD5E1] bg-white p-5">
              <ShieldCheck className="mb-3 h-6 w-6 text-[#1D4ED8]" aria-hidden="true" />
              <h3 className="text-lg font-bold text-[#0F172A]">Urgent texts and bank scares</h3>
              <p className="mt-1.5 text-base leading-relaxed text-[#475569]">
                Check scary messages claiming your account is locked or a parcel is held before tapping any link.
              </p>
            </div>
            <div className="rounded-2xl border-2 border-[#CBD5E1] bg-white p-5">
              <Briefcase className="mb-3 h-6 w-6 text-[#B45309]" aria-hidden="true" />
              <h3 className="text-lg font-bold text-[#0F172A]">Fake job and prize offers</h3>
              <p className="mt-1.5 text-base leading-relaxed text-[#475569]">
                Spot recruitment scams asking for registration fees, or student giveaways asking for gift cards.
              </p>
            </div>
            <div className="rounded-2xl border-2 border-[#CBD5E1] bg-white p-5">
              <Lock className="mb-3 h-6 w-6 text-[#15803D]" aria-hidden="true" />
              <h3 className="text-lg font-bold text-[#0F172A]">Padlock is not proof</h3>
              <p className="mt-1.5 text-base leading-relaxed text-[#475569]">
                Even fake websites can show a browser padlock (https). Always verify the real company name first.
              </p>
            </div>
          </section>
        )}
      </main>

      <footer className="border-t-2 border-[#CBD5E1] bg-white pt-5 pb-24 text-center text-sm text-[#475569] sm:pb-8">
        LOCK-IT: Don&apos;t trust the click. Verify it first. Guidance only, never a 100% guarantee.
      </footer>
    </div>
  );
}
