import {
  useEffect,
  useRef,
  useState,
  type ChangeEvent,
  type FormEvent,
  type KeyboardEvent as ReactKeyboardEvent,
} from 'react';
import {
  AlertCircle,
  Globe,
  ImagePlus,
  Link2,
  Loader2,
  Megaphone,
  Search,
  Trash2,
  X,
} from 'lucide-react';
import type { AnalysisMode, SampleAdItem, SampleUrlItem } from '../types/analysis';

interface UrlInputPanelProps {
  mode: AnalysisMode;
  onModeChange: (mode: AnalysisMode) => void;
  url: string;
  onUrlChange: (value: string) => void;
  onSubmitUrl: (targetUrl?: string) => void;
  adText: string;
  onAdTextChange: (value: string) => void;
  adUrl: string;
  onAdUrlChange: (value: string) => void;
  adImage: File | null;
  onAdImageChange: (file: File | null) => void;
  onSubmitAd: (override?: { adText: string; claimedUrl: string }) => void;
  loading: boolean;
  error: string | null;
  samples: SampleUrlItem[];
  adSamples: SampleAdItem[];
}

const MAX_IMAGE_BYTES = 5 * 1024 * 1024;
const ALLOWED_TYPES = ['image/png', 'image/jpeg', 'image/webp'];

export function UrlInputPanel({
  mode,
  onModeChange,
  url,
  onUrlChange,
  onSubmitUrl,
  adText,
  onAdTextChange,
  adUrl,
  onAdUrlChange,
  adImage,
  onAdImageChange,
  onSubmitAd,
  loading,
  error,
  samples,
  adSamples,
}: UrlInputPanelProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const urlTabRef = useRef<HTMLButtonElement | null>(null);
  const adTabRef = useRef<HTMLButtonElement | null>(null);
  const [imagePreviewUrl, setImagePreviewUrl] = useState<string | null>(null);
  const [localFileError, setLocalFileError] = useState<string | null>(null);

  useEffect(() => {
    setLocalFileError(null);
  }, [mode]);

  useEffect(() => {
    if (!adImage) {
      setImagePreviewUrl(null);
      return;
    }
    const objectUrl = URL.createObjectURL(adImage);
    setImagePreviewUrl(objectUrl);
    return () => URL.revokeObjectURL(objectUrl);
  }, [adImage]);

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0] ?? null;
    setLocalFileError(null);
    if (!file) {
      onAdImageChange(null);
      return;
    }
    if (!ALLOWED_TYPES.includes(file.type)) {
      setLocalFileError('Please choose a PNG, JPG, or WEBP picture.');
      e.target.value = '';
      return;
    }
    if (file.size > MAX_IMAGE_BYTES) {
      setLocalFileError('That picture is too large. Please choose one smaller than 5 MB.');
      e.target.value = '';
      return;
    }
    onAdImageChange(file);
  };

  const handleUrlFormSubmit = (e: FormEvent) => {
    e.preventDefault();
    onSubmitUrl();
  };

  const handleAdFormSubmit = (e: FormEvent) => {
    e.preventDefault();
    onSubmitAd();
  };

  const handleTabKeyDown = (e: ReactKeyboardEvent<HTMLButtonElement>) => {
    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
      e.preventDefault();
      const nextMode: AnalysisMode = mode === 'url' ? 'advertisement' : 'url';
      onModeChange(nextMode);
      (nextMode === 'url' ? urlTabRef : adTabRef).current?.focus();
    } else if (e.key === 'Home') {
      e.preventDefault();
      onModeChange('url');
      urlTabRef.current?.focus();
    } else if (e.key === 'End') {
      e.preventDefault();
      onModeChange('advertisement');
      adTabRef.current?.focus();
    }
  };

  const combinedError = mode === 'advertisement' ? (localFileError ?? error) : error;

  return (
    <section className="rounded-2xl border-2 border-[#CBD5E1] bg-white p-6 sm:p-8">
      <div className="mb-6 max-w-2xl">
        <h2 className="font-display text-3xl font-bold leading-tight text-[#0F172A] sm:text-[2.15rem]">
          {mode === 'url'
            ? 'Check a website link before you open it'
            : 'Check an advertisement or message before you trust it'}
        </h2>
        <p className="mt-3 text-base leading-relaxed text-[#475569] sm:text-lg">
          {mode === 'url'
            ? 'Paste any link from a text message, email, or search result. We examine the address safely without opening the page.'
            : 'Paste the ad wording, add a screenshot picture, or include the link it sent you. We look for common scam tactics.'}
        </p>
      </div>

      {/* Mode Switcher — Large accessible buttons */}
      <div
        role="tablist"
        aria-label="Choose what you want to check"
        className="mb-6 grid grid-cols-1 gap-3 sm:grid-cols-2"
      >
        <button
          ref={urlTabRef}
          id="tab-url"
          type="button"
          role="tab"
          aria-selected={mode === 'url'}
          aria-controls="panel-url"
          tabIndex={mode === 'url' ? 0 : -1}
          disabled={loading}
          onClick={() => onModeChange('url')}
          onKeyDown={handleTabKeyDown}
          className={`flex min-h-[54px] items-center justify-center gap-2.5 rounded-xl border-2 px-5 py-3 text-base font-bold transition-colors ${
            mode === 'url'
              ? 'border-[#1D4ED8] bg-[#1D4ED8] text-white'
              : 'border-[#CBD5E1] bg-[#F8FAFC] text-[#0F172A] hover:border-[#94A3B8] hover:bg-[#F1F5F9]'
          }`}
        >
          <Globe className="h-5 w-5" aria-hidden="true" />
          Check a website link
        </button>

        <button
          ref={adTabRef}
          id="tab-advertisement"
          type="button"
          role="tab"
          aria-selected={mode === 'advertisement'}
          aria-controls="panel-advertisement"
          tabIndex={mode === 'advertisement' ? 0 : -1}
          disabled={loading}
          onClick={() => onModeChange('advertisement')}
          onKeyDown={handleTabKeyDown}
          className={`flex min-h-[54px] items-center justify-center gap-2.5 rounded-xl border-2 px-5 py-3 text-base font-bold transition-colors ${
            mode === 'advertisement'
              ? 'border-[#1D4ED8] bg-[#1D4ED8] text-white'
              : 'border-[#CBD5E1] bg-[#F8FAFC] text-[#0F172A] hover:border-[#94A3B8] hover:bg-[#F1F5F9]'
          }`}
        >
          <Megaphone className="h-5 w-5" aria-hidden="true" />
          Check an ad or message
        </button>
      </div>

      {mode === 'url' ? (
        <div id="panel-url" role="tabpanel" aria-labelledby="tab-url">
          <form onSubmit={handleUrlFormSubmit} className="space-y-3">
            <label htmlFor="website-url-input" className="block text-base font-bold text-[#0F172A]">
              Website address to check
            </label>
            <div className="flex flex-col gap-3 sm:flex-row">
              <div className="relative flex-1">
                <Link2
                  className="pointer-events-none absolute top-1/2 left-4 h-5 w-5 -translate-y-1/2 text-[#475569]"
                  aria-hidden="true"
                />
                <input
                  id="website-url-input"
                  type="text"
                  value={url}
                  onChange={(e) => onUrlChange(e.target.value)}
                  placeholder="Paste link here, e.g. https://paypa1-secure-verify.xyz"
                  disabled={loading}
                  className="min-h-[56px] w-full rounded-xl border-2 border-[#94A3B8] bg-white py-3.5 pr-12 pl-12 text-lg text-[#0F172A] placeholder-[#64748B] focus:border-[#1D4ED8] focus:outline-none disabled:bg-[#F1F5F9]"
                />
                {url && !loading && (
                  <button
                    type="button"
                    onClick={() => onUrlChange('')}
                    aria-label="Clear website address"
                    className="absolute top-1/2 right-3 flex h-9 w-9 -translate-y-1/2 items-center justify-center rounded-lg text-[#475569] hover:bg-[#F1F5F9] hover:text-[#0F172A]"
                  >
                    <X className="h-5 w-5" />
                  </button>
                )}
              </div>

              <button
                type="submit"
                disabled={loading || !url.trim()}
                className="inline-flex min-h-[56px] shrink-0 items-center justify-center gap-2.5 rounded-xl bg-[#1D4ED8] px-7 py-3.5 text-lg font-bold text-white transition-colors hover:bg-[#1E40AF] disabled:cursor-not-allowed disabled:bg-[#94A3B8]"
              >
                {loading ? (
                  <>
                    <Loader2 className="h-5 w-5 animate-spin" aria-hidden="true" />
                    Checking...
                  </>
                ) : (
                  <>
                    <Search className="h-5 w-5" aria-hidden="true" />
                    Check this link
                  </>
                )}
              </button>
            </div>
          </form>

          {samples.length > 0 && (
            <div className="mt-6 border-t border-[#E2E8F0] pt-5">
              <p className="mb-3 text-base font-bold text-[#334155]">
                Or try an example link to see how it works:
              </p>
              <div className="flex flex-wrap gap-2.5">
                {samples.map((sample) => (
                  <button
                    key={sample.label}
                    type="button"
                    disabled={loading}
                    onClick={() => {
                      onUrlChange(sample.url);
                      onSubmitUrl(sample.url);
                    }}
                    title={sample.description}
                    className="min-h-[44px] rounded-xl border border-[#CBD5E1] bg-[#F8FAFC] px-4 py-2 text-left text-sm font-bold text-[#1E3A8A] transition-colors hover:border-[#1D4ED8] hover:bg-[#EFF6FF] disabled:opacity-50"
                  >
                    {sample.label}
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
      ) : (
        <div id="panel-advertisement" role="tabpanel" aria-labelledby="tab-advertisement">
          <form onSubmit={handleAdFormSubmit} className="space-y-5">
            <div>
              <label htmlFor="ad-text-input" className="mb-2 block text-base font-bold text-[#0F172A]">
                Words or message from the advertisement
              </label>
              <textarea
                id="ad-text-input"
                rows={4}
                value={adText}
                onChange={(e) => onAdTextChange(e.target.value)}
                disabled={loading}
                placeholder="Copy and paste what the ad or text message says..."
                className="w-full rounded-xl border-2 border-[#94A3B8] bg-white px-4 py-3 text-base leading-relaxed text-[#0F172A] placeholder-[#64748B] focus:border-[#1D4ED8] focus:outline-none disabled:bg-[#F1F5F9]"
              />
            </div>

            <div className="grid grid-cols-1 gap-5 md:grid-cols-2">
              <div>
                <label htmlFor="ad-url-input" className="mb-2 block text-base font-bold text-[#0F172A]">
                  Link inside the ad (if any)
                </label>
                <div className="relative">
                  <Link2
                    className="pointer-events-none absolute top-1/2 left-4 h-5 w-5 -translate-y-1/2 text-[#475569]"
                    aria-hidden="true"
                  />
                  <input
                    id="ad-url-input"
                    type="text"
                    value={adUrl}
                    onChange={(e) => onAdUrlChange(e.target.value)}
                    disabled={loading}
                    placeholder="https://example.com"
                    className="min-h-[54px] w-full rounded-xl border-2 border-[#94A3B8] bg-white py-3 pr-4 pl-12 text-base text-[#0F172A] placeholder-[#64748B] focus:border-[#1D4ED8] focus:outline-none disabled:bg-[#F1F5F9]"
                  />
                </div>
              </div>

              <div>
                <span className="mb-2 block text-base font-bold text-[#0F172A]">
                  Picture or screenshot of the ad (optional)
                </span>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept="image/png,image/jpeg,image/webp"
                  onChange={handleFileChange}
                  disabled={loading}
                  className="hidden"
                />

                {!adImage ? (
                  <button
                    type="button"
                    disabled={loading}
                    onClick={() => fileInputRef.current?.click()}
                    className="flex min-h-[54px] w-full items-center justify-center gap-2.5 rounded-xl border-2 border-dashed border-[#64748B] bg-[#F8FAFC] px-4 py-3 text-base font-bold text-[#0F172A] transition-colors hover:border-[#1D4ED8] hover:bg-[#EFF6FF] disabled:opacity-50"
                  >
                    <ImagePlus className="h-5 w-5 text-[#1D4ED8]" aria-hidden="true" />
                    Choose a picture from your device
                  </button>
                ) : (
                  <div className="flex items-center justify-between gap-3 rounded-xl border-2 border-[#CBD5E1] bg-[#F8FAFC] p-2.5">
                    <div className="flex items-center gap-3 overflow-hidden">
                      {imagePreviewUrl && (
                        <img
                          src={imagePreviewUrl}
                          alt="Selected advertisement screenshot"
                          className="h-12 w-12 shrink-0 rounded-lg border border-[#CBD5E1] object-cover"
                        />
                      )}
                      <span className="truncate text-sm font-bold text-[#0F172A]">
                        {adImage.name}
                      </span>
                    </div>
                    <button
                      type="button"
                      disabled={loading}
                      onClick={() => {
                        onAdImageChange(null);
                        if (fileInputRef.current) fileInputRef.current.value = '';
                      }}
                      className="inline-flex min-h-[40px] shrink-0 items-center gap-1.5 rounded-lg border border-[#FCA5A5] bg-[#FEF2F2] px-3 py-1.5 text-sm font-bold text-[#B91C1C] hover:bg-[#FEE2E2]"
                    >
                      <Trash2 className="h-4 w-4" aria-hidden="true" />
                      Remove
                    </button>
                  </div>
                )}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <button
                type="submit"
                disabled={loading || (!adText.trim() && !adUrl.trim() && !adImage)}
                className="inline-flex min-h-[56px] w-full items-center justify-center gap-2.5 rounded-xl bg-[#1D4ED8] px-7 py-3.5 text-lg font-bold text-white transition-colors hover:bg-[#1E40AF] disabled:cursor-not-allowed disabled:bg-[#94A3B8] sm:w-auto"
              >
                {loading ? (
                  <>
                    <Loader2 className="h-5 w-5 animate-spin" aria-hidden="true" />
                    Checking ad...
                  </>
                ) : (
                  <>
                    <Search className="h-5 w-5" aria-hidden="true" />
                    Check this ad
                  </>
                )}
              </button>

              {(adText || adUrl || adImage) && !loading && (
                <button
                  type="button"
                  onClick={() => {
                    onAdTextChange('');
                    onAdUrlChange('');
                    onAdImageChange(null);
                    setLocalFileError(null);
                    if (fileInputRef.current) fileInputRef.current.value = '';
                  }}
                  className="inline-flex min-h-[56px] items-center justify-center rounded-xl border-2 border-[#CBD5E1] bg-[#F8FAFC] px-5 py-3.5 text-base font-bold text-[#334155] transition-colors hover:border-[#94A3B8] hover:bg-[#F1F5F9]"
                >
                  Clear form
                </button>
              )}
            </div>
          </form>

          {adSamples.length > 0 && (
            <div className="mt-6 border-t border-[#E2E8F0] pt-5">
              <p className="mb-3 text-base font-bold text-[#334155]">
                Or try an example advertisement:
              </p>
              <div className="flex flex-wrap gap-2.5">
                {adSamples.map((sample) => (
                  <button
                    key={sample.label}
                    type="button"
                    disabled={loading}
                    onClick={() => {
                      onAdTextChange(sample.ad_text);
                      onAdUrlChange(sample.claimed_url);
                      onAdImageChange(null);
                      setLocalFileError(null);
                      if (fileInputRef.current) fileInputRef.current.value = '';
                      onSubmitAd({ adText: sample.ad_text, claimedUrl: sample.claimed_url });
                    }}
                    title={sample.description}
                    className="min-h-[44px] rounded-xl border border-[#CBD5E1] bg-[#F8FAFC] px-4 py-2 text-left text-sm font-bold text-[#1E3A8A] transition-colors hover:border-[#1D4ED8] hover:bg-[#EFF6FF] disabled:opacity-50"
                  >
                    {sample.label}
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {combinedError && (
        <div
          role="alert"
          className="mt-5 flex items-start gap-3 rounded-xl border-2 border-[#FCA5A5] bg-[#FEF2F2] p-4 text-base font-medium text-[#991B1B]"
        >
          <AlertCircle className="mt-0.5 h-6 w-6 shrink-0 text-[#B91C1C]" aria-hidden="true" />
          <span>{combinedError}</span>
        </div>
      )}
    </section>
  );
}
