import type {
  AnalyzeResponse,
  ChatMessage,
  ChatResponse,
  HealthResponse,
  SampleAdItem,
  SampleUrlItem,
} from '../types/analysis';

const rawBaseUrl = import.meta.env.VITE_API_BASE_URL as string | undefined;
const API_BASE = rawBaseUrl ? rawBaseUrl.replace(/\/+$/, '') : '';

function buildUrl(path: string): string {
  return API_BASE ? `${API_BASE}${path}` : path;
}

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

async function parseErrorOrThrow(response: Response): Promise<never> {
  const data = await response.json().catch(() => null);
  const detail =
    (data && typeof data.detail === 'string' && data.detail) ||
    (Array.isArray(data?.detail) && data.detail[0]?.msg) ||
    `Request failed with status ${response.status}`;
  throw new ApiError(detail, response.status);
}

const DEFAULT_SCAN_TIMEOUT_MS = 15000;
const DEFAULT_CHAT_TIMEOUT_MS = 20000;
const DEFAULT_META_TIMEOUT_MS = 8000;

async function fetchWithTimeout(
  url: string,
  options: RequestInit = {},
  timeoutMs: number = DEFAULT_SCAN_TIMEOUT_MS,
  externalSignal?: AbortSignal
): Promise<Response> {
  const controller = new AbortController();
  let timedOut = false;

  const timerId = globalThis.setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  const onExternalAbort = () => controller.abort();
  if (externalSignal) {
    if (externalSignal.aborted) {
      globalThis.clearTimeout(timerId);
      controller.abort();
    } else {
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }
  }

  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      if (timedOut) {
        throw new ApiError(
          'The safety check took too long to respond. Please try again in a moment.',
          408
        );
      }
      throw err;
    }
    throw err;
  } finally {
    globalThis.clearTimeout(timerId);
    if (externalSignal) {
      externalSignal.removeEventListener('abort', onExternalAbort);
    }
  }
}

export async function analyzeUrl(
  url: string,
  signal?: AbortSignal
): Promise<AnalyzeResponse> {
  const response = await fetchWithTimeout(
    buildUrl('/api/analyze'),
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ url }),
    },
    DEFAULT_SCAN_TIMEOUT_MS,
    signal
  );

  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return (await response.json()) as AnalyzeResponse;
}

export async function analyzeAdvertisement(
  params: {
    adText: string;
    claimedUrl: string;
    imageFile: File | null;
  },
  signal?: AbortSignal
): Promise<AnalyzeResponse> {
  const formData = new FormData();
  formData.append('ad_text', params.adText);
  formData.append('claimed_url', params.claimedUrl);
  if (params.imageFile) {
    formData.append('image', params.imageFile);
  }

  const response = await fetchWithTimeout(
    buildUrl('/api/analyze-ad'),
    {
      method: 'POST',
      body: formData,
    },
    DEFAULT_SCAN_TIMEOUT_MS,
    signal
  );

  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return (await response.json()) as AnalyzeResponse;
}

export async function fetchSamples(): Promise<{
  samples: SampleUrlItem[];
  ad_samples: SampleAdItem[];
}> {
  try {
    const response = await fetchWithTimeout(
      buildUrl('/api/samples'),
      {},
      DEFAULT_META_TIMEOUT_MS
    );
    if (!response.ok) {
      return { samples: [], ad_samples: [] };
    }
    const data = (await response.json()) as {
      samples?: SampleUrlItem[];
      ad_samples?: SampleAdItem[];
    };
    return {
      samples: data.samples ?? [],
      ad_samples: data.ad_samples ?? [],
    };
  } catch {
    return { samples: [], ad_samples: [] };
  }
}

export async function fetchHealth(): Promise<HealthResponse | null> {
  try {
    const response = await fetchWithTimeout(
      buildUrl('/api/health'),
      {},
      DEFAULT_META_TIMEOUT_MS
    );
    if (!response.ok) return null;
    return (await response.json()) as HealthResponse;
  } catch {
    return null;
  }
}

export async function sendChatMessage(
  params: {
    message: string;
    history: ChatMessage[];
    scanContext: AnalyzeResponse | null;
  },
  signal?: AbortSignal
): Promise<ChatResponse> {
  const response = await fetchWithTimeout(
    buildUrl('/api/chat'),
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        message: params.message,
        history: params.history,
        scan_context: params.scanContext,
      }),
    },
    DEFAULT_CHAT_TIMEOUT_MS,
    signal
  );

  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return (await response.json()) as ChatResponse;
}
