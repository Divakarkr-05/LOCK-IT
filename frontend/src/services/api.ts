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

export async function analyzeUrl(url: string): Promise<AnalyzeResponse> {
  const response = await fetch(buildUrl('/api/analyze'), {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ url }),
  });

  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return (await response.json()) as AnalyzeResponse;
}

export async function analyzeAdvertisement(params: {
  adText: string;
  claimedUrl: string;
  imageFile: File | null;
}): Promise<AnalyzeResponse> {
  const formData = new FormData();
  formData.append('ad_text', params.adText);
  formData.append('claimed_url', params.claimedUrl);
  if (params.imageFile) {
    formData.append('image', params.imageFile);
  }

  const response = await fetch(buildUrl('/api/analyze-ad'), {
    method: 'POST',
    body: formData,
  });

  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return (await response.json()) as AnalyzeResponse;
}

export async function fetchSamples(): Promise<{
  samples: SampleUrlItem[];
  ad_samples: SampleAdItem[];
}> {
  const response = await fetch(buildUrl('/api/samples'));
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
}

export async function fetchHealth(): Promise<HealthResponse | null> {
  try {
    const response = await fetch(buildUrl('/api/health'));
    if (!response.ok) return null;
    return (await response.json()) as HealthResponse;
  } catch {
    return null;
  }
}

export async function sendChatMessage(params: {
  message: string;
  history: ChatMessage[];
  scanContext: AnalyzeResponse | null;
}): Promise<ChatResponse> {
  const response = await fetch(buildUrl('/api/chat'), {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      message: params.message,
      history: params.history,
      scan_context: params.scanContext,
    }),
  });

  if (!response.ok) {
    return parseErrorOrThrow(response);
  }
  return (await response.json()) as ChatResponse;
}
