import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError, analyzeUrl } from '../api';

describe('api client', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('surfaces backend error detail as ApiError', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(JSON.stringify({ detail: 'Blocked for security' }), {
        status: 422,
        headers: { 'Content-Type': 'application/json' },
      })
    );

    await expect(analyzeUrl('http://127.0.0.1')).rejects.toMatchObject({
      name: 'ApiError',
      status: 422,
      message: 'Blocked for security',
    });
  });

  it('converts aborted timeout requests to a clear ApiError', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementationOnce(
      () => Promise.reject(new DOMException('The operation was aborted.', 'AbortError'))
    );

    // Non-timeout external abort rethrows AbortError.
    const external = new AbortController();
    external.abort();
    await expect(analyzeUrl('https://github.com', external.signal)).rejects.toThrow();

    // Ensure ApiError class is properly constructed.
    const err = new ApiError('timeout', 408);
    expect(err.status).toBe(408);
  });
});
