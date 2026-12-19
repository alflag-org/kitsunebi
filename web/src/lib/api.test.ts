import { afterEach, describe, expect, it, vi } from 'vitest';
import { api, session } from './api';
import { canRetryRead, operatorError } from './errors';

afterEach(() => vi.restoreAllMocks());

describe('api client', () => {
  it('uses the versioned same-origin endpoint and parses successful JSON', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('{"items":[{"id":"svc-1"}]}', { status: 200, headers: { 'content-type': 'application/json' } }));

    const result = await api<{ items: { id: string }[] }>('/execution-units');

    expect(result.data?.items[0].id).toBe('svc-1');
    expect(fetchMock).toHaveBeenCalledWith('/api/v1/execution-units', expect.objectContaining({ credentials: 'same-origin' }));
    expect(fetchMock.mock.calls[0][1]).toEqual(expect.objectContaining({ headers: expect.any(Headers) }));
    const headers = (fetchMock.mock.calls[0][1] as RequestInit).headers as Headers;
    expect(headers.get('Accept')).toBe('application/json');
  });

  it('returns the request id and server message on API errors', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('{"message":"capability unavailable"}', { status: 409, headers: { 'x-request-id': 'req-42' } }));

    await expect(api('/execution-units')).resolves.toEqual({ error: { status: 409, message: 'capability unavailable', requestId: 'req-42' } });
  });

  it('keeps diagnostic details out of notices and offers retry only for transient reads', () => {
    const failure = { status: 503, message: 'private-upstream-host', requestId: 'internal-request' };
    expect(operatorError(failure)).toBe('The controller could not complete the request.');
    expect(canRetryRead(failure)).toBe(true);
    const denial = { ...failure, status: 403 };
    expect(operatorError(denial)).toContain('permission');
    expect(canRetryRead(denial)).toBe(false);
  });

  it('fetches the authenticated same-origin session for CSRF initialization', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('{"csrf_token":"csrf-1"}', { status: 200, headers: { 'content-type': 'application/json' } }));

    await expect(session()).resolves.toEqual({ data: { csrf_token: 'csrf-1' } });
    expect(fetchMock).toHaveBeenCalledWith('/api/v1/session', expect.objectContaining({ method: 'POST', credentials: 'same-origin' }));
  });

  it('does not treat an HTML fallback page as a successful API response', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('<html>fallback</html>', { status: 200, headers: { 'content-type': 'text/html' } }));

    await expect(api('/execution-units')).resolves.toEqual({ error: { status: 502, message: 'Controller returned a non-JSON response' } });
  });
});
