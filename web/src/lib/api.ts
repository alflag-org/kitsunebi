import type { ApiError, ApiResult } from './types';

const API_PREFIX = '/api/v1';

function isAbortError(cause: unknown): boolean {
  return cause instanceof Error && cause.name === 'AbortError';
}

async function readError(response: Response): Promise<ApiError> {
  const requestId = response.headers.get('x-request-id') ?? undefined;
  let message = response.status === 0 ? 'Controller is unreachable' : `Request failed (${response.status})`;
  let code: string | undefined;
  try {
    const body = await response.json() as { message?: string; error?: string; code?: string };
    code = body.code;
    message = body.message ?? body.error ?? message;
  } catch {
    // Some gateways return an empty body. Keep the status-derived message.
  }
  return { status: response.status, message, requestId, code };
}

/** Versioned management resources. Authentication is supplied by the same-origin session. */
export async function api<T>(path: string, init: RequestInit = {}, request: typeof fetch = fetch): Promise<ApiResult<T>> {
  const headers = new Headers(init.headers);
  headers.set('Accept', 'application/json');
  if (init.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
  let response: Response;
  try {
    response = await request(`${API_PREFIX}${path}`, { ...init, credentials: 'same-origin', headers });
  } catch (cause) {
    if (isAbortError(cause)) throw cause;
    return { error: { status: 0, message: 'Controller is unreachable' } };
  }
  if (!response.ok) return { error: await readError(response) };
  if (response.status === 204) return { data: undefined as T };
  const contentType = response.headers.get('content-type') ?? '';
  if (!contentType.includes('json')) return { error: { status: 502, message: 'Controller returned a non-JSON response' } };
  try {
    return { data: await response.json() as T };
  } catch {
    return { error: { status: 502, message: 'Controller returned invalid JSON' } };
  }
}

export type SessionResponse = { csrf_token: string };

/** Fetch the short-lived CSRF token from the authenticated same-origin session. */
export function session(signal?: AbortSignal): Promise<ApiResult<SessionResponse>> {
  return api<SessionResponse>('/session', { method: 'POST', signal });
}

export function wsUrl(path: string): string {
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${protocol}//${window.location.host}${API_PREFIX}${path}`;
}
