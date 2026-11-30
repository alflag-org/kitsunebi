import type { ApiError, JsonObject } from './types';

export type StateTone = 'good' | 'warn' | 'bad' | 'neutral';
export type DriftState = 'drift' | 'in-sync' | 'unknown';

export function isUnsupportedError(error?: ApiError): boolean {
  return Boolean(error && (error.status === 501 || error.code === 'unsupported' || /unsupported|capability/i.test(error.message)));
}

export function operatorError(error: ApiError): string {
  if (isUnsupportedError(error)) return 'This feature is unavailable here.';
  switch (error.status) {
    case 0: return 'Cannot reach the controller. Check your connection.';
    case 400:
    case 422: return 'Check the values and try again.';
    case 401: return 'Sign in again to continue.';
    case 403: return 'You do not have permission for this request.';
    case 404: return 'The requested item could not be found.';
    case 408:
    case 504: return 'The request timed out.';
    case 409:
    case 412: return 'The item has changed since it was loaded.';
    case 413: return 'The upload exceeds the size limit.';
    case 429: return 'Too many requests. Try again shortly.';
    default: return 'The controller could not complete the request.';
  }
}

export function isOfflineError(error?: ApiError): boolean {
  return Boolean(error && (error.status === 0 || /unreachable|offline|network/i.test(error.message)));
}

export function canRetryRead(error: ApiError): boolean {
  if (isUnsupportedError(error)) return false;
  return error.status === 0 || error.status === 408 || error.status === 429 || error.status >= 500;
}

export function stateTone(value: unknown): StateTone {
  const text = String(value ?? '').trim().toLowerCase();
  if (/fail|error|offline|unhealthy|unready|unreachable|degraded/.test(text)) return 'bad';
  if (/warn|pending|maintenance|draining/.test(text)) return 'warn';
  if (/^(active|ready|accepted|accepting|running|healthy|verified|in sync|synced|ok)$/.test(text)) return 'good';
  return 'neutral';
}

export function driftState(resource: JsonObject): DriftState {
  const value = resource.drift ?? resource.reconciliation;
  if (value === undefined || value === null || value === '') return 'unknown';
  if (typeof value === 'boolean') return value ? 'drift' : 'in-sync';
  const text = String(value).trim().toLowerCase();
  if (['in sync', 'in-sync', 'synced', 'none', 'clear', 'ok'].includes(text)) return 'in-sync';
  if (/drift|diverg|mismatch|out.of.sync|changed/.test(text)) return 'drift';
  return 'unknown';
}
