import type { ApiError } from './types';

function isUnsupportedError(error: ApiError): boolean {
  return error.status === 501 || error.code === 'unsupported';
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

export function canRetryRead(error: ApiError): boolean {
  if (isUnsupportedError(error)) return false;
  return error.status === 0 || error.status === 408 || error.status === 429 || error.status >= 500;
}
