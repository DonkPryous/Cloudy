// The only place that talks to the controller. Same origin only (relative URLs, the session cookie is
// HttpOnly). The cookie alone is not enough, because another app on the phone can read it: login returns a
// session secret once, kept here in memory only (never in web storage), and every call carries it. Every
// mutation also carries a fresh Idempotency-Key.

import { ApiError } from './errors';

/** Replaceable in tests. */
export const net = {
  fetch: (url: string, init: RequestInit): Promise<Response> => fetch(url, init),
  uuid: (): string => crypto.randomUUID(),
  /** Offer text as a file download (a client profile: the one place a secret leaves the phone). */
  save(filename: string, text: string): void {
    const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
};

let secret = '';
export const forgetSession = (): void => {
  secret = '';
};

async function send<T>(method: string, path: string, body: unknown, headers: Record<string, string>): Promise<{ data: T; headers: Headers }> {
  const init: RequestInit = { method, headers, credentials: 'same-origin', cache: 'no-store' };
  if (body !== undefined) init.body = JSON.stringify(body);
  const response = await net.fetch('/api/v1' + path, init);
  const text = await response.text();
  let data: unknown = {};
  try {
    data = text === '' ? {} : JSON.parse(text);
  } catch {
    data = undefined;
  }
  if (!response.ok) {
    const detail = data && typeof data === 'object' ? (data as Record<string, unknown>) : {};
    const retry = Number(response.headers.get('Retry-After'));
    throw new ApiError(response.status, typeof detail.code === 'string' ? detail.code : '', { ...detail, ...(retry > 0 ? { retryAfter: retry } : {}) });
  }
  return { data: data as T, headers: response.headers };
}

/** Signs in; the response carries the session secret, which no other call ever returns. */
export async function login(password: string): Promise<void> {
  secret = (await request<{ csrf_token: string }>('POST', '/session', { password })).data.csrf_token;
}

export async function request<T = Record<string, unknown>>(method: string, path: string, body?: unknown, extra: Record<string, string> = {}): Promise<{ data: T; headers: Headers }> {
  const headers = { ...extra, 'X-CSRF-Token': secret };
  if (method === 'GET') return send<T>(method, path, undefined, headers);
  return send<T>(method, path, body, { ...headers, 'Content-Type': 'application/json', 'Idempotency-Key': net.uuid() });
}

export const get = async <T>(path: string): Promise<T> => (await request<T>('GET', path)).data;
