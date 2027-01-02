import createClient from 'openapi-fetch';
import type { Client as FetchClient } from 'openapi-fetch';
import type { paths, components, operations } from './schema';
import type { ConsoleClient } from './consoleClient';

export type Client = FetchClient<paths>;
export type Principal = operations['currentPrincipal']['responses'][200]['content']['application/json'];

export class APIError extends Error {
  readonly status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}
const messages: Record<number, string> = {
  400: 'Check the request fields', 401: 'Sign in required', 403: 'Insufficient permissions',
  404: 'Resource not found', 409: 'Resource conflict', 413: 'Payload too large',
  415: 'Unsupported media type', 422: 'Incompatible configuration', 426: 'HTTPS required',
  429: 'Too many requests', 500: 'Controller error', 502: 'Bad gateway',
  503: 'Service unavailable', 504: 'Gateway timeout'
};
export async function unwrap<T>(call: Promise<{ data?: T; error?: unknown; response: Response }>): Promise<T> {
  const { response, data, error } = await call;
  if (!response.ok) {
    const problem = error as Partial<components['schemas']['Problem']> | undefined;
    const status = response.status;
    const heading = problem?.title || messages[status] || response.statusText || 'Request failed';
    throw new APIError(`${status} · ${heading}${problem?.detail ? ': ' + problem.detail : ''}`, status);
  }
  return data as T;
}

export function connect(bearer: string, expired: () => void) {
  let csrf: string | undefined;
  const client = createClient<paths>({ baseUrl: location.origin, fetch: window.fetch.bind(window), cache: 'no-store', credentials: bearer ? 'omit' : 'same-origin' });
  client.use({
    onRequest({ request }) {
      if (bearer) request.headers.set('Authorization', `Bearer ${bearer}`);
      if (csrf && request.method !== 'GET') request.headers.set('X-CSRF-Token', csrf);
    },
    onResponse({ response, schemaPath }) {
      if (response.status === 401 && schemaPath !== '/auth/me' && schemaPath !== '/auth/logout') expired();
      // Keep proxy errors (including HTML) from obscuring the HTTP status.
      if (!response.ok && !response.headers.get('content-type')?.includes('json')) {
        return new Response(null, { status: response.status, statusText: response.statusText });
      }
    }
  });
  const consoleClient: ConsoleClient = {
    ticket(projectID, vmID, signal) {
      return unwrap(client.POST('/api/v1/projects/{projectID}/vms/{vmID}/console', {
        params: { path: { projectID, vmID } }, signal, redirect: 'error'
      }));
    }
  };
  function upload(path: string, file: File, onProgress?: (loaded: number, total: number) => void): Promise<Record<string, unknown>> {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open('POST', location.origin + path);
      xhr.withCredentials = !bearer;
      xhr.setRequestHeader('Content-Type', 'application/octet-stream');
      if (bearer) xhr.setRequestHeader('Authorization', `Bearer ${bearer}`);
      if (csrf) xhr.setRequestHeader('X-CSRF-Token', csrf);
      xhr.upload.onprogress = (e) => {
        if (onProgress && e.lengthComputable) onProgress(e.loaded, e.total);
      };
      xhr.onload = () => {
        if (xhr.status === 401) expired();
        let parsed: Record<string, unknown> = {};
        try { parsed = xhr.responseText ? JSON.parse(xhr.responseText) : {}; } catch {}
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve(parsed);
        } else {
          const title = typeof parsed.title === 'string' && parsed.title ? parsed.title : messages[xhr.status] || xhr.statusText || 'Upload failed';
          const detail = typeof parsed.detail === 'string' && parsed.detail ? ': ' + parsed.detail : '';
          reject(new Error(`${xhr.status} · ${title}${detail}`));
        }
      };
      xhr.onerror = () => reject(new Error('Network error during upload.'));
      xhr.send(file);
    });
  }
  return {
    client, consoleClient, upload,
    setCSRF(token: string) { csrf = token; },
    async identify() {
      const me = await unwrap(client.GET('/auth/me'));
      csrf = me.csrf_token;
      return me;
    }
  };
}
