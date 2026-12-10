import type {
  Advisory,
  BlastRadius,
  ChatRequest,
  ChatResponse,
  Draft,
  DraftConfirmed,
  DraftPayload,
  Finding,
  Graph,
  IngestAccepted,
  IngestRun,
  Match,
  Me,
  Overview,
  ScanAccepted,
  ScanRequest,
  ScanStatus,
} from './types';

/** Error with a user-safe message only (problem+json `title` or a generic text). */
export class ApiError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

async function safeTitle(res: Response): Promise<string> {
  const type = res.headers.get('content-type') ?? '';
  if (type.includes('application/problem+json') || type.includes('application/json')) {
    // rgsec:ignore APP-LOG-001 unparsable error bodies intentionally fall back to a generic message
    try {
      const body: unknown = await res.json();
      if (body && typeof body === 'object' && 'title' in body) {
        const title = (body as { title: unknown }).title;
        if (typeof title === 'string' && title.length > 0) return title.slice(0, 200);
      }
    } catch {
      // fall through to the generic message
    }
  }
  return `Request failed (${res.status})`;
}

async function request<T>(path: `/api/${string}`, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    credentials: 'same-origin',
    headers: { Accept: 'application/json', ...(init?.headers ?? {}) },
  });
  if (!res.ok) throw new ApiError(res.status, await safeTitle(res));
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

function post<T>(path: `/api/${string}`, body?: unknown): Promise<T> {
  return request<T>(path, {
    method: 'POST',
    headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

export const api = {
  me: () => request<Me>('/api/me'),
  overview: () => request<Overview>('/api/overview'),
  findings: () => request<Finding[]>('/api/findings'),
  advisories: () => request<Advisory[]>('/api/advisories'),
  matches: () => request<Match[]>('/api/matches'),
  graph: () => request<Graph>('/api/graph'),
  blastRadius: (advisoryId: string) =>
    request<BlastRadius>(`/api/graph/blast-radius?advisory=${encodeURIComponent(advisoryId)}`),
  scan: (body: ScanRequest) => post<ScanAccepted>('/api/scan', body),
  scanStatus: (id: string) => request<ScanStatus>(`/api/scans/${encodeURIComponent(id)}`),
  ingest: () => post<IngestAccepted>('/api/ingest'),
  ingestRuns: () => request<IngestRun[]>('/api/ingest/runs'),
  chat: (body: ChatRequest) => post<ChatResponse>('/api/chat', body),
  createDraft: (payload: DraftPayload) => post<Draft>('/api/drafts', { kind: 'ticket', payload }),
  // Confirmation is the only write to an external system; it carries the CSRF header the API requires.
  confirmDraft: (id: string) =>
    request<DraftConfirmed>(`/api/drafts/${encodeURIComponent(id)}/confirm`, {
      method: 'POST',
      headers: { 'X-Requested-With': 'rgsec' },
    }),
};

/** Only allow http(s) links from API data, so `javascript:` and similar schemes never reach an href. */
export function safeExternalUrl(url: string | null | undefined): string | null {
  if (!url) return null;
  try {
    const u = new URL(url);
    return u.protocol === 'https:' || u.protocol === 'http:' ? u.href : null;
  } catch {
    return null;
  }
}
