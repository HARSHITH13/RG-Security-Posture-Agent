import { http, HttpResponse, delay } from 'msw';
import type { ChatRequest, DraftPayload } from '../api/types';
import {
  sampleAdvisories,
  sampleBlastRadius,
  sampleChatAnswer,
  sampleFindings,
  sampleGraph,
  sampleMatches,
  sampleMe,
  sampleOverview,
} from './data';

export const handlers = [
  http.get('/api/me', () => HttpResponse.json(sampleMe)),
  http.get('/api/overview', () => HttpResponse.json(sampleOverview)),
  http.get('/api/findings', () => HttpResponse.json(sampleFindings)),
  http.get('/api/advisories', () => HttpResponse.json(sampleAdvisories)),
  http.get('/api/matches', () => HttpResponse.json(sampleMatches)),
  http.get('/api/graph', () => HttpResponse.json(sampleGraph)),
  http.get('/api/graph/blast-radius', ({ request }) =>
    HttpResponse.json(sampleBlastRadius(new URL(request.url).searchParams.get('advisory') ?? '')),
  ),
  http.post('/api/scan', async () => {
    await delay(400);
    return HttpResponse.json({ scan_id: 'mock-scan-1' }, { status: 202 });
  }),
  http.get('/api/scans/:id', ({ params }) =>
    HttpResponse.json({
      id: String(params.id),
      status: 'succeeded',
      started_at: new Date().toISOString(),
      finished_at: new Date().toISOString(),
      duration_s: 1,
      stats: {},
      error_class: null,
    }),
  ),
  http.post('/api/ingest', async () => {
    await delay(400);
    return HttpResponse.json({ run_id: 'mock-run-1' }, { status: 202 });
  }),
  http.get('/api/ingest/runs', () =>
    HttpResponse.json([
      {
        id: 'mock-run-1',
        run_key: 'manual-mock',
        status: 'succeeded',
        started_at: new Date().toISOString(),
        finished_at: new Date().toISOString(),
        stats: {},
        error_class: null,
      },
    ]),
  ),
  http.post('/api/chat', async ({ request }) => {
    const body = (await request.json()) as Partial<ChatRequest> | null;
    await delay(350);
    return HttpResponse.json(sampleChatAnswer(typeof body?.message === 'string' ? body.message : ''));
  }),
  http.post('/api/drafts', async ({ request }) => {
    const body = (await request.json()) as { payload?: DraftPayload } | null;
    const payload: DraftPayload = body?.payload ?? { title: 'Draft', description: '', severity: null, refs: [] };
    return HttpResponse.json(
      { id: 'mock-draft-1', kind: 'ticket', status: 'draft', payload, external_ref: null, created_at: new Date().toISOString() },
      { status: 201 },
    );
  }),
  http.post('/api/drafts/:id/confirm', ({ params }) =>
    HttpResponse.json({ id: String(params.id), status: 'confirmed', external_ref: 'mock-ado:42' }),
  ),
];
