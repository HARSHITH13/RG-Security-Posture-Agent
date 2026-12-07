import { http, HttpResponse, delay } from 'msw';
import type { ChatRequest } from '../api/types';
import {
  sampleAdvisories,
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
];
