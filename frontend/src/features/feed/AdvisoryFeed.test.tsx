import { describe, expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import { http, HttpResponse } from 'msw';
import { server } from '../../mocks/server';
import { renderWithClient } from '../../test/utils';
import type { Advisory } from '../../api/types';
import { AdvisoryFeed } from './AdvisoryFeed';

const HOSTILE = '<img src=x onerror="alert(1)"><b>bold</b><script>alert(2)</script>';

const advisory = (over: Partial<Advisory>): Advisory => ({
  id: 'a1',
  title: 'Test advisory',
  url: 'https://thehackernews.com/2026/12/test.html',
  source_attribution: 'Source: The Hacker News',
  cves: ['CVE-2026-12345'],
  owasp: 'A03:2021 Injection',
  is_zero_day: false,
  actively_exploited: false,
  severity: 'high',
  first_seen: new Date().toISOString(),
  summary: HOSTILE,
  ...over,
});

describe('AdvisoryFeed', () => {
  it('renders an HTML summary literally as text, not as markup', async () => {
    server.use(http.get('/api/advisories', () => HttpResponse.json([advisory({})])));
    renderWithClient(<AdvisoryFeed />);

    const summary = await screen.findByText(HOSTILE);
    expect(summary.textContent).toBe(HOSTILE);

    const feed = screen.getByTestId('advisory-feed');
    expect(feed.querySelector('img')).toBeNull();
    expect(feed.querySelector('script')).toBeNull();
    expect(feed.querySelector('b:not(.adv-title)')).toBeNull();

    expect(screen.getByText(/Source: The Hacker News/)).toBeTruthy();
    const link = screen.getByRole('link', { name: 'Read the original report' });
    expect(link.getAttribute('rel')).toBe('noopener noreferrer');
    expect(link.getAttribute('href')).toBe('https://thehackernews.com/2026/12/test.html');
  });

  it('does not render a link for non-http(s) URLs', async () => {
    server.use(
      http.get('/api/advisories', () => HttpResponse.json([advisory({ url: 'javascript:alert(1)', summary: 'plain' })])),
    );
    renderWithClient(<AdvisoryFeed />);
    await screen.findByText('plain');
    expect(screen.queryByRole('link')).toBeNull();
  });
});
