import { describe, expect, it } from 'vitest';
import type { Finding, Match } from '../../api/types';
import { topRisks } from './OverviewPage';

const finding = (over: Partial<Finding>): Finding => ({
  id: 'f1',
  status: 'open',
  rule_id: 'APP-001',
  area: 'APP',
  module: 'billing-api',
  repository_id: 'r1',
  repository: 'sample-repo',
  severity: 'medium',
  confidence: 'high',
  title: 'Finding',
  file: 'a.py',
  line: 1,
  snippet: null,
  owasp: null,
  st011: null,
  first_seen: '2026-12-01T00:00:00Z',
  ...over,
});

const match = (over: Partial<Match>): Match => ({
  id: 'm1',
  component: 'lib',
  version: '1.0.0',
  module: 'web-ui',
  resource: null,
  advisory: { id: 'adv', title: 'Advisory', url: 'https://example.com' },
  cves: [],
  is_zero_day: false,
  confidence: 'medium',
  verdict: 'affected',
  reason: 'version below fix',
  kind: 'advisory_match',
  ...over,
});

describe('topRisks', () => {
  it('ranks by severity, keeps only open / possibly affected items and caps the list', () => {
    const risks = topRisks(
      [
        finding({ title: 'low one', severity: 'low' }),
        finding({ title: 'high one', severity: 'high' }),
        finding({ title: 'fixed critical', severity: 'critical', status: 'fixed' }),
      ],
      [
        match({ advisory: { id: 'z', title: 'ZD', url: '' }, is_zero_day: true }),
        match({ advisory: { id: 'n', title: 'Not affected', url: '' }, verdict: 'not_affected', is_zero_day: true }),
      ],
      2,
    );
    expect(risks.map((r) => [r.sev, r.title, r.route])).toEqual([
      ['critical', 'Zero-day: ZD', 'matches'],
      ['high', 'high one', 'findings'],
    ]);
  });
});
