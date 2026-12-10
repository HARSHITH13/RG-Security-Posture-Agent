import { describe, expect, it } from 'vitest';
import type { Match } from '../../api/types';
import { drillItems } from './DrillModal';

const match = (over: Partial<Match>): Match => ({
  id: 'm1',
  component: 'lib',
  version: '1.0.0',
  module: 'ClientApp',
  resource: null,
  advisory: { id: 'adv', title: 'Advisory', url: 'https://example.com' },
  cves: [],
  is_zero_day: false,
  confidence: 'high',
  verdict: 'affected',
  reason: 'in affected range',
  kind: 'advisory_match',
  ...over,
});

describe('drillItems (THREAT)', () => {
  it('lists only matches that count toward the cell, like the backend score', () => {
    const items = drillItems({ area: 'THREAT', module: 'ClientApp' }, [], [
      match({ component: 'affected' }),
      match({ component: 'unknown', verdict: 'unknown', confidence: 'medium' }),
      match({ component: 'not-affected', verdict: 'not_affected' }),
      match({ component: 'low', verdict: 'unknown', confidence: 'low' }),
      match({ component: 'other-module', module: 'web-ui' }),
    ]);
    expect(items.map((i) => i.title)).toEqual(['affected 1.0.0', 'unknown 1.0.0']);
  });
});
