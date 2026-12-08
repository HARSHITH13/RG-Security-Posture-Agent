import { describe, expect, it } from 'vitest';
import type { Finding } from '../../api/types';
import { ALL } from '../../components/ChipFilter';
import { moduleOptions, projectOptions } from './FindingsPage';

const finding = (repository_id: string, repository: string, module: string): Finding => ({
  id: `${repository_id}-${module}`,
  status: 'open',
  rule_id: 'APP-001',
  area: 'APP',
  module,
  repository_id,
  repository,
  severity: 'medium',
  confidence: 'high',
  title: 'Finding',
  file: 'a.py',
  line: 1,
  snippet: null,
  owasp: null,
  st011: null,
  first_seen: '2026-12-01T00:00:00Z',
});

const data = [
  finding('aaaaaaaa-1', 'shop', 'backend'),
  finding('aaaaaaaa-1', 'shop', 'frontend'),
  finding('bbbbbbbb-2', 'billing', 'backend'),
  finding('cccccccc-3', 'shop', 'api'),
];

describe('findings project filters', () => {
  it('lists each repository once and disambiguates duplicate names', () => {
    expect(projectOptions(data)).toEqual([
      { value: 'bbbbbbbb-2', label: 'billing' },
      { value: 'aaaaaaaa-1', label: 'shop (aaaaaaaa)' },
      { value: 'cccccccc-3', label: 'shop (cccccccc)' },
    ]);
  });

  it('scopes modules to the selected project', () => {
    expect(moduleOptions(data, 'aaaaaaaa-1').map((o) => o.label)).toEqual(['backend', 'frontend']);
  });

  it('keeps same-named modules from different projects apart when no project is selected', () => {
    const backends = moduleOptions(data, ALL).filter((o) => o.label.endsWith('/ backend'));
    expect(backends.map((o) => o.label)).toEqual(['billing / backend', 'shop / backend']);
    expect(new Set(backends.map((o) => o.value)).size).toBe(2);
  });
});
