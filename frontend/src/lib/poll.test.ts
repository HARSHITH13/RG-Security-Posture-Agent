import { describe, expect, it } from 'vitest';
import { pollUntil } from './poll';

describe('pollUntil', () => {
  it('resolves with the first value that satisfies the predicate', async () => {
    const values = ['queued', 'running', 'succeeded'];
    let calls = 0;
    const result = await pollUntil(async () => values[calls++]!, (v) => v === 'succeeded', { intervalMs: 1 });
    expect(result).toBe('succeeded');
    expect(calls).toBe(3);
  });

  it('gives up with null after the timeout', async () => {
    const result = await pollUntil(async () => 'running', () => false, { intervalMs: 5, timeoutMs: 12 });
    expect(result).toBeNull();
  });
});
