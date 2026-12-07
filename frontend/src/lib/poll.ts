/** Polls `load` until `done` returns true. Resolves with the last value, or `null` after `timeoutMs`. */
export async function pollUntil<T>(
  load: () => Promise<T>,
  done: (value: T) => boolean,
  { intervalMs = 2000, timeoutMs = 10 * 60_000 }: { intervalMs?: number; timeoutMs?: number } = {},
): Promise<T | null> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = await load();
    if (done(value)) return value;
    if (Date.now() + intervalMs > deadline) return null;
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
}
