import { useMemo, useState } from 'react';

export type SortDir = 'ascending' | 'descending';

/** Generic client-side sort state for native iX-styled tables. */
export function useSort<T, K extends string>(
  rows: T[],
  initial: K,
  compare: (a: T, b: T, key: K) => number,
) {
  const [sort, setSort] = useState<{ key: K; dir: SortDir }>({ key: initial, dir: 'ascending' });
  const sorted = useMemo(() => {
    const sign = sort.dir === 'ascending' ? 1 : -1;
    return [...rows].sort((a, b) => sign * compare(a, b, sort.key));
  }, [rows, sort, compare]);
  const toggle = (key: K) =>
    setSort((s) => ({ key, dir: s.key === key && s.dir === 'ascending' ? 'descending' : 'ascending' }));
  return { sorted, sort, toggle };
}
