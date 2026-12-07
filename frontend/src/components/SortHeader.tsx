import type { SortDir } from '../lib/sort';

interface Props<K extends string> {
  label: string;
  sortKey: K;
  sort: { key: K; dir: SortDir };
  onSort: (key: K) => void;
}

export function SortHeader<K extends string>({ label, sortKey, sort, onSort }: Props<K>) {
  const active = sort.key === sortKey;
  return (
    <th aria-sort={active ? sort.dir : 'none'}>
      <button type="button" className="th-sort" onClick={() => onSort(sortKey)}>
        {label}
        <span aria-hidden="true">{active ? (sort.dir === 'ascending' ? ' ▲' : ' ▼') : ''}</span>
      </button>
    </th>
  );
}
