import { IxIcon } from '@siemens/ix-react';
import { iconSearch } from '@siemens/ix-icons/icons';

const MAX_QUERY = 200;

interface Props {
  label: string;
  value: string;
  placeholder?: string;
  onChange: (v: string) => void;
}

/** Compact search field for table toolbars (client-side filtering only). */
export function SearchBox({ label, value, placeholder, onChange }: Props) {
  return (
    <label className="search-box">
      <IxIcon name={iconSearch} size="16" aria-hidden="true" />
      <input
        type="search"
        aria-label={label}
        placeholder={placeholder ?? label}
        value={value}
        maxLength={MAX_QUERY}
        onChange={(e) => onChange(e.target.value)}
      />
    </label>
  );
}
