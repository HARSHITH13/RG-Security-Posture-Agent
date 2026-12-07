export const ALL = 'all';

interface Props {
  label: string;
  value: string;
  options: { value: string; label: string }[];
  onChange: (v: string) => void;
}

/** Single-select filter rendered as toggle chips ("All" + options). Native buttons for keyboard/AT support. */
export function ChipFilter({ label, value, options, onChange }: Props) {
  const all = [{ value: ALL, label: 'All' }, ...options];
  return (
    <div className="chip-filter" role="group" aria-label={label}>
      <span className="chip-filter-label" aria-hidden="true">
        {label}
      </span>
      {all.map((o) => (
        <button
          key={o.value}
          type="button"
          className="fchip"
          aria-pressed={value === o.value}
          onClick={() => onChange(o.value)}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}
