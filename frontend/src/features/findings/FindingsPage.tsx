import { useCallback, useMemo, useState } from 'react';
import {
  IxButton,
  IxCard,
  IxCardContent,
  IxEmptyState,
  IxKeyValue,
  IxKeyValueList,
  IxPill,
  IxTypography,
} from '@siemens/ix-react';
import { iconClose, iconSuccess } from '@siemens/ix-icons/icons';
import { useFindings } from '../../api/hooks';
import type { AreaKey, Finding, FindingStatus, Severity } from '../../api/types';
import { ALL, ChipFilter } from '../../components/ChipFilter';
import { PageHeader } from '../../components/PageHeader';
import { QueryState } from '../../components/QueryState';
import { SearchBox } from '../../components/SearchBox';
import { SortHeader } from '../../components/SortHeader';
import { AREA_LABEL, cap, formatDate, SEV_RANK } from '../../lib/format';
import { remediationFor } from '../../lib/remediation';
import { useSort } from '../../lib/sort';
import { SEVERITY_VARIANT } from '../../lib/status';

type SortKey = 'severity' | 'title' | 'area' | 'project' | 'module' | 'status';
type Option = { value: string; label: string };
const AREAS: { value: AreaKey; label: string }[] = [
  { value: 'APP', label: 'APP' },
  { value: 'DEP', label: 'DEP' },
  { value: 'CFG', label: AREA_LABEL.CFG },
];
const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low'];
const STATUSES: FindingStatus[] = ['open', 'suppressed', 'fixed'];

const statusOf = (f: Finding): FindingStatus => f.status ?? 'open';
const keyOf = (f: Finding) => `${f.repository_id}|${f.rule_id}|${f.file}|${f.line ?? ''}`;
const moduleKeyOf = (f: Finding) => `${f.repository_id}|${f.module}`;
const locationOf = (f: Finding) => (f.line ? `${f.file}:${f.line}` : f.file);

const compare = (a: Finding, b: Finding, key: SortKey): number => {
  const primary =
    key === 'severity'
      ? SEV_RANK[a.severity] - SEV_RANK[b.severity]
      : key === 'title'
        ? a.title.localeCompare(b.title)
        : key === 'area'
          ? a.area.localeCompare(b.area)
          : key === 'project'
            ? a.repository.localeCompare(b.repository)
            : key === 'module'
            ? a.module.localeCompare(b.module)
            : statusOf(a).localeCompare(statusOf(b));
  return primary || SEV_RANK[a.severity] - SEV_RANK[b.severity];
};

function matchesQuery(f: Finding, q: string): boolean {
  if (!q) return true;
  const hay = [f.title, f.rule_id, f.file, f.repository, f.module, f.owasp ?? '', f.st011 ?? '']
    .join(' ')
    .toLowerCase();
  return hay.includes(q);
}

/** One option per scanned repository; duplicate display names get a short id suffix so they stay distinguishable. */
export function projectOptions(findings: Finding[]): Option[] {
  const byId = new Map<string, string>();
  for (const f of findings) byId.set(f.repository_id, f.repository);
  const counts = new Map<string, number>();
  for (const name of byId.values()) counts.set(name, (counts.get(name) ?? 0) + 1);
  return [...byId]
    .map(([id, name]) => ({ value: id, label: (counts.get(name) ?? 0) > 1 ? `${name} (${id.slice(0, 8)})` : name }))
    .sort((a, b) => a.label.localeCompare(b.label));
}

/** Modules within the selected project, or every project/module pair when no project is selected. */
export function moduleOptions(findings: Finding[], project: string): Option[] {
  const opts = new Map<string, string>();
  for (const f of findings) {
    if (project !== ALL && f.repository_id !== project) continue;
    opts.set(moduleKeyOf(f), project === ALL ? `${f.repository} / ${f.module}` : f.module);
  }
  return [...opts].map(([value, label]) => ({ value, label })).sort((a, b) => a.label.localeCompare(b.label));
}

function FilterSelect({ label, value, options, onChange }: {
  label: string;
  value: string;
  options: Option[];
  onChange: (v: string) => void;
}) {
  return (
    <label className="fselect">
      <span>{label}</span>
      <select
        value={value}
        onChange={(e) => {
          const v = e.target.value;
          if (v === ALL || options.some((o) => o.value === v)) onChange(v);
        }}
      >
        <option value={ALL}>All</option>
        {options.map((o) => (
          <option key={o.value} value={o.value}>
            {o.label}
          </option>
        ))}
      </select>
    </label>
  );
}

// The `value` prop of ix-key-value is ellipsized in shadow DOM; the custom-value slot lets long text wrap.
function DetailRow({ label, value }: { label: string; value: string }) {
  return (
    <IxKeyValue label={label} labelPosition="left">
      <span slot="custom-value" className="kv-wrap" title={value}>
        {value}
      </span>
    </IxKeyValue>
  );
}

function FindingDetail({ finding, onClose }: { finding: Finding; onClose: () => void }) {
  return (
    <IxCard className={`detail-pane sev-${finding.severity}`} aria-live="polite">
      <IxCardContent>
        <div className="section-head">
          <h2 className="section-title">{finding.title}</h2>
          <IxButton variant="subtle-tertiary" icon={iconClose} onClick={onClose} aria-label="Close details">
            Close
          </IxButton>
        </div>
        <div className="row-gap">
          <IxPill variant={SEVERITY_VARIANT[finding.severity]}>{finding.severity}</IxPill>
          <IxPill variant="neutral" outline>
            {statusOf(finding)}
          </IxPill>
          <IxPill variant="neutral" outline>
            confidence {finding.confidence}
          </IxPill>
        </div>
        <IxKeyValueList striped>
          <DetailRow label="Rule" value={finding.rule_id} />
          <DetailRow label="OWASP" value={finding.owasp ?? 'Unclassified'} />
          <DetailRow label="ST011" value={finding.st011 ?? '–'} />
          <DetailRow label="Location" value={locationOf(finding)} />
          <DetailRow label="Project" value={finding.repository} />
          <DetailRow label="Module" value={finding.module} />
          <DetailRow label="First seen" value={formatDate(finding.first_seen)} />
        </IxKeyValueList>
        <h3 className="section-label">Snippet (masked)</h3>
        {finding.snippet ? (
          <pre className="snippet">
            <code>{finding.snippet}</code>
          </pre>
        ) : (
          <IxTypography textColor="secondary">No snippet available.</IxTypography>
        )}
        <h3 className="section-label">Remediation</h3>
        <IxTypography format="body">{remediationFor(finding)}</IxTypography>
      </IxCardContent>
    </IxCard>
  );
}

export function FindingsPage() {
  const { data, isLoading, error } = useFindings();
  const [query, setQuery] = useState('');
  const [area, setArea] = useState(ALL);
  const [severity, setSeverity] = useState(ALL);
  const [project, setProject] = useState(ALL);
  const [module, setModule] = useState(ALL);
  const [status, setStatus] = useState<string>('open');
  const [selectedKey, setSelectedKey] = useState<string | null>(null);

  const projects = useMemo(() => projectOptions(data ?? []), [data]);
  const modules = useMemo(() => moduleOptions(data ?? [], project), [data, project]);
  const showProject = project === ALL && projects.length > 1;
  const q = query.trim().toLowerCase();

  const changeProject = (v: string) => {
    setProject(v);
    setModule(ALL);
    setSelectedKey(null);
  };

  const filtered = useMemo(
    () =>
      (data ?? []).filter(
        (f) =>
          (project === ALL || f.repository_id === project) &&
          (area === ALL || f.area === area) &&
          (severity === ALL || f.severity === severity) &&
          (module === ALL || moduleKeyOf(f) === module) &&
          (status === ALL || statusOf(f) === status) &&
          matchesQuery(f, q),
      ),
    [data, project, area, severity, module, status, q],
  );
  const cmp = useCallback(compare, []);
  const { sorted, sort, toggle } = useSort(filtered, 'severity' as SortKey, cmp);
  const selected = sorted.find((f) => keyOf(f) === selectedKey) ?? null;

  return (
    <>
      <PageHeader title="Findings" subtitle="Confirmed issues in code, dependencies and configuration" />
      <div className="page">
        <div className="toolbar" role="group" aria-label="Filter findings">
          <FilterSelect label="Project" value={project} options={projects} onChange={changeProject} />
          <SearchBox label="Search findings" placeholder="Search title, rule, file…" value={query} onChange={setQuery} />
          <ChipFilter label="Severity" value={severity} options={SEVERITIES.map((s) => ({ value: s, label: cap(s) }))} onChange={setSeverity} />
          <ChipFilter label="Area" value={area} options={AREAS} onChange={setArea} />
          <ChipFilter label="Status" value={status} options={STATUSES.map((s) => ({ value: s, label: cap(s) }))} onChange={setStatus} />
          <FilterSelect label="Module" value={module} options={modules} onChange={setModule} />
          <span className="result-count" role="status">
            {sorted.length} of {data?.length ?? 0} findings
          </span>
        </div>
        <QueryState isLoading={isLoading} error={error} label="findings" />
        <div className={selected ? 'master-detail with-detail' : 'master-detail'}>
          <div className="table-wrap">
            {!isLoading && !error && sorted.length === 0 ? (
              <IxEmptyState layout="compact" icon={iconSuccess} header="No findings" description="Nothing matches these filters." />
            ) : (
              <table className="data-table">
                <thead>
                  <tr>
                    <SortHeader label="Severity" sortKey="severity" sort={sort} onSort={toggle} />
                    <SortHeader label="Issue" sortKey="title" sort={sort} onSort={toggle} />
                    <th>Location</th>
                    <SortHeader label="Area" sortKey="area" sort={sort} onSort={toggle} />
                    {showProject && <SortHeader label="Project" sortKey="project" sort={sort} onSort={toggle} />}
                    <SortHeader label="Module" sortKey="module" sort={sort} onSort={toggle} />
                    <SortHeader label="Status" sortKey="status" sort={sort} onSort={toggle} />
                  </tr>
                </thead>
                <tbody>
                  {sorted.map((f) => {
                    const k = keyOf(f);
                    return (
                      <tr
                        key={k}
                        className={`sev-${f.severity}${k === selectedKey ? ' selected' : ''}`}
                        onClick={() => setSelectedKey(k)}
                      >
                        <td>
                          <IxPill variant={SEVERITY_VARIANT[f.severity]}>{f.severity}</IxPill>
                        </td>
                        <td>
                          <button
                            type="button"
                            className="row-link"
                            aria-pressed={k === selectedKey}
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelectedKey(k);
                            }}
                          >
                            {f.title}
                          </button>
                          <small>{f.rule_id}</small>
                        </td>
                        <td className="mono">{locationOf(f)}</td>
                        <td>{AREA_LABEL[f.area]}</td>
                        {showProject && <td>{f.repository}</td>}
                        <td>{f.module}</td>
                        <td>{statusOf(f)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
          {selected && <FindingDetail finding={selected} onClose={() => setSelectedKey(null)} />}
        </div>
      </div>
    </>
  );
}
