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
import { cap, formatDate, SEV_RANK } from '../../lib/format';
import { remediationFor } from '../../lib/remediation';
import { useSort } from '../../lib/sort';
import { SEVERITY_VARIANT } from '../../lib/status';

type SortKey = 'severity' | 'title' | 'area' | 'module' | 'status';
const AREAS: { value: AreaKey; label: string }[] = [
  { value: 'APP', label: 'APP' },
  { value: 'DEP', label: 'DEP' },
  { value: 'CFG', label: 'CFG' },
];
const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low'];
const STATUSES: FindingStatus[] = ['open', 'suppressed', 'fixed'];

const statusOf = (f: Finding): FindingStatus => f.status ?? 'open';
const keyOf = (f: Finding) => `${f.rule_id}|${f.file}|${f.line ?? ''}`;
const locationOf = (f: Finding) => (f.line ? `${f.file}:${f.line}` : f.file);

const compare = (a: Finding, b: Finding, key: SortKey): number => {
  const primary =
    key === 'severity'
      ? SEV_RANK[a.severity] - SEV_RANK[b.severity]
      : key === 'title'
        ? a.title.localeCompare(b.title)
        : key === 'area'
          ? a.area.localeCompare(b.area)
          : key === 'module'
            ? a.module.localeCompare(b.module)
            : statusOf(a).localeCompare(statusOf(b));
  return primary || SEV_RANK[a.severity] - SEV_RANK[b.severity];
};

function matchesQuery(f: Finding, q: string): boolean {
  if (!q) return true;
  const hay = [f.title, f.rule_id, f.file, f.module, f.owasp ?? '', f.st011 ?? ''].join(' ').toLowerCase();
  return hay.includes(q);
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
          <IxKeyValue label="Rule" value={finding.rule_id} labelPosition="left" />
          <IxKeyValue label="OWASP" value={finding.owasp ?? 'Unclassified'} labelPosition="left" />
          <IxKeyValue label="ST011" value={finding.st011 ?? '–'} labelPosition="left" />
          <IxKeyValue label="Location" value={locationOf(finding)} labelPosition="left" />
          <IxKeyValue label="Module" value={finding.module} labelPosition="left" />
          <IxKeyValue label="First seen" value={formatDate(finding.first_seen)} labelPosition="left" />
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
  const [module, setModule] = useState(ALL);
  const [status, setStatus] = useState<string>('open');
  const [selectedKey, setSelectedKey] = useState<string | null>(null);

  const modules = useMemo(() => [...new Set((data ?? []).map((f) => f.module))].sort(), [data]);
  const q = query.trim().toLowerCase();

  const filtered = useMemo(
    () =>
      (data ?? []).filter(
        (f) =>
          (area === ALL || f.area === area) &&
          (severity === ALL || f.severity === severity) &&
          (module === ALL || f.module === module) &&
          (status === ALL || statusOf(f) === status) &&
          matchesQuery(f, q),
      ),
    [data, area, severity, module, status, q],
  );
  const cmp = useCallback(compare, []);
  const { sorted, sort, toggle } = useSort(filtered, 'severity' as SortKey, cmp);
  const selected = sorted.find((f) => keyOf(f) === selectedKey) ?? null;

  return (
    <>
      <PageHeader title="Findings" subtitle="Confirmed issues in code, dependencies and configuration" />
      <div className="page">
        <div className="toolbar" role="group" aria-label="Filter findings">
          <SearchBox label="Search findings" placeholder="Search title, rule, file…" value={query} onChange={setQuery} />
          <ChipFilter label="Severity" value={severity} options={SEVERITIES.map((s) => ({ value: s, label: cap(s) }))} onChange={setSeverity} />
          <ChipFilter label="Area" value={area} options={AREAS} onChange={setArea} />
          <ChipFilter label="Status" value={status} options={STATUSES.map((s) => ({ value: s, label: cap(s) }))} onChange={setStatus} />
          <label className="fselect">
            <span>Module</span>
            <select value={module} onChange={(e) => {
                const v = e.target.value;
                if (v === ALL || modules.includes(v)) setModule(v);
              }}>
              <option value={ALL}>All</option>
              {modules.map((m) => (
                <option key={m} value={m}>
                  {m}
                </option>
              ))}
            </select>
          </label>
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
                        <td>{f.area}</td>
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
