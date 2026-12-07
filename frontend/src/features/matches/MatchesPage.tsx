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
import { iconClose, iconShieldCheck, iconWarning } from '@siemens/ix-icons/icons';
import { useMatches } from '../../api/hooks';
import { safeExternalUrl } from '../../api/client';
import type { Confidence, Match, Verdict } from '../../api/types';
import { ALL, ChipFilter } from '../../components/ChipFilter';
import { PageHeader } from '../../components/PageHeader';
import { QueryState } from '../../components/QueryState';
import { SearchBox } from '../../components/SearchBox';
import { SortHeader } from '../../components/SortHeader';
import { cap } from '../../lib/format';
import { useSort } from '../../lib/sort';
import { CONFIDENCE_VARIANT, VERDICT_LABEL, VERDICT_VARIANT } from '../../lib/status';

type SortKey = 'component' | 'module' | 'confidence';
const CONF_RANK: Record<Confidence, number> = { high: 0, medium: 1, low: 2 };
const CONFIDENCES: Confidence[] = ['high', 'medium', 'low'];
const VERDICTS: Verdict[] = ['affected', 'unknown', 'not_affected'];
const KIND_OPTIONS = [{ value: 'zd', label: 'Zero-day only' }];

const keyOf = (m: Match) => `${m.component}|${m.module}|${m.advisory.id}`;
/** Row tone for the coloured left border: zero-day / high confidence = alarm. */
const toneOf = (m: Match) => (m.is_zero_day || m.confidence === 'high' ? 'critical' : m.confidence === 'medium' ? 'medium' : 'low');

const compare = (a: Match, b: Match, key: SortKey): number => {
  const primary =
    key === 'component'
      ? a.component.localeCompare(b.component)
      : key === 'module'
        ? a.module.localeCompare(b.module)
        : CONF_RANK[a.confidence] - CONF_RANK[b.confidence];
  return primary || Number(b.is_zero_day) - Number(a.is_zero_day);
};

function AdvisoryLink({ m }: { m: Match }) {
  const href = safeExternalUrl(m.advisory.url);
  return href ? (
    <a href={href} target="_blank" rel="noopener noreferrer">
      {m.advisory.title}
    </a>
  ) : (
    <span>{m.advisory.title}</span>
  );
}

function MatchDetail({ match, onClose }: { match: Match; onClose: () => void }) {
  return (
    <IxCard className={`detail-pane sev-${toneOf(match)}`} aria-live="polite">
      <IxCardContent>
        <div className="section-head">
          <h2 className="section-title">
            {match.component} {match.version ?? ''}
          </h2>
          <IxButton variant="subtle-tertiary" icon={iconClose} onClick={onClose} aria-label="Close details">
            Close
          </IxButton>
        </div>
        <div className="row-gap">
          {match.is_zero_day && (
            <IxPill variant="danger" icon={iconWarning}>
              Zero-day
            </IxPill>
          )}
          <IxPill variant={CONFIDENCE_VARIANT[match.confidence]} outline>
            confidence {match.confidence}
          </IxPill>
          <IxPill variant={VERDICT_VARIANT[match.verdict]}>{VERDICT_LABEL[match.verdict]}</IxPill>
        </div>
        <IxKeyValueList striped>
          <IxKeyValue label="Version" value={match.version ?? 'unknown'} labelPosition="left" />
          <IxKeyValue label="Module" value={match.module} labelPosition="left" />
          <IxKeyValue label="Resource" value={match.resource ?? '–'} labelPosition="left" />
          <IxKeyValue label="CVEs" value={match.cves.length ? match.cves.join(', ') : 'none listed'} labelPosition="left" />
        </IxKeyValueList>
        <h3 className="section-label">Reported vulnerability</h3>
        <IxTypography format="body">
          <AdvisoryLink m={match} />
        </IxTypography>
        <h3 className="section-label">Why it matched</h3>
        <IxTypography format="body">{match.reason}</IxTypography>
        <IxTypography format="body-sm" textColor="secondary" className="section-label">
          Advisory match — verify the deployed version before acting.
        </IxTypography>
      </IxCardContent>
    </IxCard>
  );
}

export function MatchesPage() {
  const { data, isLoading, error } = useMatches();
  const [query, setQuery] = useState('');
  const [confidence, setConfidence] = useState(ALL);
  const [verdict, setVerdict] = useState(ALL);
  const [kind, setKind] = useState(ALL);
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const q = query.trim().toLowerCase();

  const filtered = useMemo(
    () =>
      (data ?? []).filter(
        (m) =>
          (confidence === ALL || m.confidence === confidence) &&
          (verdict === ALL || m.verdict === verdict) &&
          (kind === ALL || m.is_zero_day) &&
          (!q ||
            [m.component, m.module, m.resource ?? '', m.advisory.title, ...m.cves].join(' ').toLowerCase().includes(q)),
      ),
    [data, confidence, verdict, kind, q],
  );
  const cmp = useCallback(compare, []);
  const { sorted, sort, toggle } = useSort(filtered, 'confidence' as SortKey, cmp);
  const selected = sorted.find((m) => keyOf(m) === selectedKey) ?? null;

  return (
    <>
      <PageHeader
        title="Threat matches"
        subtitle="RG+ components matched against stored daily reports. Verify versions before acting."
      />
      <div className="page">
        <div className="toolbar" role="group" aria-label="Filter matches">
          <SearchBox label="Search matches" placeholder="Search component, module, CVE…" value={query} onChange={setQuery} />
          <ChipFilter label="Type" value={kind} options={KIND_OPTIONS} onChange={setKind} />
          <ChipFilter label="Confidence" value={confidence} options={CONFIDENCES.map((c) => ({ value: c, label: cap(c) }))} onChange={setConfidence} />
          <ChipFilter
            label="Verdict"
            value={verdict}
            options={VERDICTS.map((v) => ({ value: v, label: VERDICT_LABEL[v] }))}
            onChange={setVerdict}
          />
          <span className="result-count" role="status">
            {sorted.length} of {data?.length ?? 0} matches
          </span>
        </div>
        <QueryState isLoading={isLoading} error={error} label="matches" />
        <div className={selected ? 'master-detail with-detail' : 'master-detail'}>
          <div className="table-wrap">
            {!isLoading && !error && sorted.length === 0 ? (
              <IxEmptyState layout="compact" icon={iconShieldCheck} header="No matches" description="No components match these filters." />
            ) : (
              <table className="data-table">
                <thead>
                  <tr>
                    <SortHeader label="Component" sortKey="component" sort={sort} onSort={toggle} />
                    <SortHeader label="Module / resource" sortKey="module" sort={sort} onSort={toggle} />
                    <th>Reported vulnerability</th>
                    <SortHeader label="Confidence" sortKey="confidence" sort={sort} onSort={toggle} />
                    <th>Verdict</th>
                  </tr>
                </thead>
                <tbody>
                  {sorted.map((m) => {
                    const k = keyOf(m);
                    return (
                      <tr
                        key={k}
                        className={`sev-${toneOf(m)}${k === selectedKey ? ' selected' : ''}`}
                        onClick={() => setSelectedKey(k)}
                      >
                        <td className="nowrap">
                          <button
                            type="button"
                            className="row-link"
                            aria-pressed={k === selectedKey}
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelectedKey(k);
                            }}
                          >
                            {m.component}
                          </button>
                          <small>{m.version ?? 'version unknown'}</small>
                        </td>
                        <td>
                          {m.module}
                          {m.resource && <small>{m.resource}</small>}
                        </td>
                        <td>
                          <div className="cell-inline">
                            {m.is_zero_day && (
                              <IxPill variant="danger" icon={iconWarning}>
                                Zero-day
                              </IxPill>
                            )}
                            <span className="truncate" title={m.advisory.title}>
                              {m.advisory.title}
                            </span>
                          </div>
                          <small>{m.cves.length ? m.cves.join(', ') : 'no CVE listed'}</small>
                        </td>
                        <td>
                          <IxPill variant={CONFIDENCE_VARIANT[m.confidence]} outline>
                            {m.confidence}
                          </IxPill>
                        </td>
                        <td>
                          <IxPill variant={VERDICT_VARIANT[m.verdict]}>{VERDICT_LABEL[m.verdict]}</IxPill>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
          {selected && <MatchDetail match={selected} onClose={() => setSelectedKey(null)} />}
        </div>
      </div>
    </>
  );
}
