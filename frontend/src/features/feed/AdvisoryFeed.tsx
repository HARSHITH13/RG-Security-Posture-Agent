import { useState } from 'react';
import {
  IxCard,
  IxCardContent,
  IxEmptyState,
  IxPill,
  IxTabItem,
  IxTabs,
  IxTypography,
} from '@siemens/ix-react';
import { iconBug, iconInfoFeed, iconWarning } from '@siemens/ix-icons/icons';
import { useAdvisories } from '../../api/hooks';
import { safeExternalUrl } from '../../api/client';
import type { Advisory } from '../../api/types';
import { PageHeader } from '../../components/PageHeader';
import { QueryState } from '../../components/QueryState';
import { formatDate } from '../../lib/format';
import { SEVERITY_VARIANT } from '../../lib/status';

type Filter = 'all' | 'zd' | 'cve';
const FILTERS: { key: Filter; label: string }[] = [
  { key: 'all', label: 'All' },
  { key: 'zd', label: 'Zero-day' },
  { key: 'cve', label: 'With CVE' },
];
const DEFAULT_ATTRIBUTION = 'Source: The Hacker News';

function AdvisoryCard({ a }: { a: Advisory }) {
  const href = safeExternalUrl(a.url);
  return (
    <IxCard className={a.is_zero_day ? 'advisory-card zd' : 'advisory-card'}>
      <IxCardContent>
        <article aria-label={a.title}>
          <div className="row-gap">
            {a.is_zero_day && (
              <IxPill variant="danger" icon={iconWarning}>
                Zero-day
              </IxPill>
            )}
            {a.actively_exploited && !a.is_zero_day && <IxPill variant="critical">Actively exploited</IxPill>}
            {a.severity && (
              <IxPill variant={SEVERITY_VARIANT[a.severity]} outline>
                {a.severity}
              </IxPill>
            )}
            <IxPill variant="neutral" outline>
              {a.owasp ?? 'Unclassified'}
            </IxPill>
          </div>
          <IxTypography format="h5" className="adv-title">
            {a.title}
          </IxTypography>
          <IxTypography format="body-sm" textColor="secondary">
            {formatDate(a.first_seen)}
          </IxTypography>
          {/* Summaries are untrusted external text: rendered as plain text through React escaping. */}
          <p className="adv-summary">{a.summary}</p>
          <div className="row-gap" aria-label="CVEs">
            {a.cves.length ? (
              a.cves.map((c) => (
                <IxPill key={c} variant="neutral" outline icon={iconBug}>
                  {c}
                </IxPill>
              ))
            ) : (
              <IxPill variant="neutral" outline>
                no CVE
              </IxPill>
            )}
          </div>
          <IxTypography format="body-sm" textColor="secondary" className="attr">
            {a.source_attribution || DEFAULT_ATTRIBUTION}
            {href && (
              <>
                {' · '}
                <a href={href} target="_blank" rel="noopener noreferrer">
                  Read the original report
                </a>
              </>
            )}
          </IxTypography>
        </article>
      </IxCardContent>
    </IxCard>
  );
}

export function AdvisoryFeed() {
  const { data, isLoading, error } = useAdvisories();
  const [filter, setFilter] = useState<Filter>('all');
  const all = data ?? [];
  const count = (k: Filter) =>
    all.filter((a) => k === 'all' || (k === 'zd' && a.is_zero_day) || (k === 'cve' && a.cves.length > 0)).length;
  const rows = all.filter(
    (a) => filter === 'all' || (filter === 'zd' && a.is_zero_day) || (filter === 'cve' && a.cves.length > 0),
  );

  return (
    <>
      <PageHeader
        title="Advisory feed"
        subtitle="Stored once a day from the news source, tagged by OWASP category and zero-day status"
      />
      <div className="page">
        <IxTabs
          activeTabKey={filter}
          onTabChange={(e) => {
            const k = FILTERS.find((f) => f.key === e.detail)?.key;
            if (k) setFilter(k);
          }}
          aria-label="Filter advisories"
        >
          {FILTERS.map((f) => (
            <IxTabItem key={f.key} tabKey={f.key} counter={count(f.key)}>
              {f.label}
            </IxTabItem>
          ))}
        </IxTabs>
        <QueryState isLoading={isLoading} error={error} label="advisories" />
        <div className="feed-grid" data-testid="advisory-feed">
          {rows.map((a) => (
            <AdvisoryCard key={a.id} a={a} />
          ))}
        </div>
        {!isLoading && !error && rows.length === 0 && (
          <IxEmptyState icon={iconInfoFeed} header="Nothing to show" description="No advisories match this filter." />
        )}
      </div>
    </>
  );
}
