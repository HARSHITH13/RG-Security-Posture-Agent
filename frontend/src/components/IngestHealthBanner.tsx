import { IxMessageBar } from '@siemens/ix-react';
import type { IngestHealth } from '../api/types';
import { formatDateTime } from '../lib/format';

export function IngestHealthBanner({ health }: { health: IngestHealth | undefined }) {
  if (!health || health.status === 'ok') return null;
  const failed = health.status === 'failed';
  return (
    <IxMessageBar type={failed ? 'danger' : 'warning'} persistent role="alert">
      {failed ? 'Advisory ingest failed.' : 'Advisory feed is stale.'} Last successful ingest:{' '}
      {formatDateTime(health.last_success_at)}.{health.last_error ? ` ${health.last_error}` : ''} Matches against new
      reports may be missing.
    </IxMessageBar>
  );
}
