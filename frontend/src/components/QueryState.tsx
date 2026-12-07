import { IxEmptyState, IxSpinner } from '@siemens/ix-react';
import { iconError } from '@siemens/ix-icons/icons';

interface Props {
  isLoading: boolean;
  error: Error | null;
  label?: string;
}

/** Loading spinner or error empty-state for a query; renders nothing once data is available. */
export function QueryState({ isLoading, error, label = 'data' }: Props) {
  if (isLoading) {
    return (
      <div className="query-state" role="status" aria-label={`Loading ${label}`}>
        <IxSpinner size="md" />
      </div>
    );
  }
  if (error) {
    return (
      <div role="alert">
        <IxEmptyState
          layout="compact"
          icon={iconError}
          header={`Could not load ${label}`}
          description={error.message}
        />
      </div>
    );
  }
  return null;
}
