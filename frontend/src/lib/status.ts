import type { CellStatus, Confidence, Readiness, Severity, Verdict } from '../api/types';

/** iX semantic variants used by IxPill / IxChip / IxKpi / IxMessageBar. */
export type IxVariant = 'danger' | 'critical' | 'warning' | 'caution' | 'success' | 'neutral' | 'information' | 'accent';

export const STATUS_VARIANT: Record<CellStatus, IxVariant> = {
  gap: 'danger',
  risk: 'warning',
  ok: 'success',
  na: 'neutral',
};

// Brand status scale: alarm red → at-risk orange → warning yellow → info blue (always shown with a text label).
export const SEVERITY_VARIANT: Record<Severity, IxVariant> = {
  critical: 'danger',
  high: 'warning',
  medium: 'caution',
  low: 'information',
};

export const CONFIDENCE_VARIANT: Record<Confidence, IxVariant> = {
  high: 'danger',
  medium: 'caution',
  low: 'neutral',
};

export const VERDICT_VARIANT: Record<Verdict, IxVariant> = {
  affected: 'danger',
  unknown: 'warning',
  not_affected: 'success',
};

export const VERDICT_LABEL: Record<Verdict, string> = {
  affected: 'Affected',
  unknown: 'Verify',
  not_affected: 'Not affected',
};

export const READINESS_VARIANT: Record<Readiness, IxVariant> = {
  'At risk': 'danger',
  Watch: 'warning',
  Healthy: 'success',
};
