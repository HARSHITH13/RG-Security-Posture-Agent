import type { AreaKey, CellStatus, Severity } from '../api/types';

export const SEV_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

export const STATUS_LABEL: Record<CellStatus, string> = {
  ok: 'Compliant',
  risk: 'At risk',
  gap: 'Gap',
  na: 'N/A',
};

// Display labels for area keys. CFG stays the API/rule key (from the brief) but covers secrets (A07),
// crypto/TLS (A02) and misconfiguration (A05), so "CFG" alone would suggest config files only.
export const AREA_LABEL: Record<AreaKey, string> = {
  APP: 'APP',
  DEP: 'DEP',
  CFG: 'SECRETS/CRYPTO',
  THREAT: 'THREAT',
};

export function formatDate(iso: string | null | undefined): string {
  if (!iso) return 'never';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const today = new Date();
  const diffDays = Math.floor((today.setHours(0, 0, 0, 0) - new Date(d).setHours(0, 0, 0, 0)) / 86_400_000);
  if (diffDays === 0) return 'Today';
  if (diffDays === 1) return 'Yesterday';
  if (diffDays > 1 && diffDays < 7) return `${diffDays} days ago`;
  return d.toLocaleDateString();
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return 'never';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

export const cap = (s: string): string => (s ? s[0]!.toUpperCase() + s.slice(1) : s);
