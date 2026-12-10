import { useQuery } from '@tanstack/react-query';
import { api } from './client';

export const queryKeys = {
  me: ['me'] as const,
  overview: ['overview'] as const,
  findings: ['findings'] as const,
  advisories: ['advisories'] as const,
  matches: ['matches'] as const,
  graph: ['graph'] as const,
  blastRadius: (advisoryId: string) => ['graph', 'blast-radius', advisoryId] as const,
};

export const useMe = () => useQuery({ queryKey: queryKeys.me, queryFn: api.me, retry: false });
// The dashboard polls the overview every 60 s (design section 8).
export const useOverview = () =>
  useQuery({ queryKey: queryKeys.overview, queryFn: api.overview, refetchInterval: 60_000 });
export const useFindings = () => useQuery({ queryKey: queryKeys.findings, queryFn: api.findings });
export const useAdvisories = () => useQuery({ queryKey: queryKeys.advisories, queryFn: api.advisories });
export const useMatches = () => useQuery({ queryKey: queryKeys.matches, queryFn: api.matches });
export const useGraph = () => useQuery({ queryKey: queryKeys.graph, queryFn: api.graph });
/** Owners to notify etc. for an advisory (node id `advisory:<uuid>`); disabled for other nodes. */
export const useBlastRadius = (advisoryId: string | null) =>
  useQuery({
    queryKey: queryKeys.blastRadius(advisoryId ?? ''),
    queryFn: () => api.blastRadius(advisoryId!),
    enabled: advisoryId !== null,
  });
