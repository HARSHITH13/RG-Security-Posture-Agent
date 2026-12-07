import { useCallback, useEffect, useState } from 'react';

export const ROUTES = ['overview', 'findings', 'matches', 'feed', 'graph', 'chat', 'settings'] as const;
export type Route = (typeof ROUTES)[number];

function parse(hash: string): Route {
  const key = hash.replace(/^#\/?/, '');
  return (ROUTES as readonly string[]).includes(key) ? (key as Route) : 'overview';
}

export const routeHref = (r: Route) => `#/${r}`;

/** Minimal hash router: `#/findings` etc. Unknown routes fall back to the overview. */
export function useHashRoute(): [Route, (r: Route) => void] {
  const [route, setRoute] = useState<Route>(() => parse(window.location.hash));

  useEffect(() => {
    const onChange = () => setRoute(parse(window.location.hash));
    window.addEventListener('hashchange', onChange);
    return () => window.removeEventListener('hashchange', onChange);
  }, []);

  const go = useCallback((r: Route) => {
    if (window.location.hash !== routeHref(r)) window.location.hash = routeHref(r);
    setRoute(r);
  }, []);

  return [route, go];
}
