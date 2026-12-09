import { useCallback, useEffect, useState } from "react";

/** Selected alert and run live in the URL hash (#/alerts/ALR-1003?run=abc) so views are linkable. */
export interface Route {
  alertId: string | null;
  runId: string | null;
}

export function parseHash(hash: string): Route {
  const m = /^#\/alerts\/([^?]+)(?:\?run=([\w-]+))?$/.exec(hash);
  if (!m || !m[1]) return { alertId: null, runId: null };
  return { alertId: decodeURIComponent(m[1]), runId: m[2] ?? null };
}

export function toHash(route: Route): string {
  if (!route.alertId) return "#/";
  const run = route.runId ? `?run=${route.runId}` : "";
  return `#/alerts/${encodeURIComponent(route.alertId)}${run}`;
}

export function useHashRoute(): [Route, (route: Route) => void] {
  const [route, setRoute] = useState<Route>(() => parseHash(window.location.hash));

  useEffect(() => {
    const onChange = () => setRoute(parseHash(window.location.hash));
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);

  const navigate = useCallback((next: Route) => {
    const hash = toHash(next);
    if (window.location.hash !== hash) window.location.hash = hash;
    setRoute(next);
  }, []);

  return [route, navigate];
}
