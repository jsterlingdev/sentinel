import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import { api, buildPath, type Query } from "./api";
import type { DemoFilter } from "./types";

export interface ApiState<T> {
  data: T | undefined;
  error: string | null;
  loading: boolean;
  reload: () => void;
}

/** Fetch `path` (re-fetching when path or query changes). Pass null to skip. */
export function useApi<T>(path: string | null, query?: Query): ApiState<T> {
  const key = path === null ? null : buildPath(path, query);
  const [data, setData] = useState<T>();
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(key !== null);
  const [nonce, setNonce] = useState(0);

  useEffect(() => {
    if (key === null) return;
    let cancelled = false;
    setLoading(true);
    api<T>(key)
      .then((d) => {
        if (cancelled) return;
        setData(d);
        setError(null);
      })
      .catch((e: unknown) => {
        if (!cancelled) setError(e instanceof Error ? e.message : String(e));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [key, nonce]);

  const reload = useCallback(() => setNonce((n) => n + 1), []);
  return { data, error, loading, reload };
}

/** Wrap a mutating call with busy/error state. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const run = useCallback(async <R,>(fn: () => Promise<R>): Promise<R | undefined> => {
    setBusy(true);
    setError(null);
    try {
      return await fn();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      return undefined;
    } finally {
      setBusy(false);
    }
  }, []);
  return { busy, error, run, setError };
}

export function useDebounced<T>(value: T, delayMs = 300): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const t = window.setTimeout(() => setDebounced(value), delayMs);
    return () => window.clearTimeout(t);
  }, [value, delayMs]);
  return debounced;
}

export function useInterval(fn: () => void, ms: number): void {
  const ref = useRef(fn);
  ref.current = fn;
  useEffect(() => {
    const id = window.setInterval(() => ref.current(), ms);
    return () => window.clearInterval(id);
  }, [ms]);
}

// ---------------------------------------------------------------- demo/real data filter

const DEMO_KEY = "sentinel.demoFilter";

export const DemoFilterContext = createContext<{ demo: DemoFilter; setDemo: (v: DemoFilter) => void }>({
  demo: "all",
  setDemo: () => undefined,
});

export function useDemoFilterState() {
  const [demo, setDemoState] = useState<DemoFilter>(() => {
    const saved = localStorage.getItem(DEMO_KEY);
    return saved === "real" || saved === "demo" ? saved : "all";
  });
  const setDemo = useCallback((v: DemoFilter) => {
    localStorage.setItem(DEMO_KEY, v);
    setDemoState(v);
  }, []);
  return { demo, setDemo };
}

export function useDemoFilter(): DemoFilter {
  return useContext(DemoFilterContext).demo;
}

/** Page/filter state kept in component state, reset to page 1 when filters change. */
export function usePaged<F extends Record<string, string>>(initial: F, pageSize = 25) {
  const [filters, setFilters] = useState<F>(initial);
  const [page, setPage] = useState(1);
  const setFilter = useCallback(<K extends keyof F>(key: K, value: F[K]) => {
    setFilters((f) => ({ ...f, [key]: value }));
    setPage(1);
  }, []);
  return { filters, setFilter, page, setPage, pageSize };
}
