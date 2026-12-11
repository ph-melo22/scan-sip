"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError } from "./api";

export interface AsyncState<T> {
  data: T | null;
  error: ApiError | null;
  loading: boolean;
  reload: () => void;
}

/**
 * Fetches on mount and whenever `deps` change. If `pollMs(data)` returns a number,
 * refetches silently after that delay (used while a scan is queued/running).
 */
export function useAsync<T>(
  fn: () => Promise<T>,
  deps: unknown[],
  pollMs?: (data: T | null) => number | null,
): AsyncState<T> {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(true);
  const [tick, setTick] = useState(0);
  const fnRef = useRef(fn);
  const pollRef = useRef(pollMs);
  fnRef.current = fn;
  pollRef.current = pollMs;
  const first = useRef(true);

  // eslint-disable-next-line react-hooks/exhaustive-deps
  const depsKey = JSON.stringify(deps);
  useEffect(() => {
    first.current = true;
  }, [depsKey]);

  useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    if (first.current) setLoading(true);
    fnRef
      .current()
      .then((d) => {
        if (cancelled) return;
        setData(d);
        setError(null);
        const next = pollRef.current?.(d);
        if (next) timer = setTimeout(() => setTick((t) => t + 1), next);
      })
      .catch((e) => {
        if (cancelled) return;
        setError(e instanceof ApiError ? e : new ApiError(0, "unknown", "Unexpected error."));
      })
      .finally(() => {
        if (cancelled) return;
        first.current = false;
        setLoading(false);
      });
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [depsKey, tick]);

  const reload = useCallback(() => {
    first.current = true;
    setTick((t) => t + 1);
  }, []);
  return { data, error, loading, reload };
}
