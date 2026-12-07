"use client";

import { useCallback, useEffect, useState } from "react";

/** Fetch JSON from `url` now and every `ms` (0 = once). Keeps the last good data on errors. */
export function usePoll<T>(url: string | null, ms: number) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    if (!url) return;
    let alive = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const run = async () => {
      try {
        const res = await fetch(url, { cache: "no-store" });
        const body = (await res.json()) as T & { error?: string };
        if (!res.ok) throw new Error(body.error ?? res.statusText);
        if (alive) {
          setData(body);
          setError(null);
        }
      } catch (e) {
        if (alive) setError(e instanceof Error ? e.message : String(e));
      } finally {
        if (alive) {
          setLoading(false);
          if (ms > 0) timer = setTimeout(run, ms);
        }
      }
    };
    run();
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [url, ms, tick]);

  const refresh = useCallback(() => setTick((t) => t + 1), []);
  return { data, error, loading, refresh };
}

export async function post<T = unknown>(url: string, body: unknown): Promise<T> {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const json = (await res.json().catch(() => ({}))) as T & { error?: string; manual?: string };
  if (!res.ok) {
    const err = new Error(json.error ?? res.statusText) as Error & { manual?: string };
    err.manual = json.manual;
    throw err;
  }
  return json;
}
