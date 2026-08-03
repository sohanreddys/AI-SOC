// Two data-freshness mechanisms, matching the backend's own design split
// (see soc-dashboard-api/app/routers/websocket.py's docstring): usePolling
// is the resilient baseline every panel gets — refetch on an interval,
// works even if a socket connection is blocked or drops. useLiveSocket is
// the fast path — pushes new alerts the instant the backend sees one,
// with its own reconnect loop so a dropped connection recovers on its own
// rather than silently going dark until the next manual page reload.

import { useCallback, useEffect, useRef, useState } from "react";
import { liveSocketUrl } from "./api";
import type { LiveMessage } from "./types";

export function usePolling<T>(
  fetcher: () => Promise<T>,
  intervalMs: number,
  deps: React.DependencyList = [],
): { data: T | null; loading: boolean; error: Error | null; refetch: () => void } {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<Error | null>(null);
  const fetcherRef = useRef(fetcher);
  fetcherRef.current = fetcher;

  const load = useCallback(() => {
    fetcherRef
      .current()
      .then((result) => {
        setData(result);
        setError(null);
      })
      .catch((err: unknown) => setError(err instanceof Error ? err : new Error(String(err))))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    setLoading(true);
    load();
    if (intervalMs <= 0) return;
    const id = window.setInterval(load, intervalMs);
    return () => window.clearInterval(id);
    // Deliberately re-runs only when the caller's own deps change (e.g.
    // filter values) — `load`/`fetcherRef` are stable across renders.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);

  return { data, loading, error, refetch: load };
}

export function useLiveSocket(onMessage: (message: LiveMessage) => void, enabled = true): { connected: boolean } {
  const [connected, setConnected] = useState(false);
  const onMessageRef = useRef(onMessage);
  onMessageRef.current = onMessage;

  useEffect(() => {
    if (!enabled) return;

    let socket: WebSocket | null = null;
    let reconnectTimer: number | undefined;
    let cancelled = false;

    const connect = () => {
      socket = new WebSocket(liveSocketUrl());

      socket.onopen = () => setConnected(true);
      socket.onclose = () => {
        setConnected(false);
        if (!cancelled) reconnectTimer = window.setTimeout(connect, 3000);
      };
      socket.onerror = () => socket?.close();
      socket.onmessage = (event: MessageEvent<string>) => {
        try {
          onMessageRef.current(JSON.parse(event.data) as LiveMessage);
        } catch {
          // A malformed frame is not worth taking the connection down over.
        }
      };
    };
    connect();

    return () => {
      cancelled = true;
      window.clearTimeout(reconnectTimer);
      socket?.close();
    };
  }, [enabled]);

  return { connected };
}

export function useDebouncedValue<T>(value: T, delayMs: number): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const id = window.setTimeout(() => setDebounced(value), delayMs);
    return () => window.clearTimeout(id);
  }, [value, delayMs]);
  return debounced;
}
