import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { API_BASE, getToken } from "./api";
import type { LiveMessage } from "./types";

// One WebSocket per tab, shared by every page. The token is sent as the first message
// (never in the URL, which would end up in proxy logs). Reconnects with capped backoff.

type Listener = (msg: LiveMessage) => void;

interface LiveState {
  connected: boolean;
  messages: LiveMessage[];
  subscribe: (fn: Listener) => () => void;
}

const LiveContext = createContext<LiveState | null>(null);
const BUFFER = 200;

export function LiveProvider({ enabled, children }: { enabled: boolean; children: ReactNode }) {
  const [connected, setConnected] = useState(false);
  const [messages, setMessages] = useState<LiveMessage[]>([]);
  const listeners = useRef(new Set<Listener>());

  useEffect(() => {
    if (!enabled) return;
    let socket: WebSocket | null = null;
    let retry = 0;
    let timer: number | undefined;
    let stopped = false;

    const connect = () => {
      const token = getToken();
      if (!token || stopped) return;
      const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
      socket = new WebSocket(`${proto}//${window.location.host}${API_BASE}/ws`);
      socket.onopen = () => socket?.send(JSON.stringify({ token }));
      socket.onmessage = (ev) => {
        let parsed: { type?: string; data?: Record<string, unknown> };
        try {
          parsed = JSON.parse(String(ev.data));
        } catch {
          return;
        }
        if (parsed.type === "hello") {
          retry = 0;
          setConnected(true);
          return;
        }
        const msg: LiveMessage = { type: parsed.type ?? "unknown", data: parsed.data ?? {}, receivedAt: Date.now() };
        setMessages((prev) => [msg, ...prev].slice(0, BUFFER));
        listeners.current.forEach((fn) => fn(msg));
      };
      socket.onclose = (ev) => {
        setConnected(false);
        if (stopped || ev.code === 1008) return; // 1008: auth rejected, do not hammer the server
        retry = Math.min(retry + 1, 6);
        timer = window.setTimeout(connect, 1000 * 2 ** retry);
      };
    };

    connect();
    return () => {
      stopped = true;
      window.clearTimeout(timer);
      socket?.close();
    };
  }, [enabled]);

  const value: LiveState = {
    connected,
    messages,
    subscribe: (fn) => {
      listeners.current.add(fn);
      return () => listeners.current.delete(fn);
    },
  };
  return <LiveContext.Provider value={value}>{children}</LiveContext.Provider>;
}

export function useLive(): LiveState {
  const ctx = useContext(LiveContext);
  if (!ctx) throw new Error("useLive outside LiveProvider");
  return ctx;
}

/** Re-run `reload` (debounced) when a live message whose type starts with a prefix arrives. */
export function useLiveRefresh(prefixes: string[], reload: () => void, delayMs = 800): void {
  const { subscribe } = useLive();
  const reloadRef = useRef(reload);
  reloadRef.current = reload;
  const key = prefixes.join(",");
  useEffect(() => {
    let timer: number | undefined;
    const unsubscribe = subscribe((msg) => {
      if (!key.split(",").some((p) => msg.type.startsWith(p))) return;
      window.clearTimeout(timer);
      timer = window.setTimeout(() => reloadRef.current(), delayMs);
    });
    return () => {
      unsubscribe();
      window.clearTimeout(timer);
    };
  }, [subscribe, key, delayMs]);
}
