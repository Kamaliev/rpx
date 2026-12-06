import { useCallback, useEffect, useRef, useState } from "react";

const KEY = "rpx-token";
export const getToken = () => sessionStorage.getItem(KEY) || "";
export const setToken = (value: string | null) => {
  if (value === null) sessionStorage.removeItem(KEY);
  else sessionStorage.setItem(KEY, value);
  window.dispatchEvent(new Event("rpx-auth"));
};

export class ApiError extends Error {}

export async function raw<T = any>(method: string, path: string, body?: unknown, token = getToken()): Promise<T> {
  const response = await fetch(path, {
    method,
    headers: {
      Authorization: "Bearer " + token,
      ...(body === undefined ? {} : { "Content-Type": "application/json" }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (response.status === 401) {
    if (getToken() === token) setToken(null);
    throw new ApiError("Unauthorized");
  }
  const text = await response.text();
  const data = text ? JSON.parse(text) : null;
  if (!response.ok) throw new ApiError((data && data.message) || response.statusText);
  return data as T;
}

export const api = <T = any>(method: string, path: string, body?: unknown) =>
  raw<T>(method, "/api/v1" + path, body);

export const errorText = (error: unknown) => (error instanceof Error ? error.message : String(error));

/** Runs `fn` on mount and on demand. */
export function useRequest<T>(fn: () => Promise<T>) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const fnRef = useRef(fn);
  fnRef.current = fn;
  const reload = useCallback(() => {
    fnRef.current().then(
      (value) => { setData(value); setError(null); },
      (e) => setError(errorText(e)),
    );
  }, []);
  useEffect(reload, [reload]);
  return { data, error, reload };
}

type LiveEvent = { path: string; data?: unknown; error?: string };
type Subscription = { period: number; onEvent: (event: LiveEvent) => void };
const subscriptions = new Map<string, Set<Subscription>>();
const latest = new Map<string, LiveEvent>();
let source: EventSource | null = null;
let sourceUrl = "";
let scheduled = false;
let retryTimer: ReturnType<typeof setTimeout>;
let retryDelay = 3000;

function syncEventSource() {
  if (scheduled) return;
  scheduled = true;
  queueMicrotask(() => {
    scheduled = false;
    const token = getToken();
    const topics = [...subscriptions].map(([path, listeners]) =>
      Math.min(...[...listeners].map((listener) => listener.period)) + ":" + path,
    ).sort().join(",");
    const nextUrl = token && topics && !document.hidden
      ? `/api/v1/events?token=${encodeURIComponent(token)}&topics=${encodeURIComponent(topics)}`
      : "";
    if (nextUrl === sourceUrl) return;
    clearTimeout(retryTimer);
    source?.close();
    sourceUrl = nextUrl;
    source = nextUrl ? new EventSource(nextUrl) : null;
    if (!source) return;
    const current = source;
    current.onmessage = ({ data }) => {
      if (source !== current) return;
      const event: LiveEvent = JSON.parse(data);
      retryDelay = 3000;
      const listeners = subscriptions.get(event.path);
      if (!listeners) return;
      latest.set(event.path, event);
      for (const listener of listeners) listener.onEvent(event);
    };
    current.onerror = () => {
      if (source !== current) return;
      latest.clear();
      for (const [path, listeners] of subscriptions) {
        for (const listener of listeners) listener.onEvent({ path, error: "Live updates disconnected" });
      }
      // EventSource does not expose the HTTP status. Check the session after a terminal error.
      if (current.readyState === EventSource.CLOSED) {
        if (retryDelay === 3000) void raw("GET", "/api/v1/status", undefined, token).catch(() => {});
        retryTimer = setTimeout(() => {
          if (source !== current) return;
          sourceUrl = "";
          syncEventSource();
        }, retryDelay);
        retryDelay = Math.min(retryDelay * 2, 15000);
      }
    };
  });
}

document.addEventListener("visibilitychange", syncEventSource);
window.addEventListener("rpx-auth", () => {
  latest.clear();
  retryDelay = 3000;
  syncEventSource();
});

/** Shares the tab's event stream. Explicit refreshes still use the resource's GET endpoint. */
export function useLiveResource<T = any>(path: string, period: number, enabled = true) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const revision = useRef(0);
  const reload = useCallback(() => {
    if (!enabled) return;
    const request = ++revision.current;
    api<T>("GET", path).then((value) => {
      if (revision.current !== request) return;
      setData(value);
      setError(null);
    }, (e) => {
      if (revision.current === request) setError(errorText(e));
    });
  }, [enabled, path]);
  useEffect(() => {
    if (!enabled) return;
    if (!period) {
      reload();
      return () => { ++revision.current; };
    }
    const listener: Subscription = { period, onEvent: (event) => {
      if (event.error) {
        setError(event.error);
      } else {
        ++revision.current;
        setData(event.data as T);
        setError(null);
      }
    } };
    const listeners = subscriptions.get(path) ?? new Set<Subscription>();
    listeners.add(listener);
    subscriptions.set(path, listeners);
    const cached = latest.get(path);
    if (cached) listener.onEvent(cached);
    syncEventSource();
    return () => {
      ++revision.current;
      listeners.delete(listener);
      if (!listeners.size) {
        subscriptions.delete(path);
        latest.delete(path);
      }
      syncEventSource();
    };
  }, [enabled, path, period, reload]);
  return { data, error, reload };
}

/** WebSocket subscription that reconnects with backoff; the browser cannot set headers, so the token goes in the query. */
export function useSocket<T>(path: string, onMessage: (message: T) => void) {
  const handler = useRef(onMessage);
  handler.current = onMessage;
  const [open, setOpen] = useState(false);
  useEffect(() => {
    let ws: WebSocket | null = null;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let delay = 1000;
    let stopped = false;
    const connect = () => {
      const scheme = location.protocol === "https:" ? "wss:" : "ws:";
      const separator = path.includes("?") ? "&" : "?";
      ws = new WebSocket(`${scheme}//${location.host}${path}${separator}token=${encodeURIComponent(getToken())}`);
      ws.onopen = () => { delay = 1000; setOpen(true); };
      ws.onmessage = (event) => handler.current(JSON.parse(event.data));
      ws.onclose = () => {
        setOpen(false);
        if (stopped) return;
        timer = setTimeout(connect, delay);
        delay = Math.min(delay * 2, 15000);
      };
    };
    connect();
    return () => { stopped = true; clearTimeout(timer); ws?.close(); };
  }, [path]);
  return open;
}

export function bytes(value: number) {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0;
  while (value >= 1024 && i < units.length - 1) { value /= 1024; i++; }
  return (i ? value.toFixed(value < 10 ? 2 : 1) : Math.round(value)) + " " + units[i];
}

export const rate = (value: number) => bytes(value) + "/s";

/** Bits per second, the unit people compare with their ISP plan. */
export function bits(bytesPerSecond: number) {
  const units = ["bit/s", "Kbit/s", "Mbit/s", "Gbit/s"];
  let value = bytesPerSecond * 8;
  let i = 0;
  while (value >= 1000 && i < units.length - 1) { value /= 1000; i++; }
  return (i ? value.toFixed(value < 10 ? 2 : 1) : Math.round(value)) + " " + units[i];
}

export function duration(seconds: number) {
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (!d && !h && !m) return Math.floor(seconds) + "s";
  return (d ? d + "d " : "") + (d || h ? h + "h " : "") + m + "m";
}

export function since(iso: string) {
  const seconds = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
  return duration(seconds);
}

export const compact = (n: number) =>
  n >= 1e6 ? (n / 1e6).toFixed(1) + "M" : n >= 1e4 ? Math.round(n / 1e3) + "k" : n >= 1e3 ? (n / 1e3).toFixed(1) + "k" : String(n);

const PALETTE = ["#5b8cff", "#c084fc", "#f59e0b", "#22d3ee", "#f472b6", "#a3e635", "#fb923c", "#818cf8", "#2dd4bf", "#facc15"];

/** Stable colour per outbound, so the same exit has the same colour on every chart. */
export function colorFor(name: string) {
  const upper = name.toUpperCase();
  if (upper === "DIRECT") return "#3ecf8e";
  if (upper === "REJECT") return "#ff6b6b";
  if (upper.startsWith("OTHER")) return "#7d8798";
  let h = 0x811c9dc5;
  for (let i = 0; i < name.length; i++) h = Math.imul(h ^ name.charCodeAt(i), 0x01000193) >>> 0;
  return PALETTE[((h ^ (h >>> 16)) >>> 0) % PALETTE.length];
}

/** Hash routes look like `#connections?q=youtube`. */
export function parseHash(hash: string) {
  const [route, query = ""] = hash.replace(/^#/, "").split("?");
  return { route, params: new URLSearchParams(query) };
}

export function go(route: string, params?: Record<string, string>) {
  const query = params ? new URLSearchParams(params).toString() : "";
  location.hash = route + (query ? "?" + query : "");
}

export type Connection = {
  id: string;
  metadata: {
    network: string; sourceIP: string; sourcePort: string; destinationIP: string; destinationPort: string;
    host: string; hostSource: string; hostConfidence: number;
  };
  upload: number; download: number; start: string; chains: string[];
  rule: string; rulePayload: string; ruleLine: number | null; device: string | null;
};

export type Rule = { id: number; line: number; type: string; payload: string; proxy: string; hits: number };
export type Diagnostic = { kind: string; line: number; message: string };

export type Status = {
  version: string; uptime_seconds: number; relay_mode: string; rules: number; connections: number;
  upload_total: number; download_total: number;
};

export type UpdateStatus = {
  version: string;
  binary: string | null;
  previous_available: boolean;
  previous_size: number | null;
  github: {
    repository: string;
    checking: boolean;
    checked_at?: number;
    error?: string | null;
    available?: { tag: string; url: string; package: string | null; signature: string | null } | null;
  } | null;
};

export type SystemInfo = {
  hostname: string | null; os: string; arch: string; cpus: number;
  cpu_percent: number | null; load: number[] | null;
  memory: { total: number; available: number; used: number } | null;
  uptime_seconds: number | null; temperature_c: number | null;
  conntrack: { count: number; max: number | null } | null;
  interfaces: { name: string; rx_bytes: number; tx_bytes: number }[];
  process: { rss: number; cpu_percent: number | null; threads: number | null; fds: number | null };
};

/** Exit the connection actually uses (first chain element) and the target the rule picked (last). */
export function exitOf(c: Connection) {
  const node = c.chains[0] || "DIRECT";
  const target = c.chains[c.chains.length - 1] || node;
  return { node, target };
}

export const ruleLabel = (c: { rule: string; rulePayload: string }) =>
  c.rule === "Policy" ? "Device policy" : c.rule === "MATCH" ? "MATCH (default)" : c.rule + (c.rulePayload ? " " + c.rulePayload : "");

export const hostOf = (c: Connection) =>
  c.metadata.host || c.metadata.destinationIP || "unknown";

/** "group/node" when a group picked a node, otherwise the node itself (DIRECT, a single server…). */
export function exitLabel(c: Connection) {
  const { node, target } = exitOf(c);
  return node === target ? node : `${target}/${node}`;
}

export const deviceLabel = (c: Connection) => c.device || c.metadata.sourceIP || "router";

/** Query parameters of the current `#route?…` hash, updated when the hash changes. */
export function useHashParams() {
  const [hash, setHash] = useState(location.hash);
  useEffect(() => {
    const on = () => setHash(location.hash);
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return parseHash(hash).params;
}
