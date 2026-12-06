import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { useLiveResource, useSocket, type Connection, type Status, type SystemInfo, type UpdateStatus } from "./api";

export type Sample = { t: number; up: number; down: number };
export type SystemSample = { t: number; cpu: number | null; memory: number | null; rpx: number | null };
export type InterfaceRate = { name: string; rx: number; tx: number; rxTotal: number; txTotal: number };

export const TRAFFIC_POINTS = 900;
const SYSTEM_POINTS = 450;

type Live = {
  traffic: Sample[];
  online: boolean;
  status: Status | null;
  statusError: string | null;
  update: UpdateStatus | null;
  updateError: string | null;
  system: SystemInfo | null;
  systemHistory: SystemSample[];
  interfaces: InterfaceRate[];
  connectionHistory: number[];
};

const Context = createContext<Live | null>(null);

/** One shared feed for live data, so history survives switching screens and the top bar stays current. */
export function LiveProvider({ children }: { children: ReactNode }) {
  const [traffic, setTraffic] = useState<Sample[]>([]);
  const online = useSocket<{ up: number; down: number }>("/traffic", (sample) => {
    setTraffic((previous) => [...previous.slice(1 - TRAFFIC_POINTS), { t: Date.now(), ...sample }]);
  });
  const status = useLiveResource<Status>("/status", 3000);
  const update = useLiveResource<UpdateStatus>("/update", 30000);
  const system = useLiveResource<SystemInfo>("/system", 2000);
  const [systemHistory, setSystemHistory] = useState<SystemSample[]>([]);
  const [interfaces, setInterfaces] = useState<InterfaceRate[]>([]);
  const [connectionHistory, setConnectionHistory] = useState<number[]>([]);
  useEffect(() => {
    if (status.data) setConnectionHistory((h) => [...h.slice(-59), status.data!.connections]);
  }, [status.data]);
  const previous = useRef<{ t: number; counters: Map<string, [number, number]> } | null>(null);

  useEffect(() => {
    const s = system.data;
    if (!s) return;
    const t = Date.now();
    setSystemHistory((h) => [...h.slice(1 - SYSTEM_POINTS), {
      t,
      cpu: s.cpu_percent,
      memory: s.memory ? (s.memory.used / s.memory.total) * 100 : null,
      rpx: s.process.cpu_percent,
    }]);
    const before = previous.current;
    const counters = new Map(s.interfaces.map((i) => [i.name, [i.rx_bytes, i.tx_bytes] as [number, number]]));
    if (before) {
      const dt = Math.max(0.5, (t - before.t) / 1000);
      setInterfaces(s.interfaces.map((i) => {
        const [rx0, tx0] = before.counters.get(i.name) ?? [i.rx_bytes, i.tx_bytes];
        return {
          name: i.name, rxTotal: i.rx_bytes, txTotal: i.tx_bytes,
          rx: Math.max(0, (i.rx_bytes - rx0) / dt), tx: Math.max(0, (i.tx_bytes - tx0) / dt),
        };
      }));
    }
    previous.current = { t, counters };
  }, [system.data]);

  return (
    <Context.Provider value={{
      traffic, online, status: status.data, statusError: status.error,
      update: update.data, updateError: update.error,
      system: system.data, systemHistory, interfaces, connectionHistory,
    }}>{children}</Context.Provider>
  );
}

export function useLive() {
  const live = useContext(Context);
  if (!live) throw new Error("useLive outside LiveProvider");
  return live;
}

export type LiveConnection = Connection & { upRate: number; downRate: number };

/** Derives a per-connection rate from consecutive snapshots. */
export function useConnections(ms = 2000, paused = false) {
  const { data, error, reload } = useLiveResource<{ connections: Connection[] }>("/connections", ms, !paused);
  const [list, setList] = useState<LiveConnection[] | null>(null);
  const last = useRef<{ t: number; bytes: Map<string, [number, number]> } | null>(null);
  useEffect(() => {
    if (!data) return;
    const t = Date.now();
    const before = last.current;
    const dt = before ? Math.max(0.5, (t - before.t) / 1000) : 1;
    setList(data.connections.map((c) => {
      const [up0, down0] = before?.bytes.get(c.id) ?? [c.upload, c.download];
      return {
        ...c,
        upRate: Math.max(0, (c.upload - up0) / dt),
        downRate: Math.max(0, (c.download - down0) / dt),
      };
    }));
    last.current = { t, bytes: new Map(data.connections.map((c) => [c.id, [c.upload, c.download]])) };
  }, [data]);
  return { list, error, reload };
}
