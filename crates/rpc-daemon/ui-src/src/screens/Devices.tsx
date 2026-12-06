import { useMemo, useState } from "react";
import ServiceCheck from "./ServiceCheck";
import { StartLearning } from "./Learning";
import { bytes, colorFor, exitLabel, go, rate, useLiveResource } from "../api";
import { useConnections } from "../live";
import { Badge, Drawer, Empty, Err, Head, Search, Segmented } from "../ui";
import { Icon } from "../icons";

type Device = { ip: string; name: string; connections: number; upload: number; download: number; override: string | null };
type Sort = "traffic" | "speed" | "name";

export default function Devices() {
  const [selection, select] = useState<{ ip: string; name: string; task: "check" | "learn" } | null>(null);
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<Sort>("traffic");
  const d = useLiveResource<{ devices: Device[] }>("/devices", 3000);
  const { list } = useConnections(2000);

  // Live speed and exit split per device, from the connection list.
  const live = useMemo(() => {
    const map = new Map<string, { rate: number; exits: Map<string, number> }>();
    for (const c of list ?? []) {
      const ip = c.metadata.sourceIP.replace(/^::ffff:(?=\d+\.)/i, "");
      const e = map.get(ip) ?? { rate: 0, exits: new Map() };
      e.rate += c.upRate + c.downRate;
      e.exits.set(exitLabel(c), (e.exits.get(exitLabel(c)) ?? 0) + c.upload + c.download);
      map.set(ip, e);
    }
    return map;
  }, [list]);

  const devices = (d.data?.devices ?? [])
    .filter((x) => !query || `${x.name} ${x.ip}`.toLowerCase().includes(query.toLowerCase()))
    .sort((a, b) => sort === "name" ? a.name.localeCompare(b.name)
      : sort === "speed" ? (live.get(b.ip)?.rate ?? 0) - (live.get(a.ip)?.rate ?? 0)
      : b.upload + b.download - (a.upload + a.download));
  const total = Math.max(1, ...devices.map((x) => x.upload + x.download));

  return (
    <>
      <Head title="Devices" hint="Who on the network is using rpx, how much, and through which exits." />
      <Err text={d.error} />
      <div className="toolbar">
        <Search value={query} onChange={setQuery} placeholder="Search name or IP…" />
        <Segmented label="Sort" value={sort} onChange={setSort} options={[["traffic", "Most traffic"], ["speed", "Fastest now"], ["name", "Name"]]} />
      </div>
      {d.data && !devices.length && <Empty title="No devices">LAN clients appear here once they open connections through rpx.</Empty>}
      <div className="devices">
        {devices.map((x) => {
          const l = live.get(x.ip);
          const sum = x.upload + x.download;
          const exits = [...(l?.exits ?? new Map<string, number>()).entries()].sort((a, b) => b[1] - a[1]);
          const exitTotal = exits.reduce((s, [, v]) => s + v, 0);
          return (
            <article key={x.ip} className="panel device">
              <header>
                <div className="avatar" style={{ background: colorFor(x.name) }}>{(x.name || "?").slice(0, 1).toUpperCase()}</div>
                <div className="grow"><b>{x.name}</b><small className="muted">{x.ip}</small></div>
                {x.override && <Badge tone="info">{x.override}</Badge>}
              </header>
              <div className="device-stats">
                <div><small>Now</small><b className={l?.rate ? "good" : "muted"}>{l?.rate ? rate(l.rate) : "idle"}</b></div>
                <div><small>Connections</small><b>{x.connections}</b></div>
                <div title={`↓ ${bytes(x.download)} · ↑ ${bytes(x.upload)}`}><small>Total</small><b>{bytes(sum)}</b></div>
              </div>
              <div className="share" title="Share of traffic among shown devices"><span style={{ width: (sum / total) * 100 + "%" }} /></div>
              {exitTotal > 0 && (
                <>
                  <div className="stack" aria-label="Traffic by exit">
                    {exits.map(([name, v]) => <span key={name} title={`${name}: ${bytes(v)}`} style={{ width: (v / exitTotal) * 100 + "%", background: colorFor(name) }} />)}
                  </div>
                  <div className="legend-row">
                    {exits.slice(0, 4).map(([name, v]) => <span key={name}><i className="dot" style={{ background: colorFor(name) }} />{name} {Math.round((v / exitTotal) * 100)}%</span>)}
                  </div>
                </>
              )}
              <footer className="row">
                <button onClick={() => go("connections", { q: x.ip })}><Icon name="connections" size={14} />Connections</button>
                <button onClick={() => select({ ip: x.ip, name: x.name, task: "check" })}>Check a service</button>
                <button onClick={() => select({ ip: x.ip, name: x.name, task: "learn" })}>Learn a service</button>
              </footer>
            </article>
          );
        })}
      </div>
      {selection && (
        <Drawer title={(selection.task === "check" ? "Check a service · " : "Learn a service · ") + selection.name} onClose={() => select(null)}>
          {selection.task === "check"
            ? <ServiceCheck key={selection.ip + selection.name} ip={selection.ip} device={selection.name} />
            : <StartLearning key={selection.ip + selection.name} initialDevice={selection.name} onStarted={() => { location.hash = "learning"; }} />}
        </Drawer>
      )}
    </>
  );
}
