import { Fragment, useCallback, useMemo, useState } from "react";
import { api, bytes, colorFor, deviceLabel, errorText, exitLabel, exitOf, hostOf, rate, ruleLabel, since, useHashParams, type Connection } from "../api";
import { useConnections, type LiveConnection } from "../live";
import { Drawer, Empty, Err, Head, Pill, Search, Segmented, Table, useToast } from "../ui";
import { Icon } from "../icons";

type Group = "exit" | "device" | "rule";
const GROUPS: [Group, string][] = [["exit", "By exit"], ["device", "By device"], ["rule", "By rule"]];
const keyOf: Record<Group, (c: Connection) => string> = { exit: exitLabel, device: deviceLabel, rule: ruleLabel };

const haystack = (c: Connection) => [
  hostOf(c), c.metadata.host, c.metadata.destinationIP, c.metadata.destinationPort, c.metadata.sourceIP,
  deviceLabel(c), ruleLabel(c), exitLabel(c), c.metadata.network, ...c.chains,
].join(" ").toLowerCase();

// Sorting columns: index in the table head → value.
const SORTS: Record<number, (c: LiveConnection) => number | string> = {
  0: (c) => hostOf(c), 1: (c) => deviceLabel(c), 2: (c) => ruleLabel(c), 3: (c) => exitLabel(c),
  4: (c) => c.downRate + c.upRate, 5: (c) => c.download, 6: (c) => c.upload, 7: (c) => -Date.parse(c.start),
};

/** The hops a connection takes: device → rule → group → node → destination. */
export function RoutePath({ c }: { c: Connection }) {
  const { node, target } = exitOf(c);
  const hops: [string, string, string][] = [
    ["Device", deviceLabel(c), "var(--muted)"],
    ["Rule", ruleLabel(c), "var(--violet)"],
    ...(node !== target ? [["Group", target, colorFor(target)] as [string, string, string]] : []),
    [node === "DIRECT" || node === "REJECT" ? "Action" : "Server", node, colorFor(node)],
    ["Destination", `${hostOf(c)}:${c.metadata.destinationPort}`, "var(--text)"],
  ];
  return (
    <ol className="route-path">
      {hops.map(([kind, label, color], i) => (
        <li key={i} style={{ borderColor: color }}><small>{kind}</small><b style={{ color }}>{label}</b></li>
      ))}
    </ol>
  );
}

function Details({ c, onClose, onKill }: { c: LiveConnection; onClose: () => void; onKill: () => void }) {
  const m = c.metadata;
  const rows: [string, string][] = [
    ["Host", m.host || "—"],
    ["Name learned from", m.host ? `${m.hostSource} · ${m.hostConfidence}% confidence` : "—"],
    ["Destination", m.destinationIP ? `${m.destinationIP}:${m.destinationPort}` : `port ${m.destinationPort} (IP resolved by the exit)`],
    ["Source", `${m.sourceIP}:${m.sourcePort}`],
    ["Protocol", m.network.toUpperCase()],
    ["Rule", c.ruleLine != null ? `${ruleLabel(c)} (line ${c.ruleLine})` : ruleLabel(c)],
    ["Chain", c.chains.join(" → ") || "—"],
    ["Opened", `${since(c.start)} ago`],
    ["Speed now", `↓ ${rate(c.downRate)} · ↑ ${rate(c.upRate)}`],
    ["Transferred", `↓ ${bytes(c.download)} · ↑ ${bytes(c.upload)}`],
  ];
  return (
    <Drawer title={hostOf(c)} onClose={onClose}>
      <h4>How it is routed</h4>
      <RoutePath c={c} />
      <dl className="facts wide">{rows.map(([k, v]) => <Fragment key={k}><dt>{k}</dt><dd>{v}</dd></Fragment>)}</dl>
      <div className="row">
        {c.ruleLine != null && <a className="button" href={`#rules?line=${c.ruleLine}`}>Show the rule</a>}
        <a className="button" href={`#rules?domain=${encodeURIComponent(m.host || "")}&ip=${encodeURIComponent(m.destinationIP)}&port=${m.destinationPort}`}>Explain the decision</a>
        <span className="grow" />
        <button className="danger" onClick={onKill}><Icon name="close" size={14} />Close connection</button>
      </div>
    </Drawer>
  );
}

export default function Connections() {
  const params = useHashParams();
  const [query, setQuery] = useState(params.get("q") ?? "");
  const [paused, setPaused] = useState(false);
  const [group, setGroup] = useState<Group>("exit");
  const [chip, setChip] = useState<string | null>(null);
  const [sort, setSort] = useState({ column: 4, desc: true });
  const [selected, setSelected] = useState<string | null>(null);
  const toast = useToast();
  const { list, error, reload } = useConnections(2000, paused);

  const all = list ?? [];
  const searched = useMemo(() => {
    const q = query.trim().toLowerCase();
    return q ? all.filter((c) => haystack(c).includes(q)) : all;
  }, [all, query]);
  const chips = useMemo(() => {
    const counts = new Map<string, { n: number; rate: number }>();
    for (const c of searched) {
      const e = counts.get(keyOf[group](c)) ?? { n: 0, rate: 0 };
      e.n += 1; e.rate += c.upRate + c.downRate;
      counts.set(keyOf[group](c), e);
    }
    return [...counts.entries()].sort((a, b) => b[1].n - a[1].n).slice(0, 12);
  }, [searched, group]);
  const shown = useMemo(() => {
    const rows = chip ? searched.filter((c) => keyOf[group](c) === chip) : searched;
    const get = SORTS[sort.column];
    return [...rows].sort((a, b) => {
      const x = get(a), y = get(b);
      const r = typeof x === "number" ? x - (y as number) : String(x).localeCompare(String(y));
      return sort.desc ? -r : r;
    });
  }, [searched, chip, group, sort]);

  const kill = useCallback((id: string) => {
    api("DELETE", "/connections/" + id).then(() => { toast("Connection closed"); setSelected(null); reload(); }, (e) => toast(errorText(e), "bad"));
  }, [reload, toast]);
  const killAll = () => {
    const targets = chip || query ? shown : null;
    const n = targets ? targets.length : all.length;
    if (!n || !confirm(`Close ${n} connection${n === 1 ? "" : "s"}?`)) return;
    const done = targets ? Promise.all(targets.map((c) => api("DELETE", "/connections/" + c.id))) : api("DELETE", "/connections");
    done.then(() => { toast(`Closed ${n} connection${n === 1 ? "" : "s"}`); reload(); }, (e) => toast(errorText(e), "bad"));
  };

  const current = selected ? all.find((c) => c.id === selected) : undefined;
  const down = shown.reduce((s, c) => s + c.downRate, 0);
  const up = shown.reduce((s, c) => s + c.upRate, 0);
  return (
    <>
      <Head title="Connections" hint="Everything passing through rpx, live. Click a row to see how it was routed.">
        <button onClick={() => setPaused(!paused)} aria-pressed={paused}><Icon name={paused ? "play" : "pause"} size={15} />{paused ? "Resume" : "Pause"}</button>
        <button className="danger" disabled={!shown.length} onClick={killAll}>{chip || query ? `Close ${shown.length} shown` : "Close all"}</button>
      </Head>
      <Err text={error} />
      <div className="toolbar">
        <Search value={query} onChange={(v) => { setQuery(v); setChip(null); }} placeholder="Search host, IP, device, rule, server…" />
        <Segmented label="Group" value={group} options={GROUPS} onChange={(g) => { setGroup(g); setChip(null); }} />
      </div>
      <div className="chips">
        <button className={"chip" + (chip === null ? " on" : "")} onClick={() => setChip(null)}>All <em>{searched.length}</em></button>
        {chips.map(([label, e]) => (
          <button key={label} className={"chip" + (chip === label ? " on" : "")} onClick={() => setChip(chip === label ? null : label)}>
            {group === "exit" && <i className="dot" style={{ background: colorFor(label) }} />}{label} <em>{e.n}</em>
            {e.rate > 0 && <small>{rate(e.rate)}</small>}
          </button>
        ))}
      </div>
      <p className="muted summary">
        {paused && <b className="paused">Paused · </b>}
        {shown.length} shown{shown.length !== all.length && ` of ${all.length}`} · ↓ {rate(down)} · ↑ {rate(up)}
      </p>
      {list && !all.length ? <Empty title="No active connections">When devices on the network open connections, they show up here.</Empty> : (
        <Table
          empty={list ? "No connections match the filter." : "Loading…"}
          head={["Destination", "Device", "Rule", "Exit", "Speed", "↓ Total", "↑ Total", "Age"]}
          sort={{ ...sort, sortable: [0, 1, 2, 3, 4, 5, 6, 7], onSort: (column) => setSort((s) => ({ column, desc: s.column === column ? !s.desc : column >= 4 })) }}
          onRow={(i) => setSelected(shown[i].id)}
          rows={shown.map((c) => [
            <div className="host"><b>{hostOf(c)}</b><small className="muted">{c.metadata.network} · {c.metadata.destinationIP ? `${c.metadata.destinationIP}:` : "port "}{c.metadata.destinationPort}</small></div>,
            deviceLabel(c),
            <span className="rule-cell" title={c.ruleLine != null ? `line ${c.ruleLine}` : undefined}>{ruleLabel(c)}</span>,
            <Pill color={colorFor(exitOf(c).node)}>{exitLabel(c)}</Pill>,
            c.downRate + c.upRate > 0 ? <span className="rate"><span className="good">↓ {rate(c.downRate)}</span><span>↑ {rate(c.upRate)}</span></span> : <span className="muted">idle</span>,
            bytes(c.download),
            bytes(c.upload),
            <span className="muted">{since(c.start)}</span>,
          ])}
        />
      )}
      {current && <Details c={current} onClose={() => setSelected(null)} onKill={() => kill(current.id)} />}
    </>
  );
}
