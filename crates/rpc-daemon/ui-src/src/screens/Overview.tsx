import { useMemo, useState } from "react";
import { bytes, colorFor, compact, deviceLabel, exitLabel, go, hostOf, rate, ruleLabel, useLiveResource, type Rule } from "../api";
import { BarList, Donut, Sankey, TimeChart, type Flow } from "../charts";
import { useConnections, useLive, type LiveConnection } from "../live";
import { Head, Section, Segmented, Empty } from "../ui";
import { Icon } from "../icons";

export type Metric = "rate" | "bytes" | "count";
const METRICS: [Metric, string][] = [["rate", "Live speed"], ["bytes", "Volume"], ["count", "Connections"]];
const WINDOWS: [string, string][] = [["60", "1 min"], ["300", "5 min"], ["900", "15 min"]];

const valueOf = (c: LiveConnection, metric: Metric) =>
  metric === "rate" ? c.upRate + c.downRate : metric === "bytes" ? c.upload + c.download : 1;
const formatter = (metric: Metric) => (v: number) =>
  metric === "rate" ? rate(v) : metric === "bytes" ? bytes(v) : compact(Math.round(v));

type Check = { tone: "good" | "warn" | "bad"; text: string; href?: string };

function useHealth(): Check[] {
  const { online, statusError, status, system } = useLive();
  const subscription = useLiveResource<any>("/subscription", 30000);
  const diagnostics = useLiveResource<{ diagnostics: unknown[] }>("/rules/diagnostics", 30000);
  const fake = useLiveResource<any>("/fake-ip", 30000);
  const checks: Check[] = [];
  if (statusError) checks.push({ tone: "bad", text: "Daemon API unreachable: " + statusError });
  else if (!online) checks.push({ tone: "warn", text: "Live traffic stream reconnecting…" });
  if (status && status.rules === 0) checks.push({ tone: "warn", text: "No routing rules loaded: everything goes DIRECT", href: "#rules" });
  const issues = diagnostics.data?.diagnostics.length ?? 0;
  if (issues) checks.push({ tone: "warn", text: `${issues} rule ${issues === 1 ? "warning" : "warnings"} (shadowed or unreachable rules)`, href: "#rules" });
  if (subscription.data?.error) checks.push({ tone: "bad", text: "Subscription refresh failed: " + subscription.data.error, href: "#servers" });
  if (fake.data?.enabled && fake.data.exhausted > 0) checks.push({ tone: "warn", text: "Fake-IP pool was exhausted", href: "#fake-ip" });
  if (system?.cpu_percent != null && system.cpu_percent >= 90) checks.push({ tone: "warn", text: `CPU busy: ${system.cpu_percent.toFixed(0)}%`, href: "#system" });
  if (system?.memory && system.memory.used / system.memory.total >= 0.9) checks.push({ tone: "bad", text: "Memory almost full", href: "#system" });
  if (system?.temperature_c != null && system.temperature_c >= 80) checks.push({ tone: "warn", text: `Hot: ${system.temperature_c.toFixed(0)} °C`, href: "#system" });
  if (system?.conntrack?.max && system.conntrack.count / system.conntrack.max >= 0.85) checks.push({ tone: "warn", text: "Conntrack table nearly full", href: "#system" });
  return checks;
}

function Health() {
  const checks = useHealth();
  if (!checks.length) return null;
  const worst = checks.some((c) => c.tone === "bad") ? "bad" : "warn";
  return (
    <div className={"health " + worst} role="status">
      <Icon name="alert" /><b>{checks.length === 1 ? "Needs attention" : `${checks.length} things need attention`}</b>
      <ul>{checks.map((c) => <li key={c.text} className={c.tone}>{c.href ? <a href={c.href}>{c.text} →</a> : c.text}</li>)}</ul>
    </div>
  );
}

function Traffic() {
  const { traffic, status } = useLive();
  const [span, setSpan] = useState("60");
  const last = traffic[traffic.length - 1];
  const visible = last ? traffic.filter(sample => sample.t >= last.t - Number(span) * 1000) : [];
  const peak = Math.max(0, ...visible.map(sample => sample.down + sample.up));
  const moved = visible.reduce((sum, sample) => sum + sample.down + sample.up, 0);
  return (
    <Section className="traffic-scope" title="Network traffic"
      actions={<Segmented label="Time window" value={span} options={WINDOWS} onChange={setSpan} />}>
      <div className="readouts">
        {(["down", "up"] as const).map(key => (
          <a href="#connections" key={key} className={key}>
            <span><i className="dot" />{key === "down" ? "Download" : "Upload"}</span>
            <strong>{last ? rate(last[key]) : "—"}</strong>
          </a>
        ))}
      </div>
      <TimeChart data={traffic} window={Number(span) * 1000} format={rate} height={150}
        series={[{ key: "down", label: "Download", color: "var(--signal)" }, { key: "up", label: "Upload", color: "var(--send)" }]} />
      <div className="chart-foot">
        <span>Peak {last ? rate(peak) : "—"} · {last ? bytes(moved) : "—"} transferred</span>
        {status && <span>Since start ↓ {bytes(status.download_total)} · ↑ {bytes(status.upload_total)}</span>}
      </div>
    </Section>
  );
}

function Flows({ list, metric, setMetric }: { list: LiveConnection[] | null; metric: Metric; setMetric: (m: Metric) => void }) {
  const flows: Flow[] = useMemo(() => (list ?? []).map((c) => ({
    path: [deviceLabel(c), ruleLabel(c), exitLabel(c)], value: valueOf(c, metric),
  })), [list, metric]);
  const total = flows.reduce((s, f) => s + f.value, 0);
  const rules = new Set(flows.map((f) => f.path[1])).size;
  return (
    <Section title="Traffic routes" className="flows"
      hint="Follow a device through its routing rule to its exit. Select a block to inspect connections."
      actions={<Segmented label="Measure" value={metric} options={METRICS} onChange={setMetric} />}>
      {!list ? <div className="chart-empty">Loading connections…</div>
        : !list.length ? <Empty title="No active connections">Flows appear here as soon as devices open connections through rpx.</Empty>
        : total === 0 ? <Empty title="Nothing is moving right now">{list.length} connections are open but idle — switch to Volume or Connections.</Empty>
        : <div className="scroll-x"><Sankey flows={flows} columns={["Device", "Rule", "Exit"]} colorColumn={2} format={formatter(metric)}
            height={Math.min(420, Math.max(220, 48 * Math.min(8, rules)))}
            onNode={(_, label) => label !== "Other" && go("connections", { q: label })} /></div>}
    </Section>
  );
}

function Exits({ list, metric }: { list: LiveConnection[]; metric: Metric }) {
  const items = useMemo(() => {
    const totals = new Map<string, number>();
    for (const c of list) totals.set(exitLabel(c), (totals.get(exitLabel(c)) ?? 0) + valueOf(c, metric));
    const sorted = [...totals.entries()].sort((a, b) => b[1] - a[1]);
    const top = sorted.slice(0, 6).map(([label, value]) => ({ label, value }));
    const rest = sorted.slice(6).reduce((s, [, v]) => s + v, 0);
    return rest ? [...top, { label: "Other", value: rest }] : top;
  }, [list, metric]);
  const total = items.reduce((s, i) => s + i.value, 0);
  return (
    <Section title="Exits" hint="Share of traffic per way out.">
      {total === 0 ? <p className="muted empty-line">No traffic to split yet.</p>
        : <Donut items={items} center={formatter(metric)(total)} sub="total" format={formatter(metric)}
            onSelect={(label) => label !== "Other" && go("connections", { q: label })} />}
    </Section>
  );
}

function Destinations({ list, metric }: { list: LiveConnection[]; metric: Metric }) {
  const items = useMemo(() => {
    const totals = new Map<string, { value: number; exit: string }>();
    for (const c of list) {
      const host = hostOf(c);
      const entry = totals.get(host) ?? { value: 0, exit: exitLabel(c) };
      entry.value += valueOf(c, metric);
      totals.set(host, entry);
    }
    return [...totals.entries()].filter(([, e]) => e.value > 0).sort((a, b) => b[1].value - a[1].value).slice(0, 8)
      .map(([host, e]) => ({ label: host, value: e.value, color: colorFor(e.exit), sub: <>via {e.exit}</>, onClick: () => go("connections", { q: host }) }));
  }, [list, metric]);
  return (
    <Section title="Top destinations" hint="Coloured by the exit they use.">
      <BarList items={items} format={formatter(metric)} empty="No destinations with traffic yet." />
    </Section>
  );
}

function RulesAtWork({ list }: { list: LiveConnection[] }) {
  const rules = useLiveResource<{ rules: Rule[]; policy_hits: number }>("/rules", 10000);
  const active = useMemo(() => {
    const counts = new Map<number, number>();
    for (const c of list) if (c.ruleLine != null) counts.set(c.ruleLine, (counts.get(c.ruleLine) ?? 0) + 1);
    return counts;
  }, [list]);
  const items = (rules.data?.rules ?? []).filter((r) => r.hits > 0).sort((a, b) => b.hits - a.hits).slice(0, 7).map((r) => ({
    label: r.type === "MATCH" ? "MATCH (everything else)" : `${r.type} ${r.payload}`,
    value: r.hits,
    color: colorFor(r.proxy),
    sub: <>→ {r.proxy}{active.get(r.line) ? ` · ${active.get(r.line)} live now` : ""}</>,
    onClick: () => go("rules", { line: String(r.line) }),
  }));
  return (
    <Section title="Rules at work" hint="Matches since the rules were loaded." actions={<a href="#rules" className="more">All rules →</a>}>
      <BarList items={items} format={(v) => compact(v)} empty="No rule has matched a connection yet." />
    </Section>
  );
}

function RouterGlance() {
  const { system, status } = useLive();
  const memory = system?.memory;
  const conntrack = system?.conntrack;
  const meters = [
    { label: "CPU", value: system?.cpu_percent },
    { label: "Memory", value: memory?.total ? memory.used / memory.total * 100 : null },
    { label: "Conntrack", value: conntrack?.max ? conntrack.count / conntrack.max * 100 : null },
  ];
  return (
    <Section title="Router resources" className="resources" actions={<a className="more" href="#system">View system</a>}>
      {meters.map(({ label, value }) => <div className="resource" key={label}>
        <div><span>{label}</span><b>{value == null ? "Unavailable" : Math.round(value) + "%"}</b></div>
        {value != null && <div className="meter"><span style={{ width: Math.min(100, value ?? 0) + "%", background: value != null && value >= 85 ? "var(--warn)" : undefined }} /></div>}
      </div>)}
      <a className="connections-link" href="#connections"><Icon name="connections" /> Active connections <b>{status?.connections ?? "—"}</b></a>
    </Section>
  );
}

export default function Overview() {
  const { list } = useConnections(2000);
  const [metric, setMetric] = useState<Metric>("bytes");
  return (
    <>
      <Head title="Network overview" />
      <Health />
      <div className="overview-primary"><Traffic /><RouterGlance /></div>
      <Flows list={list} metric={metric} setMetric={setMetric} />
      <div className="grid-3">
        <Exits list={list ?? []} metric={metric} />
        <Destinations list={list ?? []} metric={metric} />
        <RulesAtWork list={list ?? []} />
      </div>
    </>
  );
}
