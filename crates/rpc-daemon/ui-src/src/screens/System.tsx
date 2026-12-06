import { bits, bytes, compact, duration } from "../api";
import { Gauge, Meter, TimeChart } from "../charts";
import { useLive } from "../live";
import { Card, Cards, Empty, Head, Section, Table } from "../ui";

export default function System() {
  const { system, systemHistory, interfaces, status } = useLive();
  if (!system) return <><Head title="System" /><Empty title="Loading system metrics…" /></>;
  const memory = system.memory;
  const memoryPercent = memory ? (memory.used / memory.total) * 100 : null;
  const supported = system.cpu_percent != null || memory != null;
  const busiest = Math.max(1, ...interfaces.map((i) => i.rx + i.tx));
  return (
    <>
      <Head title="System" hint={[system.hostname, system.os, system.arch, `${system.cpus} cores`].filter(Boolean).join(" · ")} />
      {!supported && <p className="notice">This host does not expose /proc, so most router metrics are unavailable (they work on OpenWrt/Linux).</p>}
      <Section title="Load right now">
        <div className="gauges">
          <Gauge value={system.cpu_percent} label="CPU" detail={system.load ? `load ${system.load.map((l) => l.toFixed(2)).join(" · ")}` : undefined} />
          <Gauge value={memoryPercent} label="Memory" detail={memory ? `${bytes(memory.used)} of ${bytes(memory.total)}` : undefined} />
          {system.conntrack?.max ? <Gauge value={(system.conntrack.count / system.conntrack.max) * 100} label="Conntrack" detail={`${compact(system.conntrack.count)} of ${compact(system.conntrack.max)} entries`} /> : null}
          {system.temperature_c != null && <Gauge value={Math.min(100, system.temperature_c)} label="Temperature" detail={`${system.temperature_c.toFixed(1)} °C`} />}
          <Gauge value={system.process.cpu_percent} label="rpx CPU" detail={`${bytes(system.process.rss)} memory`} />
        </div>
      </Section>
      <div className="grid-2">
        <Section title="CPU" hint="Whole router vs. the rpx process, last 15 minutes.">
          <TimeChart data={systemHistory} window={900_000} max={100} height={170} format={(v) => v.toFixed(0) + "%"}
            series={[{ key: "cpu", label: "Router", color: "var(--warn)" }, { key: "rpx", label: "rpx", color: "var(--accent)" }]} />
        </Section>
        <Section title="Memory" hint="Used memory, last 15 minutes.">
          <TimeChart data={systemHistory} window={900_000} max={100} height={170} format={(v) => v.toFixed(0) + "%"}
            series={[{ key: "memory", label: "Used", color: "var(--cyan)" }]} />
        </Section>
      </div>
      <Section title="Network interfaces" hint="Kernel counters, so this includes traffic rpx does not proxy.">
        <Table empty="No interfaces reported." head={["Interface", "Receiving", "Sending", "Activity", "Received total", "Sent total"]}
          rows={[...interfaces].sort((a, b) => b.rx + b.tx - (a.rx + a.tx)).map((i) => [
            <b>{i.name}</b>, <span className="good">{bits(i.rx)}</span>, <span className="accent">{bits(i.tx)}</span>,
            <Meter value={i.rx + i.tx} max={busiest} tone="var(--accent)" />, bytes(i.rxTotal), bytes(i.txTotal),
          ])} />
      </Section>
      <Cards>
        <Card label="rpx version" value={status?.version ?? "—"} onClick={() => { location.hash = "updates"; }} />
        <Card label="rpx uptime" value={status ? duration(status.uptime_seconds) : "—"} />
        <Card label="Router uptime" value={system.uptime_seconds != null ? duration(system.uptime_seconds) : "—"} />
        <Card label="rpx threads" value={system.process.threads ?? "—"} sub={system.process.fds != null ? `${system.process.fds} open files` : undefined} />
        <Card label="Relay mode" value={status?.relay_mode ?? "—"} />
      </Cards>
    </>
  );
}
