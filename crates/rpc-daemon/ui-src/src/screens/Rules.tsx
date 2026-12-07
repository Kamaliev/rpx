import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { api, colorFor, compact, errorText, go, useHashParams, useLiveResource, type Diagnostic, type Rule } from "../api";
import { Donut, Meter } from "../charts";
import { useConnections } from "../live";
import { Card, Cards, Err, Head, Pill, Search, Section, Segmented } from "../ui";
import { Icon } from "../icons";
import PolicyEditor from "./PolicyEditor";

type Status = "matched" | "missed" | "missing_data" | "skipped";
type Condition = { kind: string; payload: string; status: Status; children: Condition[] };
type Step = { rule: number; line: number; kind: string; payload: string; status: Status; selected: boolean; bypassed: boolean; conditions: Condition[] };
type Explanation = {
  action: string;
  policy_id?: string | null;
  priority?: number | null;
  guard_status?: string | null;
  kernel_execution?: string;
  decision?: string;
  egress?: { node: string; endpoint: string; expected_public_ips: string[]; observed_public_ip: string | null; verification_expires_in_seconds: number | null } | null;
  constraints?: { direct: boolean; fallback: boolean; adaptive: boolean; learning_override: boolean } | null;
  source: "rule" | "default" | "device_policy" | "temporary_override" | "strict" | "graph_inherited";
  chain: string[] | null;
  chain_error: string | null;
  steps: Step[];
};

const describe = (r: Rule) => (r.type === "MATCH" ? "everything else" : r.payload);
const statusLabel: Record<Status, string> = {
  matched: "Matched", missed: "Did not match", missing_data: "Missing input", skipped: "Not evaluated",
};

function Conditions({ items }: { items: Condition[] }) {
  return (
    <ul className="condition-tree">
      {items.map((item, index) => (
        <li key={index}>
          <div className="condition-line">
            <code>{item.kind}{!["AND", "OR", "NOT"].includes(item.kind) && " " + item.payload}</code>
            <span className={item.status === "missing_data" ? "warn-text" : "muted"}>{statusLabel[item.status]}</span>
          </div>
          {item.children.length > 0 && <Conditions items={item.children} />}
        </li>
      ))}
    </ul>
  );
}

function TraceRule({ step }: { step: Step }) {
  return (
    <details className={step.selected ? "trace-rule hit" : "trace-rule"}>
      <summary>
        <span>Line {step.line} · {step.kind} {step.kind === "MATCH" ? "everything else" : step.payload}</span>
        <small>{step.bypassed ? "Matched · continued by PASS" : statusLabel[step.status]}</small>
      </summary>
      {step.conditions.length > 0 && <Conditions items={step.conditions} />}
      {step.status === "missing_data" && <p className="muted">Supply the corresponding domain, IP, port, or device to evaluate this rule.</p>}
      <button className="ghost small" onClick={() => go("rules", { line: String(step.line) })}>Find in list</button>
    </details>
  );
}

function Tester({ initial }: { initial: URLSearchParams }) {
  const [form, setForm] = useState({
    domain: initial.get("domain") ?? "", ip: initial.get("ip") ?? "", port: initial.get("port") ?? "443",
    network: "tcp", device: "", source_ip: "", source_port: "", process_name: "", interface: "", service: "", utc_minute: "",
  });
  const [result, setResult] = useState<Explanation | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const run = (event?: FormEvent) => {
    event?.preventDefault();
    const body: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(form)) {
      if (value.trim()) body[key] = ["port", "source_port", "utc_minute"].includes(key) ? Number(value) : value.trim();
    }
    setError(null);
    setResult(null);
    setPending(true);
    api<Explanation>("POST", "/rules/explain", body).then(setResult, (e) => setError(errorText(e)))
      .finally(() => setPending(false));
  };
  const ran = useRef(false);
  useEffect(() => {
    if (!ran.current && (initial.get("domain") || initial.get("ip"))) { ran.current = true; run(); }
  });
  const set = (key: keyof typeof form) => (e: { target: { value: string } }) =>
    setForm({ ...form, [key]: e.target.value });
  const chosen = result?.source === "rule" ? result.steps.find((step) => step.selected) : undefined;
  const earlier = result?.steps.filter((step) => !step.selected) ?? [];
  const reasons = {
    rule: "First matching rule", default: "No rule matched. Default action.",
    device_policy: "Device policy", temporary_override: "Temporary device override",
    strict: "Mandatory strict policy — no alternate egress", graph_inherited: "Graph recommendation",
  };
  return (
    <Section title="Where would it go?" hint="Test a route using the details you enter and the current group selections.">
      <form className="tester" onSubmit={run}>
        <label className="grow"><span>Domain</span><input placeholder="example.com" value={form.domain} onChange={set("domain")} /></label>
        <label><span>Destination IP</span><input placeholder="203.0.113.8" value={form.ip} onChange={set("ip")} /></label>
        <label className="narrow"><span>Destination port</span><input type="number" min="0" max="65535" value={form.port} onChange={set("port")} /></label>
        <label className="narrow"><span>Protocol</span><select value={form.network} onChange={set("network")}><option value="tcp">TCP</option><option value="udp">UDP</option><option value="dns">DNS</option><option value="">Unspecified</option></select></label>
        <details className="tester-source">
          <summary>Source details</summary>
          <div className="tester">
            <label><span>Source IP</span><input placeholder="192.0.2.3" value={form.source_ip} onChange={set("source_ip")} /></label>
            <label className="narrow"><span>Source port</span><input type="number" min="0" max="65535" value={form.source_port} onChange={set("source_port")} /></label>
            <label><span>Device</span><input placeholder="Device ID or MAC" value={form.device} onChange={set("device")} /></label>
            <label><span>Process name (simulation)</span><input value={form.process_name} onChange={set("process_name")} /></label>
            <label><span>Interface</span><input value={form.interface} onChange={set("interface")} /></label>
            <label><span>Service</span><input value={form.service} onChange={set("service")} /></label>
            <label><span>UTC minute (0–1439; blank = now)</span><input type="number" min="0" max="1439" value={form.utc_minute} onChange={set("utc_minute")} /></label>
          </div>
        </details>
        <button className="primary" type="submit" disabled={pending}><Icon name="arrow" size={15} />{pending ? "Testing…" : "Test route"}</button>
      </form>
      <Err text={error} />
      {result && (
        <div className="trace-result" aria-live="polite">
          <div className="hop end" style={{ borderColor: colorFor(result.action) }}>
            <small>{reasons[result.source]}</small>
            <b>{result.chain?.join(" → ") ?? result.action}</b>
            <Err text={result.chain_error} />
            {result.policy_id && <small>Policy {result.policy_id} · Priority {result.priority}</small>}
            {result.guard_status && <strong className={result.guard_status === "ACTIVE" ? "" : "warn-text"}>{result.guard_status}</strong>}
            {result.decision && <strong>{result.decision}</strong>}
            {result.egress && <small>Node {result.egress.node} · Endpoint {result.egress.endpoint} · Expected {result.egress.expected_public_ips.join(", ")} · Observed {result.egress.observed_public_ip ?? "Unknown"} · TTL {result.egress.verification_expires_in_seconds ?? 0}s</small>}
            {result.constraints && <p>DIRECT, fallback, adaptive node changes and learning overrides are prohibited.</p>}
            {result.kernel_execution && <small>{result.kernel_execution}</small>}
          </div>
          {chosen && <TraceRule step={chosen} />}
          {earlier.length > 0 && (
            <details className="trace-earlier">
              <summary>{earlier.length} earlier {earlier.length === 1 ? "rule" : "rules"} checked</summary>
              {earlier.map((step) => <TraceRule key={step.rule} step={step} />)}
            </details>
          )}
        </div>
      )}
    </Section>
  );
}

type Filter = "all" | "hit" | "unused" | "issues";

export default function Rules() {
  const params = useHashParams();
  const rules = useLiveResource<{ rules: Rule[]; policy_hits: number }>("/rules", 5000);
  const diagnostics = useLiveResource<{ diagnostics: Diagnostic[] }>("/rules/diagnostics", 30000);
  const { list } = useConnections(4000);
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<Filter>("all");
  const [action, setAction] = useState<string | null>(null);
  const focus = Number(params.get("line") ?? NaN);

  const all = rules.data?.rules ?? [];
  const issues = useMemo(() => {
    const byLine = new Map<number, Diagnostic[]>();
    for (const d of diagnostics.data?.diagnostics ?? []) byLine.set(d.line, [...(byLine.get(d.line) ?? []), d]);
    return byLine;
  }, [diagnostics.data]);
  const live = useMemo(() => {
    const counts = new Map<number, number>();
    for (const c of list ?? []) if (c.ruleLine != null) counts.set(c.ruleLine, (counts.get(c.ruleLine) ?? 0) + 1);
    return counts;
  }, [list]);
  const actions = useMemo(() => {
    const counts = new Map<string, { rules: number; hits: number }>();
    for (const r of all) {
      const e = counts.get(r.proxy) ?? { rules: 0, hits: 0 };
      e.rules += 1; e.hits += r.hits;
      counts.set(r.proxy, e);
    }
    return [...counts.entries()].sort((a, b) => b[1].hits - a[1].hits || b[1].rules - a[1].rules);
  }, [all]);
  const totalHits = all.reduce((s, r) => s + r.hits, 0) + (rules.data?.policy_hits ?? 0);
  const maxHits = Math.max(1, ...all.map((r) => r.hits));
  const shown = all.filter((r) => {
    if (action && r.proxy !== action) return false;
    if (filter === "hit" && !r.hits) return false;
    if (filter === "unused" && r.hits) return false;
    if (filter === "issues" && !issues.has(r.line)) return false;
    const q = query.trim().toLowerCase();
    return !q || `${r.type} ${r.payload} ${r.proxy} ${r.line}`.toLowerCase().includes(q);
  });

  useEffect(() => {
    if (!Number.isNaN(focus)) document.getElementById("rule-" + focus)?.scrollIntoView({ block: "center", behavior: "smooth" });
  }, [focus, rules.data != null]);

  return (
    <>
      <Head title="Rules" hint="Mandatory egress constraints precede device overrides and learning. Otherwise, policy priority and first-match order decide." />
      <PolicyEditor />
      <Err text={rules.error || diagnostics.error} />
      <Cards>
        <Card label="Rules" value={all.length || "—"} sub={`${actions.length} different exits`} />
        <Card label="Matches" value={compact(totalHits)} sub="since rules were loaded" />
        <Card label="Unused" value={all.filter((r) => !r.hits).length} sub="never matched yet" onClick={() => setFilter("unused")} />
        <Card label="Warnings" value={diagnostics.data?.diagnostics.length ?? "—"} tone={diagnostics.data?.diagnostics.length ? "warn" : undefined}
          sub="shadowed or unreachable" onClick={() => setFilter("issues")} />
      </Cards>
      <div className="grid-2">
        <Tester initial={params} />
        <Section title="Where rules send traffic" hint="Matches per exit. Click to filter the list.">
          {totalHits ? (
            <Donut items={actions.map(([label, e]) => ({ label, value: e.hits }))} center={compact(totalHits)} sub="matches"
              format={(v) => compact(v) + " matches"} onSelect={(label) => setAction(action === label ? null : label)} />
          ) : <p className="muted empty-line">No matches yet — routed connections will be counted here.</p>}
        </Section>
      </div>
      <Section title="Rule list" hint={`${shown.length} of ${all.length} rules`} actions={
        <>
          {action && <Pill color={colorFor(action)} onClick={() => setAction(null)} title="Clear">{action} ✕</Pill>}
          <Segmented label="Show" value={filter} onChange={setFilter}
            options={[["all", "All"], ["hit", "Used"], ["unused", "Unused"], ["issues", "Warnings"]]} />
        </>
      }>
        <div className="toolbar"><Search value={query} onChange={setQuery} placeholder="Search type, domain, IP, exit…" /></div>
        <ol className="rules">
          {shown.length === 0 && <li className="empty">No rules match.</li>}
          {shown.map((r) => {
            const warn = issues.get(r.line);
            const now = live.get(r.line);
            return (
              <li key={r.id} id={"rule-" + r.line} className={(r.line === focus ? "focus " : "") + (warn ? "warn" : "")}>
                <span className="num">{r.id + 1}</span>
                <div className="what">
                  <span className="type">{r.type}</span>
                  <b>{describe(r)}</b>
                  {warn?.map((d) => <small key={d.message} className="warn-text"><Icon name="alert" size={12} />{d.message}</small>)}
                </div>
                <Pill color={colorFor(r.proxy)} onClick={() => setAction(r.proxy)}>{r.proxy}</Pill>
                <div className="hits">
                  <Meter value={r.hits} max={maxHits} tone={colorFor(r.proxy)} />
                  <small>{r.hits ? compact(r.hits) + " hits" : "unused"}{now ? <a href={`#connections?q=${encodeURIComponent(r.type === "MATCH" ? "MATCH" : r.payload)}`}> · {now} live</a> : null}</small>
                </div>
                <span className="muted line">L{r.line}</span>
              </li>
            );
          })}
        </ol>
      </Section>
    </>
  );
}
