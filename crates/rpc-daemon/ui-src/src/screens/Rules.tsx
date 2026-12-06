import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { api, colorFor, compact, errorText, go, useHashParams, useLiveResource, type Diagnostic, type Rule } from "../api";
import { Donut, Meter } from "../charts";
import { useConnections } from "../live";
import { Card, Cards, Err, Head, Pill, Search, Section, Segmented } from "../ui";
import { Icon } from "../icons";

type Step = { rule: number; line: number; kind: string; matched: boolean; selected: boolean };
type Explanation = { action: string; selected_rule: number | null; steps: Step[] };

const describe = (r: Rule) => (r.type === "MATCH" ? "everything else" : r.payload);

function Tester({ rules, initial }: { rules: Rule[]; initial: URLSearchParams }) {
  const [form, setForm] = useState({
    domain: initial.get("domain") ?? "", ip: initial.get("ip") ?? "", port: initial.get("port") ?? "443",
    network: "tcp", device: "",
  });
  const [result, setResult] = useState<Explanation | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [showSkipped, setShowSkipped] = useState(false);
  const run = (event?: FormEvent) => {
    event?.preventDefault();
    const body: Record<string, unknown> = { network: form.network };
    if (form.domain.trim()) body.domain = form.domain.trim().toLowerCase();
    if (form.ip.trim()) body.ip = form.ip.trim();
    if (form.port) body.port = Number(form.port);
    if (form.device.trim()) body.device = form.device.trim();
    setError(null);
    api<Explanation>("POST", "/rules/explain", body).then(setResult, (e) => { setResult(null); setError(errorText(e)); });
  };
  const ran = useRef(false);
  useEffect(() => {
    if (!ran.current && (initial.get("domain") || initial.get("ip"))) { ran.current = true; run(); }
  });
  const set = (key: keyof typeof form) => (e: { target: { value: string } }) => setForm({ ...form, [key]: e.target.value });
  const policy = result?.steps[0]?.kind === "DEVICE-POLICY";
  const skipped = result && !policy ? result.steps.filter((s) => !s.selected) : [];
  const chosen = result?.selected_rule != null ? rules[result.selected_rule] : undefined;
  return (
    <Section title="Where would it go?" hint="Type a site and see which rule catches it, step by step.">
      <form className="tester" onSubmit={run}>
        <label className="grow"><span>Domain</span><input placeholder="youtube.com" value={form.domain} onChange={set("domain")} /></label>
        <label><span>IP (optional)</span><input placeholder="203.0.113.8" value={form.ip} onChange={set("ip")} /></label>
        <label className="narrow"><span>Port</span><input inputMode="numeric" value={form.port} onChange={set("port")} /></label>
        <label className="narrow"><span>Protocol</span><select value={form.network} onChange={set("network")}><option value="tcp">TCP</option><option value="udp">UDP</option></select></label>
        <label><span>Device (optional)</span><input placeholder="name or MAC" value={form.device} onChange={set("device")} /></label>
        <button className="primary" type="submit"><Icon name="arrow" size={15} />Test</button>
      </form>
      <Err text={error} />
      {result && (
        <div className="verdict">
          <div className="trace">
            <div className="hop start"><small>Request</small><b>{form.domain || form.ip || "any"}{form.port && `:${form.port}`}</b></div>
            {policy ? (
              <div className="hop hit"><small>Device policy</small><b>{form.device}</b><span className="muted">A per-device override decides before any rule.</span></div>
            ) : (
              <>
                {skipped.length > 0 && (
                  <button className="hop skipped" onClick={() => setShowSkipped(!showSkipped)}>
                    <small>{skipped.length} rule{skipped.length === 1 ? "" : "s"} did not match</small>
                    <span className="muted">{showSkipped ? "hide" : "show"}</span>
                  </button>
                )}
                {showSkipped && skipped.map((s) => (
                  <div key={s.rule} className="hop miss"><small>line {s.line}</small><span>{s.kind} {rules[s.rule]?.payload}</span></div>
                ))}
                {chosen ? (
                  <div className="hop hit"><small>Matched · line {chosen.line}</small><b>{chosen.type} {describe(chosen)}</b>
                    <button className="ghost small" onClick={() => go("rules", { line: String(chosen.line) })}>Find in list</button></div>
                ) : <div className="hop hit"><small>No rule matched</small><b>Default action</b></div>}
              </>
            )}
            <div className="hop end" style={{ borderColor: colorFor(result.action) }}>
              <small>Goes to</small><b style={{ color: colorFor(result.action) }}>{result.action}</b>
            </div>
          </div>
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
      <Head title="Rules" hint="Rules are checked top to bottom; the first one that matches decides where a connection goes." />
      <Err text={rules.error || diagnostics.error} />
      <Cards>
        <Card label="Rules" value={all.length || "—"} sub={`${actions.length} different exits`} />
        <Card label="Matches" value={compact(totalHits)} sub="since rules were loaded" />
        <Card label="Unused" value={all.filter((r) => !r.hits).length} sub="never matched yet" onClick={() => setFilter("unused")} />
        <Card label="Warnings" value={diagnostics.data?.diagnostics.length ?? "—"} tone={diagnostics.data?.diagnostics.length ? "warn" : undefined}
          sub="shadowed or unreachable" onClick={() => setFilter("issues")} />
      </Cards>
      <div className="grid-2">
        <Tester rules={all} initial={params} />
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
