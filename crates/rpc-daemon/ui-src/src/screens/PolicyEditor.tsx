import { useEffect, useRef, useState } from "react";
import { api, errorText, useLiveResource } from "../api";
import { Err, Section } from "../ui";

type Match = { [key: string]: string | number | Match | Match[] };
type Action = { type: string; target?: string };
type Policy = { id: string; name?: string; enabled?: boolean; priority?: number; match: Match; action: Action };
type Document = { version: number; default: Action; rules: Policy[]; egress_policies?: unknown[] };
type Preview = { valid: boolean; rules: number; diagnostics: { line: number; message: string }[]; applied: boolean; document?: Document };
type Egress = { node: string; endpoint: string; expected_public_ips: string[]; status: string; ipv6: string; observed_public_ip: string | null; verification_age_seconds: number | null; verification_expires_in_seconds: number | null };
type SelectorMetrics = { groups: { name: string; members: { name: string; rtt_ms: number; throughput_bps: number; success_rate: number; active_connections: number; available: boolean; age_seconds: number | null }[] }[] };
type PolicyMetrics = { active_rules: number; mandatory_rules: number; predicate_compile_microseconds: number; flow_decisions: number; strict_policy_blocks: number; guard_authorization_blocks: number; ip_mismatch_events: number; verification_failures: number; reload_failures: number };
const predicates = ["match", "domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr", "ip_cidr6", "src_ip_cidr",
  "dst_port", "src_port", "network", "device", "device_group", "interface", "geoip", "geosite", "asn", "rule_set", "service", "time_range"];

function MatchEditor({ value, change, depth = 0 }: { value: Match; change: (value: Match) => void; depth?: number }) {
  const [kind, condition] = Object.entries(value)[0] ?? ["domain_suffix", ""];
  const logical = ["all", "any", "not", "no_resolve"].includes(kind);
  const unary = kind === "not" || kind === "no_resolve";
  const children = unary ? [condition as Match] : Array.isArray(condition) ? condition : [];
  return <div className="policy-match">
    <select aria-label="Condition type" value={kind} onChange={(event) => {
      const next = event.target.value;
      change({ [next]: ["not", "no_resolve"].includes(next) ? { domain_suffix: "" } : ["all", "any"].includes(next) ? [{ domain_suffix: "" }] : "" });
    }}>
      <optgroup label="Conditions">{predicates.map((name) => <option key={name}>{name}</option>)}</optgroup>
      {depth < 12 && <optgroup label="Logic"><option value="all">AND</option><option value="any">OR</option><option value="not">NOT</option><option value="no_resolve">No resolve</option></optgroup>}
    </select>
    {!logical && <input aria-label="Condition value" value={String(condition ?? "")} onChange={(event) => change({ [kind]: event.target.value })} />}
    {logical && <div className="policy-children">{children.map((child, index) => <div key={index}>
      <MatchEditor value={child} depth={depth + 1} change={(next) => {
        const updated = children.map((item, n) => n === index ? next : item);
        change({ [kind]: unary ? updated[0] : updated });
      }} />
      {!unary && children.length > 1 && <button className="ghost small" onClick={() => change({ [kind]: children.filter((_, n) => n !== index) })}>Remove condition</button>}
    </div>)}
      {!unary && children.length < 64 && <button className="ghost small" onClick={() => change({ [kind]: [...children, { domain_suffix: "" }] })}>Add condition</button>}
    </div>}
  </div>;
}

export default function PolicyEditor() {
  const [document, setDocument] = useState<Document | null>(null);
  const [text, setText] = useState("");
  const [baseline, setBaseline] = useState("");
  const [configured, setConfigured] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [busy, setBusy] = useState(false);
  const file = useRef<HTMLInputElement>(null);
  const drag = useRef<number | null>(null);
  const clashImport = useRef(false);
  const egress = useLiveResource<{ nodes: Egress[] }>("/egress", 5000);
  const selectors = useLiveResource<SelectorMetrics>("/selectors", 5000);
  const metrics = useLiveResource<PolicyMetrics>("/policy-metrics", 5000);
  useEffect(() => {
    api<{ configured: boolean; text: string; document: Document | null }>("GET", "/policies").then((value) => {
      setConfigured(value.configured); setText(value.text); setBaseline(value.text); setDocument(value.document);
    }, (error) => setError(errorText(error)));
  }, []);
  const update = (next: Document) => {
    setDocument(next); setText(JSON.stringify(next, null, 2)); setPreview(null); setError(null);
  };
  const modify = (index: number, patch: Partial<Policy>) => {
    if (document) update({ ...document, rules: document.rules.map((rule, n) => index === n ? { ...rule, ...patch } : rule) });
  };
  const run = async (apply: boolean) => {
    setBusy(true); setError(null);
    try {
      const value = await api<Preview>(apply ? "PUT" : "POST", apply ? "/policies" : "/policies/validate", { text });
      setPreview(value);
      if (value.document) setDocument(value.document);
      if (apply) setBaseline(text);
    } catch (error) { setError(errorText(error)); setPreview(null); }
    finally { setBusy(false); }
  };
  return <>
    <Section title="Routing policies" hint="Version 2 policies: priority descending; declaration order breaks ties. Mandatory strict policies always precede learning.">
      {!configured ? <p className="muted">Configure <code>policies FILE</code> to enable persistent policy editing. Legacy Clash rules remain unchanged.</p> : <>
        {document && <div className="policy-editor">
          {document.rules.map((rule, index) => <article key={index} className="trace-rule" draggable
            onDragStart={() => { drag.current = index; }} onDragOver={(event) => event.preventDefault()} onDrop={(event) => {
              event.preventDefault();
              if (drag.current == null || drag.current === index) return;
              const rules = [...document.rules]; const [moved] = rules.splice(drag.current, 1); rules.splice(index, 0, moved);
              drag.current = null; update({ ...document, rules });
            }}>
            <div className="tester">
              <label><span>ID</span><input value={rule.id} onChange={(event) => modify(index, { id: event.target.value })} /></label>
              <label><span>Name</span><input value={rule.name ?? ""} onChange={(event) => modify(index, { name: event.target.value })} /></label>
              <label><span>Priority</span><input type="number" value={rule.priority ?? 0} onChange={(event) => modify(index, { priority: Number(event.target.value) })} /></label>
              <label><span>Enabled</span><input type="checkbox" checked={rule.enabled !== false} onChange={(event) => modify(index, { enabled: event.target.checked })} /></label>
              <button className="ghost small" onClick={() => update({ ...document, rules: document.rules.filter((_, n) => n !== index) })}>Delete</button>
            </div>
            <MatchEditor value={rule.match} change={(match) => modify(index, { match })} />
            <div className="tester">
              <label><span>Action</span><select value={rule.action.type} onChange={(event) => modify(index, { action: { type: event.target.value } })}>
                {["direct", "reject", "node", "group", "strict"].map((kind) => <option key={kind}>{kind}</option>)}
              </select></label>
              {["node", "group", "strict"].includes(rule.action.type) && <label><span>Target ID</span><input value={rule.action.target ?? ""} onChange={(event) => modify(index, { action: { ...rule.action, target: event.target.value } })} /></label>}
            </div>
          </article>)}
          <button className="ghost" onClick={() => update({ ...document, rules: [...document.rules, { id: `rule-${Date.now()}`, enabled: true, priority: 0, match: { domain_suffix: "" }, action: { type: "direct" } }] })}>Add policy</button>
        </div>}
        <details><summary>Import / export YAML or JSON</summary>
          <textarea aria-label="Policy document" rows={16} value={text} onChange={(event) => { setText(event.target.value); setDocument(null); setPreview(null); }} />
          <input ref={file} type="file" accept=".json,.yaml,.yml,.txt" hidden onChange={async (event) => {
            const selected = event.target.files?.[0]; if (!selected) return;
            if (selected.size > 16 * 1024 * 1024) { setError("Policy file exceeds 16 MiB"); return; }
            try {
              const next = await selected.text(); setPreview(null); setError(null);
              if (clashImport.current) {
                const imported = await api<{ text: string; document: Document }>("POST", "/policies/import-clash", { text: next });
                setText(imported.text); setDocument(imported.document);
              } else { setText(next); setDocument(null); }
            } catch (error) { setError(errorText(error)); }
            finally { event.target.value = ""; }
          }} />
          <button className="ghost small" onClick={() => { clashImport.current = false; file.current?.click(); }}>Import YAML / JSON</button>
          <button className="ghost small" onClick={() => { clashImport.current = true; file.current?.click(); }}>Import Clash rules</button>
          <button className="ghost small" onClick={() => {
            const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
            const link = window.document.createElement("a"); link.href = url; link.download = "rpx-policies.yaml"; link.click(); URL.revokeObjectURL(url);
          }}>Export</button>
        </details>
        {text !== baseline && <details><summary>Preview pending document changes</summary><div className="grid-2"><pre>{baseline}</pre><pre>{text}</pre></div></details>}
        <div className="toolbar">
          <button className="ghost" disabled={busy} onClick={() => run(false)}>Validate and preview</button>
          <button className="primary" disabled={busy || !preview?.valid || preview.applied || text === baseline} onClick={() => run(true)}>Apply validated policies</button>
        </div>
        {preview && <p>{preview.applied ? "Applied" : "Valid"} · {preview.rules} rules</p>}
        {preview?.diagnostics.map((diagnostic, index) => <p className="warn-text" key={index}>{diagnostic.message}</p>)}
      </>}
      <Err text={error} />
    </Section>
    <Section title="Policy metrics" hint="Bounded aggregate counters; latency sampled once per 1024 decisions. No per-domain labels or decision cache. Runtime snapshot heap and kernel forwarding coverage are not measured.">
      <Err text={metrics.error} />
      {metrics.data && <div>
        <p>Rules: {metrics.data.active_rules} · Mandatory: {metrics.data.mandatory_rules} · Predicate compilation: {metrics.data.predicate_compile_microseconds} µs · Decisions: {metrics.data.flow_decisions}</p>
        <p>Strict policy blocks: {metrics.data.strict_policy_blocks} · Guard denials: {metrics.data.guard_authorization_blocks} · IP mismatches: {metrics.data.ip_mismatch_events} · Verification failures: {metrics.data.verification_failures} · Reload failures: {metrics.data.reload_failures}</p>
      </div>}
    </Section>
    <Section title="Outbound selection" hint="Passive observations only. Throughput is measured from transferred bytes, not inferred from latency. Strict locks bypass selectors.">
      <Err text={selectors.error} />
      {selectors.data?.groups.map((group) => <details key={group.name}><summary>{group.name}</summary>
        <div className="table-scroll"><table><thead><tr><th>Node</th><th>RTT</th><th>Throughput</th><th>Success</th><th>Active</th><th>State</th></tr></thead>
          <tbody>{group.members.map((member) => <tr key={member.name}>
            <td>{member.name}</td><td>{member.age_seconds == null ? "Unknown" : `${member.rtt_ms.toFixed(1)} ms`}</td>
            <td>{member.throughput_bps > 0 ? `${(member.throughput_bps / 1024).toFixed(1)} KiB/s` : "Unknown"}</td>
            <td>{member.age_seconds == null ? "Unknown" : `${(member.success_rate * 100).toFixed(0)}%`}</td>
            <td>{member.active_connections}</td><td>{member.available ? member.age_seconds == null ? "Unmeasured" : `${member.age_seconds}s ago` : "Circuit open"}</td>
          </tr>)}</tbody></table></div>
      </details>)}
    </Section>
    <Section title="Strict egress" hint="Unknown, expired, offline or mismatched verification blocks traffic. Periodic public-IP probes are not an absolute fixed-IP guarantee.">
      <Err text={egress.error} />
      {!egress.data?.nodes.length && <p className="muted">No mandatory egress guards configured.</p>}
      {egress.data?.nodes.map((node) => <article key={node.node} className="trace-rule">
        <b>{node.node} · {node.status}</b><p>Endpoint: <code>{node.endpoint}</code> · Expected IP: {node.expected_public_ips.join(", ")} · IPv6: {node.ipv6}</p>
        <p>Observed IP: {node.observed_public_ip ?? "Unknown"} · Verification age: {node.verification_age_seconds ?? "Unknown"}s · TTL remaining: {node.verification_expires_in_seconds ?? 0}s</p>
        <p className="muted">DIRECT, fallback, adaptive changes and learning overrides are prohibited.</p>
      </article>)}
    </Section>
  </>;
}
