import { useState, type FormEvent } from "react";
import { api, errorText, rate, raw, useRequest, useLiveResource } from "../api";
import { useConnections } from "../live";
import { Err, Field, Head, Table } from "../ui";

type Subscription =
  | { configured: false }
  | { configured: true; group: string; interval_seconds: number; nodes: number; error: string | null; last_success: number | null; removable: boolean };
type Server = { name: string; type: string; address: string };
type Servers = { group: string; servers: Server[] };
type Proxy = { name: string; type: string; all: string[]; now: string };

const GROUP_TYPES = ["Selector", "URLTest", "Fallback"];
const GROUP_KIND: Record<string, string> = { Selector: "manual choice", URLTest: "fastest", Fallback: "first alive" };

function nodes(count: number) { return count + (count === 1 ? " node" : " nodes"); }

function intervalText(seconds: number) {
  for (const [scale, suffix] of [[86400, "d"], [3600, "h"], [60, "m"]] as const) {
    if (seconds % scale === 0) return seconds / scale + suffix;
  }
  return seconds + "s";
}

/** Submits a form, tracking pending state and showing the error in place. */
function useAction() {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function run(action: () => Promise<unknown>) {
    setPending(true);
    setError(null);
    try { await action(); return true; }
    catch (e) { setError(errorText(e)); return false; }
    finally { setPending(false); }
  }
  return { pending, error, run };
}

function SubscriptionForm({ current, onDone }: { current: Extract<Subscription, { configured: true }> | null; onDone: (note: string) => void }) {
  const { pending, error, run } = useAction();
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    const url = String(fields.get("url") || "").trim();
    run(async () => {
      const result = await api<Subscription>("PUT", "/subscription", {
        group: fields.get("group"), interval: fields.get("interval"), ...(url ? { url } : {}),
      });
      onDone(result.configured && url ? "Imported " + nodes(result.nodes) : "Refresh interval saved");
    });
  }
  return <form className="source-form subscription-form" onSubmit={submit}>
    <Field label="Group name"><input name="group" aria-label="Subscription group" defaultValue={current?.group || "home"} readOnly={!!current} required pattern="[A-Za-z0-9_\-]+" /></Field>
    <Field label={current ? "Replacement URL (optional)" : "Subscription URL"} grow>
      <input aria-label="Subscription URL" name="url" type="password" autoComplete="off" placeholder={current ? "Keep saved URL" : "https://…"} required={!current} />
    </Field>
    <Field label="Refresh interval"><input name="interval" aria-label="Subscription interval" defaultValue={current ? intervalText(current.interval_seconds) : "30m"} required placeholder="30m or 6h" /></Field>
    <button className="primary" disabled={pending}>{pending ? "Importing…" : current ? "Save" : "Add subscription"}</button>
    <Err text={error} />
  </form>;
}

function LinkForm({ onDone }: { onDone: (note: string) => void }) {
  const { pending, error, run } = useAction();
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const fields = new FormData(form);
    run(async () => {
      const server = await api<Server>("POST", "/servers", { link: fields.get("link"), name: fields.get("name") });
      form.reset();
      onDone("Added " + server.name);
    });
  }
  return <form className="source-form link-form" onSubmit={submit}>
    <Field label="Server link" grow><input aria-label="Server link" name="link" type="password" autoComplete="off" required placeholder="vless://… or socks5://…" /></Field>
    <Field label="Name (optional)"><input aria-label="Server name" name="name" maxLength={40} placeholder="Taken from the link" /></Field>
    <button className="primary" disabled={pending}>{pending ? "Checking…" : "Add server"}</button>
    <Err text={error} />
  </form>;
}

function Sources({ onChange }: { onChange: () => void }) {
  const subscription = useLiveResource<Subscription>("/subscription", 5000);
  const servers = useRequest(() => api<Servers>("GET", "/servers"));
  const [adding, setAdding] = useState<"link" | "subscription" | null>(null);
  const [editing, setEditing] = useState(false);
  const [notice, setNotice] = useState("");
  const remove = useAction();
  const sub = subscription.data?.configured ? subscription.data : null;
  const manual = servers.data?.servers ?? [];

  const done = (note: string) => {
    setNotice(note);
    setAdding(null);
    setEditing(false);
    subscription.reload();
    servers.reload();
    onChange();
  };
  const removeSource = (what: string, path: string) => {
    if (!confirm(`Remove ${what}? Rules that use it will stop matching a server.`)) return;
    remove.run(() => api("DELETE", path)).then(ok => ok && done("Removed " + what));
  };

  const rows = [
    ...(sub ? [[
      <b>{sub.group}</b>,
      "Subscription",
      <div>
        <span>{nodes(sub.nodes)} · every {intervalText(sub.interval_seconds)}</span>
        <div className="muted">{sub.last_success == null
          ? "Waiting for first successful refresh"
          : `Last successful refresh ${new Date(sub.last_success * 1000).toLocaleString()}`}</div>
      </div>,
      <div className="row">
        <button onClick={() => { setEditing(!editing); setAdding(null); }}>{editing ? "Cancel" : "Edit"}</button>
        {sub.removable && <button className="danger" disabled={remove.pending} onClick={() => removeSource("subscription " + sub.group, "/subscription")}>Remove</button>}
      </div>,
    ]] : []),
    ...manual.map(server => [
      <b>{server.name}</b>,
      server.type,
      <code>{server.address}</code>,
      <button className="danger" disabled={remove.pending} onClick={() => removeSource(server.name, "/servers/" + encodeURIComponent(server.name))}>Remove</button>,
    ]),
  ];

  return <section className="server-section" aria-labelledby="sources-title">
    <header className="server-heading">
      <h2 id="sources-title">Server sources</h2>
      <div className="row">
        <button className="primary" aria-expanded={adding === "link"} onClick={() => { setAdding(adding === "link" ? null : "link"); setEditing(false); }}>{adding === "link" ? "Cancel" : "Add server"}</button>
        {!sub && <button aria-expanded={adding === "subscription"} onClick={() => { setAdding(adding === "subscription" ? null : "subscription"); setEditing(false); }}>{adding === "subscription" ? "Cancel subscription" : "Add subscription"}</button>}
      </div>
    </header>
    <Err text={subscription.error || servers.error || remove.error} />
    {adding === "link" && <LinkForm onDone={done} />}
    {adding === "subscription" && !sub && <SubscriptionForm current={null} onDone={done} />}
    {editing && sub && <SubscriptionForm key={sub.group + sub.interval_seconds} current={sub} onDone={done} />}
    {sub?.error && <p className="error">Subscription {sub.group}: last refresh failed · {sub.error}</p>}
    <Table head={["Name", "Type", "Endpoint or schedule", "Actions"]} rows={rows}
      empty={subscription.error || servers.error ? "Sources unavailable." : !subscription.data || !servers.data ? "Loading sources…" : "No server sources configured."} />
    {manual.length > 0 && <p className="muted">Single servers form the <code>{servers.data?.group}</code> group. Use it in rules, for example <code>MATCH,{servers.data?.group}</code>.</p>}
    {notice && <p role="status" className="muted">{notice}</p>}
  </section>;
}

type Latency = Record<string, number | "testing" | "failed">;

function latencyTone(v: number | "testing" | "failed" | undefined): "good" | "warn" | "bad" | "" {
  if (v === undefined || v === "testing") return "";
  if (v === "failed") return "bad";
  return v < 300 ? "good" : v < 800 ? "warn" : "bad";
}

function Delay({ value }: { value: number | "testing" | "failed" | undefined }) {
  if (value === undefined) return <>—</>;
  return <span className={"delay " + latencyTone(value)}>{value === "testing" ? "Testing…" : value === "failed" ? "Failed" : value + " ms"}</span>;
}

function useLatency() {
  const [latency, setLatency] = useState<Latency>({});
  const test = (names: string[]) => {
    setLatency((l) => ({ ...l, ...Object.fromEntries(names.map((n) => [n, "testing" as const])) }));
    for (const name of names) {
      raw("GET", "/proxies/" + encodeURIComponent(name) + "/delay").then(
        (r) => setLatency((l) => ({ ...l, [name]: r.delay })),
        () => setLatency((l) => ({ ...l, [name]: "failed" })),
      );
    }
  };
  return { latency, test };
}

function Groups() {
  const list = useLiveResource<{ proxies: Record<string, Proxy> }>("/proxies", 5000);
  const { list: connections } = useConnections(3000);
  const [error, setError] = useState<string | null>(null);
  const [showNodes, setShowNodes] = useState(false);
  const { latency, test } = useLatency();
  const all = Object.values(list.data?.proxies ?? {});
  const groups = all.filter(p => GROUP_TYPES.includes(p.type) && p.name !== "GLOBAL").sort((a, b) => a.name.localeCompare(b.name));
  const single = all.filter(p => p.type === "Vless" || p.type === "Socks5").sort((a, b) => a.name.localeCompare(b.name));
  const load = new Map<string, { n: number; rate: number }>();
  for (const c of connections ?? []) {
    const node = c.chains[0];
    if (!node) continue;
    const e = load.get(node) ?? { n: 0, rate: 0 };
    e.n += 1; e.rate += c.upRate + c.downRate;
    load.set(node, e);
  }
  return <section className="server-section" aria-labelledby="groups-title">
    <header className="server-heading">
      <h2 id="groups-title">Proxy groups</h2>
      {single.length > 0 && <button disabled={single.some(n => latency[n.name] === "testing")} onClick={() => test(single.map(n => n.name))}>Test all nodes</button>}
    </header>
    <Err text={list.error || error} />
    {!groups.length && <p className="server-empty">{list.error ? "Groups unavailable." : list.data ? "No proxy groups configured." : "Loading groups…"}</p>}
    {groups.map(group => {
      const manual = group.type === "Selector";
      return <section className="proxy-group" key={group.name}>
        <header className="proxy-heading">
          <div><h3>{group.name}</h3><span>{GROUP_KIND[group.type]} · {nodes(group.all.length)}</span></div>
          <button disabled={!group.all.length || group.all.some(name => latency[name] === "testing")} onClick={() => test(group.all)}>Test group</button>
        </header>
        <div className="proxy-columns" aria-hidden="true"><span>Node</span><span>Connections</span><span>Traffic</span><span>Latency</span></div>
        {group.all.map(member => {
          const used = load.get(member);
          const current = group.now === member;
          return <div key={member} className="proxy-row">
            <div className="proxy-name">{manual ? <label>
              <input type="radio" name={"group-" + group.name} checked={current}
                onChange={() => { setError(null); api("PUT", "/proxies/" + encodeURIComponent(group.name) + "/selection", { name: member })
                  .then(list.reload, e => setError(errorText(e))); }} />
              <b>{member}</b>
            </label> : <><b>{member}</b>{current && <small>Selected</small>}</>}</div>
            <span><small>Connections</small>{used?.n ?? 0}</span>
            <span><small>Traffic</small>{rate(used?.rate ?? 0)}</span>
            <span><small>Latency</small><Delay value={latency[member]} /></span>
          </div>;
        })}
      </section>;
    })}
    {single.length > 0 && <div className="node-inventory">
      <button aria-expanded={showNodes} onClick={() => setShowNodes(!showNodes)}>{showNodes ? "Hide" : "View"} all nodes ({single.length})</button>
      {showNodes && <Table head={["Node", "Type", "Connections", "Latency", "Actions"]} rows={single.map(node => [
        node.name, node.type, load.get(node.name)?.n ?? 0, <Delay value={latency[node.name]} />,
        <button disabled={latency[node.name] === "testing"} onClick={() => test([node.name])}>Test</button>,
      ])} />}
    </div>}
  </section>;
}

export default function ServersScreen() {
  const [version, setVersion] = useState(0);
  return <div className="servers-sheet">
    <Head title="Servers" />
    <Sources onChange={() => setVersion(v => v + 1)} />
    <Groups key={version} />
  </div>;
}
