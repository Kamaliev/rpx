import { useState } from "react";
import { api, errorText, useRequest, useLiveResource } from "../api";
import { Badge, Err, Field, Head, Table } from "../ui";

function Create({ onCreated }: { onCreated: (token: string) => void }) {
  const [name, setName] = useState("");
  const [related, setRelated] = useState("");
  const [error, setError] = useState<string | null>(null);
  return (
    <div className="panel">
      <div className="form">
        <Field label="Name">
          <input placeholder="e.g. YouTube" aria-label="name" value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label="Related sites (comma separated)" grow>
          <input placeholder="youtube.com, googlevideo.com" aria-label="related" value={related} onChange={(e) => setRelated(e.target.value)} />
        </Field>
        <button
          className="primary" disabled={!name}
          onClick={() =>
            api("POST", "/discovery", {
              name,
              related: related.split(",").map((s) => s.trim()).filter(Boolean),
            }).then(
              (d) => { setError(null); setName(""); setRelated(""); onCreated(d.agent_token); },
              (e) => setError(errorText(e)),
            )}
        >Create</button>
      </div>
      <Err text={error} />
    </div>
  );
}

function Detail({ id, reload }: { id: number; reload: () => void }) {
  const d = useRequest(() => api("GET", `/discovery/${id}`));
  const sessions = useRequest(() => api("GET", "/learning/sessions"));
  const [session, setSession] = useState("");
  const [note, setNote] = useState("");
  const refresh = () => { d.reload(); reload(); };
  const add = (path: string, body?: unknown) =>
    api("POST", `/discovery/${id}/${path}`, body).then(
      (r) => { setNote(r?.added !== undefined ? `added ${r.added}` : "done"); refresh(); },
      (e) => setNote(errorText(e)),
    );
  return (
    <>
      <h3>Candidates · #{id} {d.data?.name}</h3>
      <div className="panel form">
        <button onClick={() => add("provider")}>Find via rules and knowledge base</button>
        <Field label="Or add from a learning session">
          <select aria-label="learning session" value={session} onChange={(e) => setSession(e.target.value)}>
            <option value="">choose session…</option>
            {(sessions.data?.sessions ?? []).map((s: any) => (
              <option key={s.id} value={s.id}>#{s.id} {s.device} {s.service}</option>
            ))}
          </select>
        </Field>
        <button disabled={!session} onClick={() => add("passive", { session: Number(session) })}>Add</button>
        <span className="muted">{note}</span>
      </div>
      <Err text={d.error} />
      {d.data && (
        <>
          <p />
          <Table
            empty="No candidates yet. Use one of the sources above."
            head={["Domain", "Sources", "Confidence"]}
            rows={d.data.domains.map((x: any) => [
              x.domain,
              x.sources.map((s: string) => <Badge key={s} tone="info">{s}</Badge>),
              <Badge tone={x.confidence >= 0.7 ? "good" : x.confidence >= 0.4 ? "warn" : ""}>{x.confidence}</Badge>,
            ])}
          />
        </>
      )}
    </>
  );
}

export default function Discovery() {
  const list = useLiveResource("/discovery", 5000);
  const [open, setOpen] = useState<number | null>(null);
  const [token, setToken] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  return (
    <>
      <Head title="Discovery" hint="Collect the domains a service really uses from several sources." />
      <Create onCreated={(t) => { setToken(t); list.reload(); }} />
      {token && (
        <div className="panel">
          <div className="row">
            <span>Agent token (shown once):</span>
            <code>{token}</code>
            <button onClick={() => navigator.clipboard?.writeText(token)}>Copy</button>
            <button onClick={() => setToken(null)}>Dismiss</button>
          </div>
        </div>
      )}
      <Err text={list.error || error} />
      <h3>Discoveries</h3>
      <Table
        empty="No discoveries yet. Create one above."
        head={["#", "Name", "Related", "Candidates", "Dropped", ""]}
        rows={(list.data?.discoveries ?? []).map((d: any) => [
          d.id, d.name, d.related.join(", ") || "—", d.candidates, d.dropped,
          <div className="row">
            <button onClick={() => setOpen(open === d.id ? null : d.id)}>{open === d.id ? "Hide" : "Open"}</button>
            <button
              className="danger"
              onClick={() =>
                api("DELETE", `/discovery/${d.id}`).then(
                  () => { if (open === d.id) setOpen(null); list.reload(); },
                  (e) => setError(errorText(e)),
                )}
            >Delete</button>
          </div>,
        ])}
      />
      {open !== null && <Detail key={open} id={open} reload={list.reload} />}
    </>
  );
}
