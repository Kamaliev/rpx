import { useState } from "react";
import { api, errorText, useLiveResource } from "../api";
import { Badge, Cards, Card, Err, Field, Head, Table } from "../ui";

type Edge = {
  id: number;
  parent: string;
  child: string;
  confidence: number;
  status: string;
  observations: number;
  sources: string[];
  manually_confirmed: boolean;
  manually_rejected: boolean;
  pinned: boolean;
};

export default function DomainGraph() {
  const stats = useLiveResource<any>("/graph/stats", 0);
  const edges = useLiveResource<{ edges: Edge[]; total: number }>("/graph/edges?limit=200", 0);
  const [parent, setParent] = useState("");
  const [child, setChild] = useState("");
  const [query, setQuery] = useState("");
  const [importData, setImportData] = useState("");
  const [error, setError] = useState<string | null>(null);

  const refresh = () => { stats.reload(); edges.reload(); };
  const mutate = (method: string, path: string, body?: unknown) =>
    api(method, path, body).then(
      () => { setError(null); refresh(); },
      (reason) => setError(errorText(reason)),
    );
  const shown = (edges.data?.edges ?? []).filter((edge) =>
    `${edge.parent} ${edge.child} ${edge.status} ${edge.sources.join(" ")}`.toLowerCase().includes(query.trim().toLowerCase()),
  );

  return (
    <>
      <Head title="Domain Graph" hint="Manage dependencies and inspect inherited routes. Automatic DNS/traffic evidence collection is not wired yet; auto mode applies only confirmed manual links." />
      <Err text={stats.error || edges.error || error} />
      <Cards>
        <Card label="Domains" value={stats.data?.nodes ?? "—"} />
        <Card label="Dependencies" value={stats.data?.edges ?? "—"} />
        <Card label="Trusted / confirmed" value={`${stats.data?.trusted_edges ?? "—"} / ${stats.data?.confirmed_edges ?? "—"}`} />
        <Card label="Inherited / conflicts" value={`${stats.data?.inherited_domains ?? "—"} / ${stats.data?.conflicts ?? "—"}`} sub={`Mode: ${stats.data?.mode ?? "unknown"}`} />
      </Cards>
      <div className="panel form">
        <Field label="Parent domain">
          <input value={parent} onChange={(event) => setParent(event.target.value)} placeholder="service.example" />
        </Field>
        <Field label="Dependent domain" grow>
          <input value={child} onChange={(event) => setChild(event.target.value)} placeholder="cdn.example.net" />
        </Field>
        <button
          className="primary"
          disabled={!parent.trim() || !child.trim()}
          onClick={() => mutate("POST", "/graph/edges", { parent: parent.trim(), child: child.trim(), confirmed: true })}
        >Add confirmed link</button>
        <button onClick={refresh}>Refresh</button>
      </div>
      <div className="panel form">
        <button onClick={() => api<any>("GET", "/graph/export").then(
          (result) => {
            const url = URL.createObjectURL(new Blob([result.data], { type: "text/plain" }));
            const link = document.createElement("a");
            link.href = url;
            link.download = "rpx-domain-graph.ddg";
            link.click();
            URL.revokeObjectURL(url);
          },
          (reason) => setError(errorText(reason)),
        )}>Export graph</button>
        <Field label="Import snapshot" grow>
          <textarea value={importData} onChange={(event) => setImportData(event.target.value)} rows={2} placeholder="Paste an RPX-DDG v1 export" />
        </Field>
        <button
          disabled={!importData.trim()}
          onClick={() => {
            if (window.confirm("Replace the current domain graph with this snapshot?")) {
              mutate("POST", "/graph/import", { data: importData }).then(() => setImportData(""));
            }
          }}
        >Import snapshot</button>
      </div>
      <div className="toolbar">
        <input aria-label="Search graph" value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search domains or status…" />
        <span className="muted">{shown.length} of {edges.data?.total ?? 0} shown · capped at 200</span>
      </div>
      <Table
        empty="No dependencies yet. Add a manual link or configure graph learning."
        head={["Parent", "Child", "Confidence", "Status", "Evidence", ""]}
        rows={shown.map((edge) => [
          <code>{edge.parent}</code>,
          <code>{edge.child}</code>,
          edge.confidence.toFixed(3),
          <Badge tone={edge.manually_rejected ? "warn" : edge.manually_confirmed ? "good" : "info"}>{edge.status}</Badge>,
          `${edge.observations} · ${edge.sources.join(", ") || "—"}`,
          <div className="row">
            {!edge.manually_confirmed && <button onClick={() => mutate("POST", `/graph/edges/${edge.id}/confirm`)}>Confirm</button>}
            {!edge.manually_rejected && <button onClick={() => mutate("POST", `/graph/edges/${edge.id}/reject`)}>Reject</button>}
            <button className="danger" onClick={() => mutate("DELETE", `/graph/edges/${edge.id}`)}>Delete</button>
          </div>,
        ])}
      />
    </>
  );
}
