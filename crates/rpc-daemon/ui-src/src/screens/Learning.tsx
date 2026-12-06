import { useState } from "react";
import { api, errorText, raw, useRequest, useLiveResource } from "../api";
import { Badge, Err, Field, Head, Table } from "../ui";

const ACTIONS: Record<string, [string, string][]> = {
  baseline: [["arm", "Baseline done"], ["discard", "Cancel"]],
  armed: [["activate", "Start"], ["discard", "Cancel"]],
  active: [["finish", "Finish"], ["discard", "Cancel"]],
  review: [["apply", "Accept review"], ["discard", "Discard"]],
};
const TONE: Record<string, "good" | "warn" | "bad" | "info"> = {
  baseline: "info", armed: "warn", active: "warn", review: "info",
  applied: "good", discarded: "bad", failed: "bad", timed_out: "bad",
};
const HINT: Record<string, string> = {
  baseline: "Collecting the device's usual traffic.",
  armed: "Open the app on the device, then press Start.",
  active: "Routing through the proxy; use the app, then Finish.",
  review: "Review the domain suggestions. Accepting records your review.",
};

export function StartLearning({ onStarted, initialDevice = "" }: { onStarted: () => void; initialDevice?: string }) {
  const devices = useRequest(() => api("GET", "/devices"));
  const proxies = useRequest(() => raw("GET", "/proxies"));
  const [device, setDevice] = useState(initialDevice);
  const [service, setService] = useState("");
  const [outbound, setOutbound] = useState("");
  const [error, setError] = useState<string | null>(null);
  const choices = Object.entries(proxies.data?.proxies ?? {})
    .filter(([n, p]: [string, any]) => n !== "GLOBAL" && !["Direct", "Reject"].includes(p.type))
    .map(([n]) => n);
  return (
    <div className="panel">
      <div className="form">
        <Field label="Device" grow>
          <input list="learning-devices" placeholder="name, MAC or IP" aria-label="device" value={device} onChange={(e) => setDevice(e.target.value)} />
          <datalist id="learning-devices">
            {(devices.data?.devices ?? []).map((d: any) => <option key={d.ip} value={d.name} />)}
          </datalist>
        </Field>
        <Field label="Service">
          <input placeholder="e.g. video" aria-label="service" value={service} onChange={(e) => setService(e.target.value)} />
        </Field>
        <Field label="Route through">
          <select aria-label="outbound" value={outbound} onChange={(e) => setOutbound(e.target.value)}>
            <option value="">choose outbound…</option>
            {choices.map((n) => <option key={n}>{n}</option>)}
          </select>
        </Field>
        <button
          className="primary" disabled={!device || !outbound}
          onClick={() =>
            api("POST", "/learning/sessions", { device, service, outbound }).then(
              () => { setError(null); onStarted(); },
              (e) => setError(errorText(e)),
            )}
        >Start session</button>
      </div>
      <Err text={error} />
    </div>
  );
}

function Recommendations({ id }: { id: number }) {
  const r = useRequest(() => api("GET", `/learning/sessions/${id}/recommendations`));
  if (r.error) return <Err text={r.error} />;
  if (!r.data) return null;
  return (
    <>
      <h3>Recommendations · threshold {r.data.threshold}</h3>
      <Table
        empty="No domains scored."
        head={["Domain", "Kind", "Score", "Verdict", "Reasons"]}
        rows={r.data.recommendations.map((x: any) => [
          x.domain, x.kind, x.score,
          x.recommended
            ? <Badge tone={x.requires_confirmation ? "warn" : "good"}>{x.requires_confirmation ? "confirm" : "recommended"}</Badge>
            : <Badge>skip</Badge>,
          x.reasons.map((y: any) => `${y.feature} ${y.contribution}`).join(", "),
        ])}
      />
    </>
  );
}

function Detail({ id, state }: { id: number; state: string }) {
  const d = useLiveResource(`/learning/sessions/${id}`, state === "review" ? 0 : 3000);
  return (
    <>
      {state === "review" || state === "applied" ? <Recommendations id={id} /> : null}
      <h3>Observed domains · session #{id}</h3>
      <Err text={d.error} />
      {d.data && (
        <Table
          empty="No domains observed yet."
          head={["Domain", "Baseline", "Active", "Bytes"]}
          rows={d.data.observations.map((o: any) => [o.domain, o.baseline, o.active, bytes(o.bytes)])}
        />
      )}
    </>
  );
}

const bytes = (n: number) => (n < 1024 ? n + " B" : (n / 1024).toFixed(1) + " KiB");

export default function Learning() {
  const list = useLiveResource("/learning/sessions", 3000);
  const [open, setOpen] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const act = (id: number, action: string) =>
    api("POST", `/learning/sessions/${id}/${action}`).then(
      () => { setError(null); list.reload(); },
      (e) => setError(errorText(e)),
    );
  const sessions: any[] = list.data?.sessions ?? [];
  const current = sessions.find((s) => s.id === open);
  return (
    <>
      <Head title="Learning" hint="Observe which domains an app uses and review suggestions." />
      <StartLearning onStarted={list.reload} />
      <Err text={list.error || error} />
      <h3>Sessions</h3>
      <Table
        empty="No sessions yet. Start one above."
        head={["#", "Device", "Service", "Outbound", "State", "Domains", "Age", ""]}
        rows={sessions.map((s) => [
          s.id, s.device, s.service || "—", s.outbound,
          <span title={HINT[s.state] ?? s.reason ?? ""}>
            <Badge tone={TONE[s.state] ?? ""}>{s.state.replace("_", " ")}</Badge>
          </span>,
          s.domains, duration(s.age_seconds),
          <div className="row">
            <button onClick={() => setOpen(open === s.id ? null : s.id)}>{open === s.id ? "Hide" : "Details"}</button>
            {(ACTIONS[s.state] ?? []).map(([action, label]) => (
              <button
                key={action}
                className={["apply", "activate"].includes(action) ? "primary" : action === "discard" ? "danger" : ""}
                onClick={() => act(s.id, action)}
              >{label}</button>
            ))}
          </div>,
        ])}
      />
      {current && HINT[current.state] && <p className="muted">#{current.id}: {HINT[current.state]}</p>}
      {current && <Detail key={current.id} id={current.id} state={current.state} />}
    </>
  );
}

function duration(seconds: number) {
  return seconds < 60 ? seconds + " s" : Math.floor(seconds / 60) + " min";
}
