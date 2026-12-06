import { Fragment, useRef, useState } from "react";
import { useSocket } from "../api";
import { Head, Search } from "../ui";
import { Icon } from "../icons";

const LEVELS = ["debug", "info", "warning", "error"] as const;
type Message = { type: string; payload: string };
type Entry = Message & { seq: number; time: string };
const clock = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit", second: "2-digit" });

function highlight(text: string, query: string) {
  if (!query) return text;
  const lower = text.toLowerCase();
  const parts = [];
  let start = 0;
  for (let at = lower.indexOf(query); at >= 0; at = lower.indexOf(query, start)) {
    parts.push(<Fragment key={at}>{text.slice(start, at)}<mark>{text.slice(at, at + query.length)}</mark></Fragment>);
    start = at + query.length;
  }
  return <>{parts}{text.slice(start)}</>;
}

function saveLog(entries: Entry[]) {
  const blob = new Blob([entries.map(e => [e.seq, e.time, e.type, e.payload].join("\t")).join("\n")], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "rpx-" + new Date().toISOString().slice(0, 10) + ".log";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export default function Logs() {
  const [lines, setLines] = useState<Entry[]>([]);
  const seq = useRef(0);
  const [level, setLevel] = useState("info");
  const [query, setQuery] = useState("");
  const [paused, setPaused] = useState(false);
  const [view, setView] = useState(() => localStorage.getItem("rpx-log-view") ?? (matchMedia("(max-width: 700px)").matches ? "list" : "table"));
  const open = useSocket<Message>("/logs?level=debug", message => {
    if (paused) return;
    const entry = { ...message, seq: ++seq.current, time: clock.format(Date.now()) };
    setLines(previous => [entry, ...previous.slice(0, 999)]);
  });
  const q = query.trim().toLowerCase();
  const threshold = LEVELS.findIndex(l => l === level);
  const shown = lines.filter(e => {
    const rank = LEVELS.findIndex(l => l === e.type);
    return (rank < 0 || rank >= threshold) && [e.time, e.type, e.payload].some(text => text.toLowerCase().includes(q));
  });
  const toggleView = () => {
    const next = view === "list" ? "table" : "list";
    setView(next);
    localStorage.setItem("rpx-log-view", next);
  };
  return <>
    <Head title="Logs" />
    <section className="logbook" aria-label="Daemon logs">
      <div className="log-tools">
        <select aria-label="Minimum log level" value={level} onChange={e => setLevel(e.target.value)}>
          {LEVELS.map(l => <option key={l} value={l}>{l[0].toUpperCase() + l.slice(1)}{l !== "error" ? " and above" : " only"}</option>)}
        </select>
        <Search value={query} onChange={setQuery} placeholder="Search logs…" />
        <div className="log-actions">
          <button onClick={toggleView} title={view === "table" ? "Switch to list" : "Switch to table"} aria-label={view === "table" ? "Switch to list" : "Switch to table"}><Icon name={view === "table" ? "menu" : "table"} /></button>
          <button onClick={() => saveLog(shown)} disabled={!shown.length} title="Download visible logs" aria-label="Download visible logs"><Icon name="download" /></button>
          <button onClick={() => setPaused(!paused)} aria-label={paused ? "Resume stream" : "Pause stream"} title={paused ? "Resume stream" : "Pause stream"}><Icon name={paused ? "play" : "pause"} /></button>
          <button onClick={() => setLines([])} disabled={!lines.length} aria-label="Clear logs" title="Clear logs"><Icon name="close" /></button>
        </div>
      </div>
      <div className="log-scroll" tabIndex={0} aria-label="Log entries">
        {view === "table" ? <table className="log-table">
          <thead><tr>{["#", "Time", "Level", "Message"].map(h => <th key={h} scope="col">{h}</th>)}</tr></thead>
          <tbody>{shown.map(e => <tr key={e.seq}>
            <td>{e.seq}</td><td>{highlight(e.time, q)}</td><td><span className={"log-level level-" + e.type}>{highlight(e.type, q)}</span></td><td>{highlight(e.payload, q)}</td>
          </tr>)}</tbody>
        </table> : <ol className="log-list">{shown.map(e => <li key={e.seq}>
          <div><small>#{e.seq}</small><span className={"log-level level-" + e.type}>{highlight(e.type, q)}</span><time>{highlight(e.time, q)}</time></div>
          <p>{highlight(e.payload, q)}</p>
        </li>)}</ol>}
        {!open && lines.length > 0 && <p className="log-note" role="status">Reconnecting…</p>}
        {!shown.length && <p className="log-empty">{lines.length ? "No matching entries" : paused ? "Stream paused" : open ? "Waiting for logs…" : "Connecting…"}</p>}
      </div>
    </section>
  </>;
}
