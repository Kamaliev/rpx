import { useState } from "react";
import { api, errorText, raw, useRequest } from "../api";
import { Head, Err, useToast } from "../ui";

const modes = [
  { id: "splice", name: "Splice", detail: "Transfer data inside the kernel when supported." },
  { id: "copy", name: "Copy", detail: "Transfer data through userspace buffers." },
] as const;

type Action = "apply" | "reload" | "rollback";

export default function Settings() {
  const config = useRequest(() => raw<{ mode: string }>("GET", "/configs"));
  const [selection, setSelection] = useState<string | null>(null);
  const [pending, setPending] = useState<Action | null>(null);
  const [applied, setApplied] = useState<string | null>(null);
  const toast = useToast();
  const active = applied ?? config.data?.mode;
  const chosen = selection ?? active;

  async function run(action: Action) {
    if (pending) return;
    setPending(action);
    try {
      if (action === "apply") {
        const result = await raw<{ mode: string }>("PATCH", "/configs", { mode: chosen });
        setApplied(result.mode);
        setSelection(null);
        toast("Relay mode applied");
      } else {
        await api("POST", "/config/" + action);
        toast(action === "reload" ? "Rule reload requested" : "Rule rollback requested");
      }
    } catch (e) {
      toast(errorText(e), "bad");
    } finally {
      setPending(null);
    }
  }

  return <>
    <Head title="Settings" />
    <div className="settings-sheet">
      <section className="settings-block" aria-labelledby="relay-heading">
        <header><h2 id="relay-heading">Traffic relay</h2><p>Choose how rpx transfers data for new connections.</p></header>
        <div className="settings-control">
          <fieldset disabled={!active || pending !== null}>
            <legend>Relay mode</legend>
            <div className="relay-options">{modes.map(mode => (
              <label key={mode.id} className={chosen === mode.id ? "selected" : ""}>
                <input type="radio" name="relay-mode" checked={chosen === mode.id} onChange={() => setSelection(mode.id)} />
                <span><strong>{mode.name}</strong><small>{mode.detail}</small></span>
              </label>
            ))}</div>
          </fieldset>
          <Err text={config.error} />
          <div className="settings-save">
            {config.error && <button onClick={config.reload}>Retry</button>}
            <button className="primary" disabled={!active || chosen === active || pending !== null} onClick={() => run("apply")}>
              {pending === "apply" ? "Applying…" : "Apply mode"}
            </button>
          </div>
        </div>
      </section>
      <section className="settings-block" aria-labelledby="routing-heading">
        <header><h2 id="routing-heading">Routing rules</h2><p>Manage the rule set used by the router.</p><a href="#rules">View rules</a></header>
        <div className="settings-control">
          <div className="settings-action">
            <div><h3>Reload from disk</h3><p>Read the configuration file and apply its routing rules.</p></div>
            <button disabled={pending !== null} onClick={() => run("reload")}>{pending === "reload" ? "Requesting…" : "Reload rules"}</button>
          </div>
          <div className="settings-action">
            <div><h3>Restore previous rules</h3><p>Return to the rule set saved before the last reload.</p></div>
            <button disabled={pending !== null} onClick={() => run("rollback")}>{pending === "rollback" ? "Requesting…" : "Roll back"}</button>
          </div>
        </div>
      </section>
    </div>
  </>;
}
