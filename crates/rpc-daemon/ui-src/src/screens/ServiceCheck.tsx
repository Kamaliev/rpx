import { useState, type FormEvent } from "react";
import { api, errorText } from "../api";
import { Err, Field } from "../ui";

type Connection = {
  metadata: { sourceIP: string; host: string; network: string; destinationPort: string };
  chains: string[];
};

export default function ServiceCheck({ ip, device }: { ip: string; device: string }) {
  const [result, setResult] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function check(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    const domain = String(fields.get("domain")).trim().toLowerCase().replace(/\.$/, "");
    const network = String(fields.get("network"));
    const port = Number(fields.get("port"));
    setResult("");
    setError(null);
    if (!domain) { setError("Enter a domain."); return; }
    setPending(true);
    try {
      const [rule, snapshot] = await Promise.all([
        api("POST", "/rules/explain", { source_ip: ip, device, domain, network, port }),
        api<{ connections: Connection[] }>("GET", "/connections"),
      ]);
      const matches = snapshot.connections.filter(({ metadata: m }) =>
        m.sourceIP.replace(/^::ffff:(?=\d+\.)/i, "") === ip &&
        m.host.toLowerCase().replace(/\.$/, "") === domain &&
        m.network.toLowerCase() === network && Number(m.destinationPort) === port);
      const chains = [...new Set(matches.map(c => c.chains.join(" → ") || "unknown"))];
      const observation = matches.length
        ? matches.length + " active · " + chains.join(", ")
        : "No matching active connection in rpx. Kernel-routed and completed connections may be absent.";
      setResult(domain + " · " + network.toUpperCase() + " " + port +
        "\nExpected by rules · " + rule.action + (rule.selected_rule == null ? " (default)" : " (rule " + rule.selected_rule + ")") +
        "\nObserved now · " + observation);
    } catch (e) { setError(errorText(e)); }
    finally { setPending(false); }
  }

  return <>
    <h3>Check service · {device} ({ip})</h3>
    <p>Open the service on this device, then check its exact domain.</p>
    <form className="panel form" onSubmit={check}>
      <Field label="Domain" grow><input aria-label="Service domain" name="domain" required placeholder="example.org" /></Field>
      <Field label="Network"><select aria-label="Service network" name="network"><option value="tcp">TCP</option><option value="udp">UDP</option></select></Field>
      <Field label="Port"><input aria-label="Service port" name="port" type="number" min="1" max="65535" defaultValue="443" required /></Field>
      <button className="primary" disabled={pending}>{pending ? "Checking…" : "Check"}</button>
    </form>
    <Err text={error} />
    {result && <pre className="panel" role="status">{result}</pre>}
  </>;
}
