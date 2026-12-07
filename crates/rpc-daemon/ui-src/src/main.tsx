import type React from "react";
import { createRoot } from "react-dom/client";
import { useEffect, useState } from "react";
import { raw, errorText, getToken, setToken, parseHash, useLiveResource } from "./api";
import { Err, Toasts } from "./ui";
import { CrabLogo, Icon } from "./icons";
import { LiveProvider, useLive } from "./live";
import Overview from "./screens/Overview";
import Servers from "./screens/Servers";
import Connections from "./screens/Connections";
import Rules from "./screens/Rules";
import FakeIp from "./screens/FakeIp";
import Logs from "./screens/Logs";
import Learning from "./screens/Learning";
import Discovery from "./screens/Discovery";
import DomainGraph from "./screens/DomainGraph";
import Devices from "./screens/Devices";
import System from "./screens/System";
import Updates from "./screens/Updates";
import Settings from "./screens/Settings";
import "./app.css";

type Screen = () => React.JSX.Element;
const GROUPS: [string, [string, string, Screen][]][] = [
  ["Monitoring", [
    ["overview", "Overview", Overview],
    ["connections", "Connections", Connections],
    ["devices", "Devices", Devices],
    ["system", "System", System],
    ["logs", "Logs", Logs],
  ]],
  ["Routing", [
    ["rules", "Rules", Rules],
    ["servers", "Servers", Servers],
    ["fake-ip", "Fake-IP", FakeIp],
  ]],
  ["Analysis", [
    ["learning", "Learning", Learning],
    ["discovery", "Discovery", Discovery],
    ["domain-graph", "Domain Graph", DomainGraph],
  ]],
  ["Admin", [
    ["updates", "Updates", Updates],
    ["settings", "Settings", Settings],
  ]],
];
// Old bookmarks keep working after screens were merged.
const ALIASES: Record<string, string> = { proxies: "servers" };
const SCREENS = Object.fromEntries(GROUPS.flatMap(([, items]) => items.map(([id, , screen]) => [id, screen])));

type Theme = "auto" | "light" | "dark";
function useTheme() {
  const [theme, setTheme] = useState<Theme>(() => (localStorage.getItem("rpx-theme") as Theme) || "auto");
  useEffect(() => {
    if (theme === "auto") document.documentElement.removeAttribute("data-theme");
    else document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("rpx-theme", theme);
  }, [theme]);
  const dark = theme === "dark" || (theme === "auto" && matchMedia("(prefers-color-scheme: dark)").matches);
  return { dark, toggle: () => setTheme(dark ? "light" : "dark") };
}

function Login() {
  const [value, setValue] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (pending || !value) return;
    setError(null);
    setPending(true);
    try {
      await raw("GET", "/api/v1/status", undefined, value);
      setToken(value);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setPending(false);
    }
  }
  return (
    <main className="entry">
      <form className="panel login" onSubmit={submit}>
        <div className="login-cover"><Brand /><div className="router-face" aria-hidden="true"><i /><i /><i /><i /></div></div>
        <h1>Sign in to your router</h1>
        <p className="login-hint">Enter the token from your router’s admin token file.</p>
        <label htmlFor="admin-token">Admin token</label>
        <input id="admin-token" type="password" autoComplete="current-password"
          required value={value} onChange={(e) => setValue(e.target.value)} />
        <Err text={error} />
        <button className="primary" disabled={pending}>{pending ? "Signing in…" : "Sign in"}</button>
      </form>
    </main>
  );
}

function useHash() {
  const [hash, setHash] = useState(location.hash);
  useEffect(() => {
    const on = () => setHash(location.hash);
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return hash;
}

function Brand() {
  return <div className="brand"><span className="brand-symbol"><CrabLogo size={26} /></span>rpx</div>;
}

function TopBar({ dark, toggle }: { dark: boolean; toggle: () => void }) {
  const { system, statusError, update } = useLive();
  return (
    <header className="topbar">
      <a className="router-name" href="#system">{system?.hostname || "Router console"}</a>
      <span className="grow" />
      {update?.github?.available && <a className="badge good" href="#updates">Update {update.github.available.tag}</a>}
      {statusError && <span role="status">API unavailable</span>}
      <button className="ghost" onClick={toggle} aria-label={dark ? "Switch to light theme" : "Switch to dark theme"} title="Toggle theme">
        <Icon name={dark ? "sun" : "moon"} />
      </button>
    </header>
  );
}

function Shell() {
  const hash = useHash();
  const { dark, toggle } = useTheme();
  const { status } = useLive();
  const diagnostics = useLiveResource<{ diagnostics: unknown[] }>("/rules/diagnostics", 30000);
  const { route } = parseHash(hash);
  const resolved = ALIASES[route] ?? route;
  const tab = Object.prototype.hasOwnProperty.call(SCREENS, resolved) ? resolved : "overview";
  const Active = SCREENS[tab];
  const badges: Record<string, [string | number, string] | undefined> = {
    connections: status ? [status.connections, ""] : undefined,
    rules: diagnostics.data?.diagnostics.length ? [diagnostics.data.diagnostics.length, "warn"] : undefined,
  };
  useEffect(() => { document.title = "rpx · " + (GROUPS.flatMap(([, i]) => i).find(([id]) => id === tab)?.[1] ?? ""); }, [tab]);
  return (
    <div className="shell">
      <a className="skip" href="#workspace" onClick={e => { e.preventDefault(); document.getElementById("workspace")?.focus(); }}>Skip to content</a>
      <nav className="side" aria-label="Main navigation">
        <Brand />
        <select className="mobile-nav" aria-label="Current screen" value={tab} onChange={e => { location.hash = e.target.value; }}>
          {GROUPS.map(([group, items]) => <optgroup key={group} label={group}>
            {items.map(([id, label]) => <option key={id} value={id}>{label}</option>)}
          </optgroup>)}
        </select>
        {GROUPS.map(([group, items]) => (
          <div key={group} className="nav-group">
            <div className="group">{group}</div>
            {items.map(([id, label]) => (
              <a key={id} aria-current={id === tab ? "page" : undefined} href={"#" + id} className={id === tab ? "active" : ""}>
                <Icon name={id} /><span>{label}</span>
                {badges[id] && <em className={"count " + badges[id]![1]}>{badges[id]![0]}</em>}
              </a>
            ))}
          </div>
        ))}
        <div className="spacer" />
        {status && <div className="side-foot muted">v{status.version} · {status.relay_mode}</div>}
        <button className="signout" onClick={() => setToken(null)}><Icon name="logout" size={16} />Sign out</button>
      </nav>
      <div className="content">
        <TopBar dark={dark} toggle={toggle} />
        <main id="workspace" tabIndex={-1}><Active key={tab} /></main>
      </div>
    </div>
  );
}

function App() {
  const [token, setTokenState] = useState(getToken());
  useEffect(() => {
    const on = () => setTokenState(getToken());
    window.addEventListener("rpx-auth", on);
    return () => window.removeEventListener("rpx-auth", on);
  }, []);
  if (!token) return <Login />;
  return <Toasts><LiveProvider><Shell /></LiveProvider></Toasts>;
}

createRoot(document.getElementById("app")!).render(<App />);
