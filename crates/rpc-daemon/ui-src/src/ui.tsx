import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { Icon } from "./icons";
import { Sparkline } from "./charts";

export const Card = ({ label, value, tone, sub, spark, sparkColor, sparkMax, onClick }: {
  label: string; value: ReactNode; tone?: "up" | "down" | "warn" | "bad"; sub?: ReactNode;
  spark?: (number | null)[]; sparkColor?: string; sparkMax?: number; onClick?: () => void;
}) => {
  const body = (
    <>
      <span className="label">{label}</span>
      <b>{value}</b>
      {sub && <small className="muted">{sub}</small>}
      {spark && <Sparkline values={spark} color={sparkColor ?? "var(--accent)"} max={sparkMax} />}
    </>
  );
  return onClick
    ? <button className={"card clickable " + (tone ?? "")} onClick={onClick}>{body}</button>
    : <div className={"card " + (tone ?? "")}>{body}</div>;
};

export const Cards = ({ children }: { children: ReactNode }) => <div className="cards">{children}</div>;

export const Err = ({ text }: { text: string | null }) => (text ? <p className="error" role="alert">{text}</p> : null);

export const Head = ({ title, hint, children }: { title: string; hint?: string; children?: ReactNode }) => (
  <div className="head">
    <div><h1>{title}</h1>{hint && <p>{hint}</p>}</div>
    {children && <div className="head-actions">{children}</div>}
  </div>
);

export const Section = ({ title, hint, actions, children, className }: {
  title?: ReactNode; hint?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string;
}) => (
  <section className={"panel section " + (className ?? "")}>
    {(title || actions) && (
      <header>
        <div>{title && <h3>{title}</h3>}{hint && <p className="muted">{hint}</p>}</div>
        {actions && <div className="row">{actions}</div>}
      </header>
    )}
    {children}
  </section>
);

export const Field = ({ label, children, grow }: { label: string; children: ReactNode; grow?: boolean }) => (
  <label className={"field" + (grow ? " grow" : "")}><span>{label}</span>{children}</label>
);

type Tone = "good" | "warn" | "bad" | "info" | "";
export const Badge = ({ tone = "", children, title }: { tone?: Tone; children: ReactNode; title?: string }) => (
  <span className={"badge " + tone} title={title}>{children}</span>
);

export const Dot = ({ color }: { color: string }) => <i className="dot" style={{ background: color }} />;

export const Pill = ({ color, children, onClick, title }: { color: string; children: ReactNode; onClick?: () => void; title?: string }) => (
  <span className={"pill" + (onClick ? " clickable" : "")} style={{ color, borderColor: color }} onClick={onClick} title={title}>
    <Dot color={color} />{children}
  </span>
);

export function Segmented<T extends string>({ value, options, onChange, label }: {
  value: T; options: [T, string][]; onChange: (value: T) => void; label: string;
}) {
  return (
    <div className="segmented" role="radiogroup" aria-label={label}>
      {options.map(([id, text]) => (
        <button key={id} role="radio" aria-checked={value === id} className={value === id ? "on" : ""} onClick={() => onChange(id)}>{text}</button>
      ))}
    </div>
  );
}

export const Search = ({ value, onChange, placeholder }: { value: string; onChange: (v: string) => void; placeholder: string }) => (
  <label className="search">
    <Icon name="search" size={16} />
    <input type="search" value={value} placeholder={placeholder} aria-label={placeholder} onChange={(e) => onChange(e.target.value)} />
    {value && <button className="ghost" aria-label="Clear search" onClick={() => onChange("")}><Icon name="close" size={14} /></button>}
  </label>
);

export const Empty = ({ title, children }: { title: string; children?: ReactNode }) => (
  <div className="empty-state"><b>{title}</b>{children && <p className="muted">{children}</p>}</div>
);

export function Table({ head, rows, empty, onRow, sort }: {
  head: ReactNode[]; rows: ReactNode[][]; empty?: string; onRow?: (index: number) => void;
  sort?: { column: number; desc: boolean; onSort: (column: number) => void; sortable: number[] };
}) {
  return (
    <div className="scroll">
      <table>
        <thead><tr>{head.map((title, i) => {
          const sortable = sort?.sortable.includes(i);
          return (
            <th key={i} aria-sort={sort?.column === i ? (sort.desc ? "descending" : "ascending") : undefined}>
              {sortable ? <button className="th" onClick={() => sort!.onSort(i)}>{title}{sort!.column === i ? (sort!.desc ? " ↓" : " ↑") : ""}</button> : title}
            </th>
          );
        })}</tr></thead>
        <tbody>
          {rows.length === 0 && (
            <tr><td className="empty" colSpan={head.length}>{empty ?? "Nothing here yet."}</td></tr>
          )}
          {rows.map((row, i) => (
            <tr key={i} className={onRow ? "clickable" : ""} onClick={onRow ? () => onRow(i) : undefined}>
              {row.map((cell, j) => <td key={j}>{cell}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Drawer({ title, onClose, children }: { title: ReactNode; onClose: () => void; children: ReactNode }) {
  useEffect(() => {
    const key = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [onClose]);
  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <aside className="drawer" role="dialog" aria-modal="true" onClick={(e) => e.stopPropagation()}>
        <header><h3>{title}</h3><button className="ghost" aria-label="Close" onClick={onClose}><Icon name="close" /></button></header>
        <div className="drawer-body">{children}</div>
      </aside>
    </div>
  );
}

type Toast = { id: number; text: string; tone: "good" | "bad" };
const ToastContext = createContext<(text: string, tone?: "good" | "bad") => void>(() => {});

export function Toasts({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<Toast[]>([]);
  const push = useCallback((text: string, tone: "good" | "bad" = "good") => {
    const id = Date.now() + Math.random();
    setItems((list) => [...list, { id, text, tone }]);
    setTimeout(() => setItems((list) => list.filter((t) => t.id !== id)), 3500);
  }, []);
  return (
    <ToastContext.Provider value={push}>
      {children}
      <div className="toasts" role="status" aria-live="polite">
        {items.map((t) => <div key={t.id} className={"toast " + t.tone}><Icon name={t.tone === "good" ? "check" : "alert"} size={16} />{t.text}</div>)}
      </div>
    </ToastContext.Provider>
  );
}

export const useToast = () => useContext(ToastContext);
