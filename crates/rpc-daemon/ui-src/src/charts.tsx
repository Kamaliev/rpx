import { useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { colorFor } from "./api";

/** Pixel width of an element, so SVG can be drawn without stretching text and strokes. */
function useWidth<T extends HTMLElement>() {
  const ref = useRef<T>(null);
  const [width, setWidth] = useState(0);
  useLayoutEffect(() => {
    const element = ref.current;
    if (!element) return;
    const observer = new ResizeObserver(([entry]) => setWidth(Math.floor(entry.contentRect.width)));
    observer.observe(element);
    setWidth(Math.floor(element.getBoundingClientRect().width));
    return () => observer.disconnect();
  }, []);
  return [ref, width] as const;
}

function niceMax(value: number) {
  if (value <= 0) return 1;
  const power = 10 ** Math.floor(Math.log10(value));
  for (const step of [1, 2, 2.5, 5, 10]) if (step * power >= value) return step * power;
  return 10 * power;
}

export function Sparkline({ values, color, height = 34, max }: { values: (number | null)[]; color: string; height?: number; max?: number }) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const points = values.map((v) => v ?? 0);
  const top = max ?? Math.max(1e-9, ...points);
  const step = points.length > 1 ? width / (points.length - 1) : width;
  const y = (v: number) => height - 2 - (Math.min(v, top) / top) * (height - 4);
  const line = points.map((v, i) => `${i ? "L" : "M"}${(i * step).toFixed(1)},${y(v).toFixed(1)}`).join("");
  return (
    <div ref={ref} className="spark" aria-hidden="true">
      {width > 0 && points.length > 1 && (
        <svg width={width} height={height}>
          <path d={`${line}L${width},${height}L0,${height}Z`} fill={color} opacity={0.14} />
          <path d={line} fill="none" stroke={color} strokeWidth={1.6} strokeLinejoin="round" />
        </svg>
      )}
    </div>
  );
}

export type Series = { key: string; label: string; color: string };
type Point = { t: number; [key: string]: number | null };

/** Time series with a hover crosshair. `window` is the visible span in milliseconds, newest on the right. */
export function TimeChart({ data, series, window, height = 200, format, max, empty = "Waiting for samples…" }: {
  data: Point[]; series: Series[]; window: number; height?: number;
  format: (value: number) => string; max?: number; empty?: string;
}) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const end = data.length ? data[data.length - 1].t : Date.now();
  // Grow from one minute up to the requested window, so a fresh page does not squeeze samples to the edge.
  const span = Math.min(window, Math.max(60_000, data.length ? end - data[0].t : 0));
  const start = end - span;
  const visible = data.filter((p) => p.t >= start);
  const peak = Math.max(0, ...visible.flatMap((p) => series.map((s) => p[s.key] ?? 0)));
  const top = max ?? niceMax(peak * 1.1);
  const padTop = 8;
  const plot = height - padTop;
  const x = (t: number) => ((t - start) / span) * width;
  const y = (v: number) => padTop + plot - (Math.min(v, top) / top) * plot;
  const path = (key: string) => {
    let d = "";
    let pen = false;
    for (const p of visible) {
      const v = p[key];
      if (v == null) { pen = false; continue; }
      d += `${pen ? "L" : "M"}${x(p.t).toFixed(1)},${y(v).toFixed(1)}`;
      pen = true;
    }
    return d;
  };
  const point = hover == null ? null : visible[hover];
  function move(event: React.PointerEvent) {
    if (!visible.length) return;
    const rect = (event.currentTarget as HTMLElement).getBoundingClientRect();
    const t = start + ((event.clientX - rect.left) / rect.width) * span;
    let best = 0;
    for (let i = 1; i < visible.length; i++) if (Math.abs(visible[i].t - t) < Math.abs(visible[best].t - t)) best = i;
    setHover(best);
  }
  const grid = [0, 0.25, 0.5, 0.75, 1];
  const ticks = grid.filter((g, i) => g > 0 && format(top * g) !== format(top * grid[i - 1]));
  return (
    <div className="timechart" ref={ref} onPointerMove={move} onPointerLeave={() => setHover(null)}>
      {visible.length === 0 ? <div className="chart-empty" style={{ height }}>{empty}</div> : width > 0 && (
        <svg width={width} height={height} role="img" aria-label={series.map((s) => s.label).join(" and ") + " over time"}>
          {grid.map((g) => <line key={g} className="grid" x1={0} x2={width} y1={y(top * g)} y2={y(top * g)} />)}
          {series.map((s) => {
            const d = path(s.key);
            const first = visible.find((p) => p[s.key] != null);
            const last = [...visible].reverse().find((p) => p[s.key] != null);
            return d && first && last ? (
              <g key={s.key}>
                <path d={`${d}L${x(last.t)},${height}L${x(first.t)},${height}Z`} fill={s.color} opacity={0.12} />
                <path d={d} fill="none" stroke={s.color} strokeWidth={2} strokeLinejoin="round" />
              </g>
            ) : null;
          })}
          {point && <line className="cross" x1={x(point.t)} x2={x(point.t)} y1={0} y2={height} />}
          {point && series.map((s) => point[s.key] != null &&
            <circle key={s.key} cx={x(point.t)} cy={y(point[s.key]!)} r={4} fill={s.color} stroke="var(--panel)" strokeWidth={2} />)}
          {ticks.map((g) => <text key={g} className="ylabel" x={4} y={y(top * g) + 12}>{format(top * g)}</text>)}
        </svg>
      )}
      {point && (
        <div className={"tip" + (x(point.t) > width * 0.6 ? " left" : "")} style={{ left: x(point.t) }}>
          <div className="muted">{new Date(point.t).toLocaleTimeString()}</div>
          {series.map((s) => <div key={s.key}><i style={{ background: s.color }} />{s.label} <b>{point[s.key] == null ? "—" : format(point[s.key]!)}</b></div>)}
        </div>
      )}
    </div>
  );
}

export function Gauge({ value, label, detail, size = 116 }: { value: number | null; label: string; detail?: ReactNode; size?: number }) {
  const r = 42;
  const circumference = 2 * Math.PI * r;
  const arc = circumference * 0.75;
  const v = value == null ? 0 : Math.max(0, Math.min(100, value));
  const tone = v >= 90 ? "var(--bad)" : v >= 70 ? "var(--warn)" : "var(--good)";
  return (
    <div className="gauge">
      <svg viewBox="0 0 100 100" width={size} height={size} role="img" aria-label={`${label} ${value == null ? "unknown" : v.toFixed(0) + "%"}`}>
        <circle cx={50} cy={50} r={r} className="track" strokeDasharray={`${arc} ${circumference}`} transform="rotate(135 50 50)" />
        <circle cx={50} cy={50} r={r} fill="none" stroke={tone} strokeWidth={9} strokeLinecap="round"
          strokeDasharray={`${(arc * v) / 100} ${circumference}`} transform="rotate(135 50 50)" className="value" />
        <text x={50} y={52} textAnchor="middle" className="big">{value == null ? "—" : v.toFixed(0) + "%"}</text>
        <text x={50} y={68} textAnchor="middle" className="small">{label}</text>
      </svg>
      {detail && <div className="gauge-detail">{detail}</div>}
    </div>
  );
}

export type Slice = { label: string; value: number; color?: string };

export function Donut({ items, center, sub, format, onSelect }: {
  items: Slice[]; center: ReactNode; sub?: string; format: (v: number) => string; onSelect?: (label: string) => void;
}) {
  const [active, setActive] = useState<string | null>(null);
  const total = items.reduce((sum, item) => sum + item.value, 0);
  const r = 40;
  const circumference = 2 * Math.PI * r;
  let offset = 0;
  const current = items.find((i) => i.label === active);
  return (
    <div className="donut">
      <svg viewBox="0 0 100 100" role="img" aria-label="Share by outbound">
        <circle cx={50} cy={50} r={r} className="track" />
        {total > 0 && items.map((item) => {
          const length = (item.value / total) * circumference;
          const dash = `${Math.max(0, length - (items.length > 1 ? 1.2 : 0))} ${circumference}`;
          const element = (
            <circle key={item.label} cx={50} cy={50} r={r} fill="none" stroke={item.color ?? colorFor(item.label)}
              strokeWidth={active === item.label ? 15 : 12} strokeDasharray={dash} strokeDashoffset={-offset}
              transform="rotate(-90 50 50)" className={"slice" + (onSelect ? " clickable" : "")}
              onPointerEnter={() => setActive(item.label)} onPointerLeave={() => setActive(null)}
              onClick={() => onSelect?.(item.label)}><title>{item.label}: {format(item.value)}</title></circle>
          );
          offset += length;
          return element;
        })}
        <text x={50} y={49} textAnchor="middle" className="big">{current ? Math.round((current.value / total) * 100) + "%" : center}</text>
        <text x={50} y={62} textAnchor="middle" className="small">{current ? current.label.slice(0, 16) : sub}</text>
      </svg>
      <ul className="legend-list">
        {items.map((item) => (
          <li key={item.label} className={active === item.label ? "on" : ""}
            onPointerEnter={() => setActive(item.label)} onPointerLeave={() => setActive(null)}>
            <button className="link" disabled={!onSelect} onClick={() => onSelect?.(item.label)}>
              <i style={{ background: item.color ?? colorFor(item.label) }} />
              <span className="name">{item.label}</span>
              <span className="muted">{total ? Math.round((item.value / total) * 100) : 0}%</span>
              <b>{format(item.value)}</b>
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
}

export type Bar = { label: string; value: number; color?: string; sub?: ReactNode; onClick?: () => void };

export function BarList({ items, format, empty = "Nothing yet." }: { items: Bar[]; format: (v: number) => string; empty?: string }) {
  const max = Math.max(0, ...items.map((i) => i.value)) || 1;
  if (!items.length) return <p className="muted empty-line">{empty}</p>;
  return (
    <ul className="bars">
      {items.map((item, i) => (
        <li key={item.label + i}>
          <button className="link" disabled={!item.onClick} onClick={item.onClick} title={item.label}>
            <span className="fill" style={{ width: `${(item.value / max) * 100}%`, background: item.color ?? "var(--accent)" }} />
            <span className="name">{item.label}{item.sub && <small className="muted"> · {item.sub}</small>}</span>
            <b>{format(item.value)}</b>
          </button>
        </li>
      ))}
    </ul>
  );
}

export function Meter({ value, max, tone }: { value: number; max: number; tone?: string }) {
  const share = max > 0 ? Math.min(1, value / max) : 0;
  const color = tone ?? (share >= 0.9 ? "var(--bad)" : share >= 0.7 ? "var(--warn)" : "var(--accent)");
  return <span className="meter"><span style={{ width: `${share * 100}%`, background: color }} /></span>;
}

export type Flow = { path: string[]; value: number };

type SankeyNode = { id: string; column: number; label: string; value: number; y: number; h: number; inOffset: number; outOffset: number };
type SankeyLink = { key: string; source: SankeyNode; target: SankeyNode; value: number; sy: number; ty: number; w: number; color: string };

const OTHER = "Other";

/** Left-to-right flow diagram. Each flow is a path through the columns; small nodes fold into "Other". */
export function Sankey({ flows, columns, format, height = 340, limit = 7, colorColumn, onNode }: {
  flows: Flow[]; columns: string[]; format: (v: number) => string; height?: number; limit?: number;
  colorColumn: number; onNode?: (column: number, label: string) => void;
}) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<{ node?: string; link?: number } | null>(null);
  const layout = useMemo(() => {
    const count = columns.length;
    const keep = Array.from({ length: count }, (_, column) => {
      const totals = new Map<string, number>();
      for (const f of flows) totals.set(f.path[column], (totals.get(f.path[column]) ?? 0) + f.value);
      return new Set([...totals.entries()].sort((a, b) => b[1] - a[1]).slice(0, limit).map(([label]) => label));
    });
    const folded = flows.filter((f) => f.value > 0).map((f) => ({
      value: f.value,
      path: f.path.map((label, column) => (keep[column].has(label) ? label : OTHER)),
    }));
    const nodes = new Map<string, SankeyNode>();
    const node = (column: number, label: string) => {
      const id = column + ":" + label;
      let n = nodes.get(id);
      if (!n) nodes.set(id, n = { id, column, label, value: 0, y: 0, h: 0, inOffset: 0, outOffset: 0 });
      return n;
    };
    const links = new Map<string, { key: string; source: SankeyNode; target: SankeyNode; value: number; color: string }>();
    for (const f of folded) {
      node(0, f.path[0]).value += f.value;
      for (let column = 0; column + 1 < count; column++) {
        const source = node(column, f.path[column]);
        const target = node(column + 1, f.path[column + 1]);
        const key = source.id + ">" + target.id;
        const link = links.get(key) ?? { key, source, target, value: 0, color: colorFor(f.path[colorColumn]) };
        link.value += f.value;
        links.set(key, link);
      }
    }
    for (const n of nodes.values()) {
      if (n.column === 0) continue;
      n.value = [...links.values()].filter((l) => l.target === n).reduce((s, l) => s + l.value, 0);
    }
    const byColumn = Array.from({ length: count }, (_, column) =>
      [...nodes.values()].filter((n) => n.column === column)
        .sort((a, b) => (a.label === OTHER ? 1 : b.label === OTHER ? -1 : b.value - a.value)));
    const gap = 12;
    const scale = Math.min(...byColumn.map((column) => {
      const total = column.reduce((s, n) => s + n.value, 0);
      return total > 0 ? (height - 8 - gap * Math.max(0, column.length - 1)) / total : Infinity;
    }));
    for (const column of byColumn) {
      const used = column.reduce((s, n) => s + Math.max(2, n.value * scale), 0) + gap * Math.max(0, column.length - 1);
      let y = Math.max(4, (height - used) / 2);
      for (const n of column) { n.h = Math.max(2, n.value * scale); n.y = y; y += n.h + gap; }
    }
    const sorted = [...links.values()].sort((a, b) => a.source.y - b.source.y || a.target.y - b.target.y);
    const placed: SankeyLink[] = [];
    for (const l of [...sorted].sort((a, b) => a.target.y - b.target.y)) {
      const w = Math.max(1, l.value * scale);
      placed.push({ ...l, w, sy: 0, ty: l.target.y + l.target.inOffset });
      l.target.inOffset += w;
    }
    for (const l of placed.sort((a, b) => a.source.y - b.source.y || a.target.y - b.target.y)) {
      l.sy = l.source.y + l.source.outOffset;
      l.source.outOffset += l.w;
    }
    return { nodes: [...nodes.values()], links: placed, folded };
  }, [flows, columns.length, height, limit, colorColumn]);

  const nodeWidth = 12;
  const labelSpace = Math.min(170, Math.max(90, width * 0.2));
  const innerLeft = 0;
  const innerRight = width - labelSpace;
  const columnX = (column: number) =>
    innerLeft + (columns.length === 1 ? 0 : (column / (columns.length - 1)) * (innerRight - innerLeft - nodeWidth));
  // Hovering a node lights every complete path through it, not only its own links.
  const litKeys = useMemo(() => {
    if (!hover?.node) return null;
    const [column, ...rest] = hover.node.split(":");
    const label = rest.join(":");
    const keys = new Set<string>();
    for (const f of layout.folded) {
      if (f.path[Number(column)] !== label) continue;
      for (let c = 0; c + 1 < f.path.length; c++) keys.add(`${c}:${f.path[c]}>${c + 1}:${f.path[c + 1]}`);
    }
    return keys;
  }, [hover, layout]);
  const isLit = (link: SankeyLink, index: number) =>
    !hover || (hover.link != null ? hover.link === index : litKeys!.has(link.key));
  const tip = hover?.link != null ? layout.links[hover.link] : null;
  const tipNode = hover?.node ? layout.nodes.find((n) => n.id === hover.node) : null;
  return (
    <div className={"sankey" + (hover ? " hovering" : "")} ref={ref}>
      <div className="sankey-heads">{columns.map((title, i) => <span key={title} style={{ left: columnX(i) }}>{title}</span>)}</div>
      {width > 0 && (
        <svg width={width} height={height} role="img" aria-label={"Traffic flow: " + columns.join(" to ")}>
          {layout.links.map((l, i) => {
            const x0 = columnX(l.source.column) + nodeWidth;
            const x1 = columnX(l.target.column);
            const xm = (x0 + x1) / 2;
            const d = `M${x0},${l.sy}C${xm},${l.sy} ${xm},${l.ty} ${x1},${l.ty}L${x1},${l.ty + l.w}C${xm},${l.ty + l.w} ${xm},${l.sy + l.w} ${x0},${l.sy + l.w}Z`;
            return <path key={i} d={d} fill={l.color} className={"band" + (isLit(l, i) ? " lit" : "")}
              onPointerEnter={() => setHover({ link: i })} onPointerLeave={() => setHover(null)} />;
          })}
          {layout.nodes.map((n) => {
            const x = columnX(n.column);
            const last = n.column === columns.length - 1;
            const color = n.column === colorColumn ? colorFor(n.label) : "var(--muted)";
            return (
              <g key={n.id} className={"node" + (onNode && n.label !== OTHER ? " clickable" : "")}
                onPointerEnter={() => setHover({ node: n.id })} onPointerLeave={() => setHover(null)}
                onClick={() => n.label !== OTHER && onNode?.(n.column, n.label)}>
                <rect x={x} y={n.y} width={nodeWidth} height={n.h} rx={3} fill={color} />
                <text x={last ? x + nodeWidth + 8 : x + nodeWidth + 6} y={n.y + n.h / 2} dy="0.35em" className={n.h < 14 ? "tiny" : ""}>
                  {n.label.length > 26 ? n.label.slice(0, 25) + "…" : n.label}
                  <tspan className="val"> {format(n.value)}</tspan>
                </text>
              </g>
            );
          })}
        </svg>
      )}
      {(tip || tipNode) && (
        <div className="sankey-tip">
          {tip ? <>{tip.source.label} → {tip.target.label} · <b>{format(tip.value)}</b></>
            : <>{tipNode!.label} · <b>{format(tipNode!.value)}</b>{onNode && tipNode!.label !== OTHER && <span className="muted"> · click to filter</span>}</>}
        </div>
      )}
    </div>
  );
}
