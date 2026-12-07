const PATHS: Record<string, string> = {
  overview: "M3 13h4v7H3zM10 9h4v11h-4zM17 4h4v16h-4z",
  connections: "M4 7h11M11 3l4 4-4 4M20 17H9M13 13l-4 4 4 4",
  devices: "M3 5h18v11H3zM8 20h8M12 16v4",
  logs: "M5 4h14v16H5zM8 8h8M8 12h8M8 16h5",
  servers: "M4 4h16v6H4zM4 14h16v6H4zM8 7h.01M8 17h.01",
  rules: "M4 6h10M4 12h16M4 18h7M17 4l3 2-3 2M14 16l3 2-3 2",
  "fake-ip": "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18",
  learning: "M12 3l9 5-9 5-9-5zM7 11v5c3 2 7 2 10 0v-5",
  discovery: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4",
  "domain-graph": "M6 6h4v4H6zM14 14h4v4h-4zM16 8v3a3 3 0 0 1-3 3h-1M8 10v4a2 2 0 0 0 2 2h4",
  system: "M6 6h12v12H6zM9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4",
  updates: "M20 12a8 8 0 1 1-2.3-5.6M20 4v5h-5",
  settings: "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM19 12l2-1-1-3-2 .3-1.3-1.3L17 5l-3-1-1 2h-2L10 4 7 5l.3 2L6 8.3 4 8l-1 3 2 1v0l-2 1 1 3 2-.3 1.3 1.3L7 19l3 1 1-2h2l1 2 3-1-.3-2 1.3-1.3 2 .3 1-3z",
  logout: "M15 4h4v16h-4M10 8l-4 4 4 4M6 12h10",
  sun: "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4",
  moon: "M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z",
  pause: "M8 5v14M16 5v14",
  play: "M7 4l13 8-13 8z",
  close: "M6 6l12 12M18 6L6 18",
  search: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4",
  arrow: "M5 12h14M13 6l6 6-6 6",
  check: "M5 12l5 5 9-10",
  alert: "M12 3l10 18H2zM12 10v5M12 18h.01",
  table: "M3 4h18v16H3zM3 9h18M9 9v11",
  download: "M12 3v12m-5-5 5 5 5-5M4 16v4h16v-4",
  menu: "M4 6h16M4 12h16M4 18h16",
};

export function Icon({ name, size = 18 }: { name: string; size?: number }) {
  return (
    <svg className="icon" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={PATHS[name] ?? PATHS.overview} />
    </svg>
  );
}

// Brand mark: a crab holding arrows pointing both ways, i.e. traffic going in and out.
export function CrabLogo({ size = 24 }: { size?: number }) {
  return (
    <svg className="crab-logo" width={size} height={size} viewBox="0 0 32 32" fill="none" stroke="currentColor"
      strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <ellipse cx="16" cy="21" rx="7" ry="4.6" fill="currentColor" fillOpacity={0.18} />
      <path d="M13.5 16.6V13.6M18.5 16.6V13.6" />
      <circle cx="13.5" cy="12.8" r=".9" fill="currentColor" />
      <circle cx="18.5" cy="12.8" r=".9" fill="currentColor" />
      <path d="M9.6 22.7l-3.8 1.6M10.8 24.9l-2.8 3M22.4 22.7l3.8 1.6M21.2 24.9l2.8 3" />
      <path d="M10 18.9C7.4 18.2 6.6 16.2 6.8 13.4M22 18.9c2.6-.7 3.4-2.7 3.2-5.5" />
      <path d="M6.8 13.4C4.4 12.9 3.6 10.2 4.4 8.2M6.8 13.4c2.2-.3 3.1-2.6 2.4-5M25.2 13.4c2.4-.5 3.2-3.2 2.4-5.2M25.2 13.4c-2.2-.3-3.1-2.6-2.4-5" />
      <path d="M12 6.4H1.8M4.6 3.6L1.8 6.4l2.8 2.8M20 6.4h10.2M27.4 3.6l2.8 2.8-2.8 2.8" />
    </svg>
  );
}
