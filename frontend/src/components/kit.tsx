import { ReactNode } from "react";
import { cap, SEV_COLOUR, SEVERITIES, Severity } from "../api";
import { tone } from "./brand";

/* Shared pieces of the console design: page title, stat cards, cards with an icon header, badges and a pager. */

const svg = (body: ReactNode, size = 18) => () => (
  <svg viewBox="0 0 24 24" width={size} height={size} fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden>{body}</svg>
);

export const I = {
  gauge: svg(<><path d="M3.5 16a8.5 8.5 0 1 1 17 0" /><path d="M12 16l4-5" /><path d="M3.5 16h17" /></>, 15),
  list: svg(<><path d="M4 6.5l1.2 1.2L7.5 5.4M4 12.5l1.2 1.2 2.3-2.3M4 18.5l1.2 1.2 2.3-2.3" /><path d="M11 6.5h9M11 12.5h9M11 18.5h9" /></>, 15),
  lock: svg(<><rect x="5" y="10.5" width="14" height="9.5" rx="2" /><path d="M8 10.5V8a4 4 0 0 1 8 0v2.5" /></>, 15),
  target: svg(<><circle cx="12" cy="12" r="8.5" /><circle cx="12" cy="12" r="4.5" /><circle cx="12" cy="12" r="1" fill="currentColor" /></>, 15),
  shield: svg(<><path d="M12 3.5 19 6v5.5c0 4.3-3 7.7-7 9-4-1.3-7-4.7-7-9V6l7-2.5Z" /><path d="m9 12 2 2 4-4" /></>, 15),
  eye: svg(<><path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z" /><circle cx="12" cy="12" r="2.8" /></>, 15),
  check: svg(<><circle cx="12" cy="12" r="8.5" /><path d="m8.5 12 2.5 2.5 4.5-5" /></>, 15),
  x: svg(<><circle cx="12" cy="12" r="8.5" /><path d="m9.5 9.5 5 5M14.5 9.5l-5 5" /></>, 15),
  alert: svg(<><circle cx="12" cy="12" r="8.5" /><path d="M12 7.5v5.5M12 16.5h.01" /></>, 15),
  flag: svg(<><path d="M5 21V4.5M5 4.5h11l-2 4 2 4H5" /></>),
  bars: svg(<><path d="M4 20h16M7 16.5V12M11 16.5V8M15 16.5v-6M19 16.5V5" /></>),
  layers: svg(<><path d="m12 3.5 8.5 4.5L12 12.5 3.5 8 12 3.5Z" /><path d="m3.5 12 8.5 4.5 8.5-4.5M3.5 16l8.5 4.5 8.5-4.5" /></>),
  plug: svg(<><path d="M9 3.5v4M15 3.5v4M6.5 7.5h11v3a5.5 5.5 0 0 1-11 0v-3ZM12 16v4.5" /></>),
  file: svg(<><path d="M14 3.5H7a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8.5l-5-5Z" /><path d="M14 3.5v5h5M8.5 13h7M8.5 16.5h5" /></>),
  code: svg(<><path d="M14 3.5H7a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8.5l-5-5Z" /><path d="M14 3.5v5h5M10 12.5l-2 2 2 2M14 12.5l2 2-2 2" /></>),
  cert: svg(<><rect x="3.5" y="5" width="17" height="12" rx="1.5" /><path d="M7 9h6M7 12.5h4" /><circle cx="16.5" cy="15.5" r="2.2" /><path d="m15.3 17.4-.8 3.1 2-1 2 1-.8-3.1" /></>),
  checks: svg(<><path d="M4 7h10M4 12h7M4 17h6" /><circle cx="17" cy="15" r="3" /><path d="m19.2 17.2 1.8 1.8" /></>),
  info: svg(<><circle cx="12" cy="12" r="8.5" /><path d="M12 11v5M12 8h.01" /></>, 14),
  chev: svg(<path d="m6 9 6 6 6-6" />, 16),
  right: svg(<path d="m9 6 6 6-6 6" />, 16),
  left: svg(<path d="m15 6-6 6 6 6" />, 16),
  arrow: svg(<path d="M5 12h14M13 6l6 6-6 6" />, 15),
  back: svg(<path d="M19 12H5M11 6l-6 6 6 6" />, 15),
  download: svg(<><path d="M12 4v11M7 10l5 5 5-5M5 19.5h14" /></>, 16),
  box: svg(<><path d="M12 3 20 7.5v9L12 21l-8-4.5v-9L12 3Z" /><path d="M4 7.5 12 12l8-4.5M12 12v9" /></>),
  plan: svg(<><circle cx="5.5" cy="12" r="2.2" /><rect x="15" y="3.5" width="5.5" height="5" rx="1.2" /><rect x="15" y="15.5" width="5.5" height="5" rx="1.2" /><path d="M7.7 12h3.8M11.5 12V7.5c0-.8.7-1.5 1.5-1.5h2M11.5 12v4.5c0 .8.7 1.5 1.5 1.5h2" /></>),
  clock: svg(<><circle cx="12" cy="12" r="8.5" /><path d="M12 7.5V12l3 2" /></>),
  timer: svg(<><circle cx="12" cy="13" r="7.5" /><path d="M12 9v4l2.5 1.5M9.5 2.5h5" /></>),
  broadcast: svg(<><circle cx="12" cy="12" r="1.8" /><path d="M8.5 8.5a5 5 0 0 0 0 7M15.5 8.5a5 5 0 0 1 0 7M5.6 5.6a9 9 0 0 0 0 12.8M18.4 5.6a9 9 0 0 1 0 12.8" /></>, 15),
  chip: svg(<><rect x="6.5" y="6.5" width="11" height="11" rx="2" /><path d="M9.5 3.5v3M14.5 3.5v3M9.5 17.5v3M14.5 17.5v3M3.5 9.5h3M3.5 14.5h3M17.5 9.5h3M17.5 14.5h3" /><rect x="10" y="10" width="4" height="4" rx=".6" /></>),
  server: svg(<><rect x="3.5" y="4" width="17" height="6.5" rx="1.5" /><rect x="3.5" y="13.5" width="17" height="6.5" rx="1.5" /><path d="M7 7.25h.01M7 16.75h.01" /></>),
  gaugeL: svg(<><path d="M3.5 16a8.5 8.5 0 1 1 17 0" /><path d="M12 16l4-5" /></>),
  terminal: svg(<><rect x="3.5" y="4.5" width="17" height="15" rx="2" /><path d="m7.5 9.5 3 2.5-3 2.5M12.5 15h4" /></>),
  key: svg(<><circle cx="8" cy="15.5" r="4.5" /><path d="M11.2 12.3 19.5 4M16 7.5l2.5 2.5" /></>),
  warn: svg(<><path d="M12 4 21 19.5H3L12 4Z" /><path d="M12 10v4.5M12 17h.01" /></>),
  copy: svg(<><rect x="8.5" y="8.5" width="11" height="11" rx="2" /><path d="M15.5 8.5V6a1.5 1.5 0 0 0-1.5-1.5H6A1.5 1.5 0 0 0 4.5 6v8A1.5 1.5 0 0 0 6 15.5h2.5" /></>, 15),
  bulb: svg(<><path d="M9 17.5h6M10 21h4M12 3.5a6 6 0 0 0-3.5 10.9c.6.5 1 1.2 1 2V17h5v-.6c0-.8.4-1.5 1-2A6 6 0 0 0 12 3.5Z" /></>),
  db: svg(<><ellipse cx="12" cy="6" rx="7" ry="2.5" /><path d="M5 6v12c0 1.4 3.1 2.5 7 2.5s7-1.1 7-2.5V6M5 12c0 1.4 3.1 2.5 7 2.5s7-1.1 7-2.5" /></>),
  board: svg(<><rect x="3.5" y="4.5" width="17" height="12" rx="1.5" /><path d="M8 20.5l4-4 4 4M8 12.5v-2M12 12.5V8.5M16 12.5v-3" /></>),
  grid: svg(<><rect x="4" y="4" width="6.5" height="6.5" rx="1.5" /><rect x="13.5" y="4" width="6.5" height="6.5" rx="1.5" /><rect x="4" y="13.5" width="6.5" height="6.5" rx="1.5" /><rect x="13.5" y="13.5" width="6.5" height="6.5" rx="1.5" /></>),
  flask: svg(<path d="M9.5 3.5h5M10.5 3.5v5.2L5.6 17.3a2 2 0 0 0 1.7 3.2h9.4a2 2 0 0 0 1.7-3.2l-4.9-8.6V3.5M7.8 14h8.4" />),
  refresh: svg(<><path d="M20 12a8 8 0 1 1-2.3-5.6M20 4v4.5h-4.5" /></>, 16),
  share: svg(<><path d="M12 15V4M8 8l4-4 4 4M5 13v5.5A1.5 1.5 0 0 0 6.5 20h11a1.5 1.5 0 0 0 1.5-1.5V13" /></>, 16),
  users: svg(<><circle cx="9" cy="9" r="3.2" /><path d="M3.5 19c.6-3 2.8-4.5 5.5-4.5s4.9 1.5 5.5 4.5M15.5 6.2a3 3 0 0 1 0 5.6M17.5 14.8c1.6.6 2.6 2 3 4.2" /></>, 15),
  filters: svg(<><path d="M4 7h10M18 7h2M4 17h4M12 17h8" /><circle cx="16" cy="7" r="2" /><circle cx="10" cy="17" r="2" /></>, 15),
};

/** Page title row: optional grade tile, title, a subtitle line split by middle dots, and actions on the right. */
export function PageTitle({ title, sub, grade, icon, actions, back }: {
  title: ReactNode; sub?: ReactNode[]; grade?: string; icon?: ReactNode; actions?: ReactNode; back?: ReactNode;
}) {
  const t = grade ? tone(grade) : null;
  return (
    <header className="dk-head">
      {back && <div className="dk-back">{back}</div>}
      <div className="dk-head-row">
        {grade && t && <span className="dk-grade" style={{ color: t.ink, background: t.tint, borderColor: t.ink + "2E" }} aria-label={`Grade ${grade}`}>{grade}</span>}
        {icon && <span className="dk-head-ic" aria-hidden>{icon}</span>}
        <div className="dk-head-id">
          <h1>{title}</h1>
          {sub && sub.filter(Boolean).length > 0 && <p>{sub.filter(Boolean).map((s, i) => <span key={i}>{s}</span>)}</p>}
        </div>
        {actions && <div className="dk-head-act">{actions}</div>}
      </div>
    </header>
  );
}

export function Stats({ children, n }: { children: ReactNode; n?: number }) {
  return <div className="dk-stats" style={n ? { gridTemplateColumns: `repeat(${n}, minmax(0, 1fr))` } : undefined}>{children}</div>;
}

/** One stat card: icon and label, a big number with an optional "of N", a note, and an optional bar or badge. */
export function Stat({ icon, label, value, of, note, badge, bar, children, mono }: {
  icon?: ReactNode; label: string; value: ReactNode; of?: ReactNode; note?: ReactNode; badge?: ReactNode;
  bar?: { pct: number; colour?: string } | { segs: [number, string][] }; children?: ReactNode; mono?: boolean;
}) {
  return (
    <section className="dk-stat">
      <div className="dk-stat-l">{icon}<span>{label}</span></div>
      <div className="dk-stat-v"><b className="num">{value}</b>{of != null && <span>{of}</span>}{badge && <span className="dk-stat-b">{badge}</span>}</div>
      {note && <p className={mono ? "mono" : ""}>{note}</p>}
      {children}
      {bar && ("segs" in bar ? <SegBar segs={bar.segs} /> : <div className="dk-bar"><i style={{ width: `${Math.max(0, Math.min(100, bar.pct))}%`, background: bar.colour || "#B23A26" }} /></div>)}
    </section>
  );
}

export function SegBar({ segs }: { segs: [number, string][] }) {
  const total = segs.reduce((a, [n]) => a + n, 0);
  return (
    <div className="dk-segbar" aria-hidden>
      {total ? segs.filter(([n]) => n > 0).map(([n, c], i) => <i key={i} style={{ flexGrow: n, background: c }} />) : <i style={{ flexGrow: 1, background: "#EDEDEB" }} />}
    </div>
  );
}

export const sevSegs = (by: Partial<Record<Severity, number>>): [number, string][] => SEVERITIES.map((s) => [by[s] || 0, SEV_COLOUR[s]]);

/** A white card with an optional icon header: title, subtitle and something on the right. */
export function Card({ icon, title, sub, right, children, className = "", flush, as = "section", id }: {
  icon?: ReactNode; title?: ReactNode; sub?: ReactNode; right?: ReactNode; children?: ReactNode; className?: string; flush?: boolean; as?: "section" | "nav" | "div"; id?: string;
}) {
  const Tag = as;
  return (
    <Tag className={`dk-card ${flush ? "flush" : ""} ${className}`} id={id}>
      {title && <CardHead icon={icon} title={title} sub={sub} right={right} />}
      {children}
    </Tag>
  );
}

export function CardHead({ icon, title, sub, right }: { icon?: ReactNode; title: ReactNode; sub?: ReactNode; right?: ReactNode }) {
  return (
    <div className="dk-ch">
      {icon && <span className="dk-ch-ic" aria-hidden>{icon}</span>}
      <div className="dk-ch-t"><h2>{title}</h2>{sub && <p>{sub}</p>}</div>
      {right && <div className="dk-ch-r">{right}</div>}
    </div>
  );
}

/** A card whose body opens on demand. */
export function Fold({ icon, title, sub, right, children, className = "", defaultOpen }: {
  icon?: ReactNode; title: ReactNode; sub?: ReactNode; right?: ReactNode; children: ReactNode; className?: string; defaultOpen?: boolean;
}) {
  return (
    <details className={`dk-card dk-fold ${className}`} open={defaultOpen}>
      <summary>
        {icon && <span className="dk-ch-ic" aria-hidden>{icon}</span>}
        <div className="dk-ch-t"><h2>{title}</h2>{sub && <p>{sub}</p>}</div>
        {right && <div className="dk-ch-r">{right}</div>}
        <span className="dk-cv" aria-hidden><I.chev /></span>
      </summary>
      <div className="dk-fold-body">{children}</div>
    </details>
  );
}

/** Small rounded label. Tones: neutral, sev-*, fail, warn, ok, qv, info, outline. */
export function Badge({ tone: t = "neutral", dot, icon, children, title }: { tone?: string; dot?: boolean; icon?: ReactNode; children: ReactNode; title?: string }) {
  return <span className={`dk-bdg b-${t}`} title={title}>{dot && <i aria-hidden />}{icon}{children}</span>;
}
export const SevBadge = ({ s }: { s: Severity }) => <Badge tone={`sev-${s}`} dot>{cap(s)}</Badge>;

export function Note({ children }: { children: ReactNode }) {
  return <p className="dk-note"><I.info />{children}</p>;
}

/** Previous / next pager with "1–25 of N things". */
export function Pager({ page, pages, total, per, noun, onPage }: { page: number; pages: number; total: number; per: number; noun: string; onPage: (p: number) => void }) {
  if (total === 0) return null;
  const a = page * per + 1, b = Math.min(total, (page + 1) * per);
  return (
    <div className="dk-pager">
      <span>{a}–{b} of {total} {noun}</span>
      {pages > 1 && (
        <div className="dk-pager-r">
          <button type="button" className="btn sm" disabled={page === 0} onClick={() => onPage(page - 1)}><I.left />Previous</button>
          <span className="num">{page + 1} / {pages}</span>
          <button type="button" className="btn sm" disabled={page >= pages - 1} onClick={() => onPage(page + 1)}>Next<I.right /></button>
        </div>
      )}
    </div>
  );
}

/** Pill tabs with counts, in the console style. */
export function Tabs<K extends string>({ value, onChange, items, label }: { value: K; onChange: (k: K) => void; items: [K, ReactNode, number?, ReactNode?][]; label: string }) {
  return (
    <div className="seg dk-tabs" role="tablist" aria-label={label}>
      {items.map(([k, l, n, ic]) => (
        <button key={k} type="button" role="tab" aria-selected={value === k} className={value === k ? "on" : ""} onClick={() => onChange(k)}>
          {ic}{l}{n != null && <span className="n">{n}</span>}
        </button>
      ))}
    </div>
  );
}
