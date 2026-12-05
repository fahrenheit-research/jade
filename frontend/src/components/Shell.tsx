import { ReactNode } from "react";
import { Link, NavLink, useLocation } from "react-router-dom";
import { Lockup, tone } from "./brand";
import { DownloadCardButton } from "./ReadinessCard";
import { cardFor, initials, scanId } from "./scanId";
import { Icon } from "./ui";
import { useJade } from "../store";

const svg = (body: ReactNode) => () => (
  <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden>{body}</svg>
);
export const NavIcon = {
  scan: svg(<><path d="M4 8V6a2 2 0 0 1 2-2h2M16 4h2a2 2 0 0 1 2 2v2M20 16v2a2 2 0 0 1-2 2h-2M8 20H6a2 2 0 0 1-2-2v-2" /><rect x="8.5" y="8.5" width="7" height="7" rx="1.2" /></>),
  overview: svg(<><path d="M3.5 16a8.5 8.5 0 1 1 17 0" /><path d="M12 16l4-5" /><path d="M3.5 16h17" /></>),
  findings: svg(<><path d="M4 6.5l1.2 1.2L7.5 5.4M4 12.5l1.2 1.2 2.3-2.3M4 18.5l1.2 1.2 2.3-2.3" /><path d="M11 6.5h9M11 12.5h9M11 18.5h9" /></>),
  inventory: svg(<><path d="M12 3 20 7.5v9L12 21l-8-4.5v-9L12 3Z" /><path d="M4 7.5 12 12l8-4.5M12 12v9" /></>),
  risk: svg(<><circle cx="12" cy="12" r="8.5" /><circle cx="12" cy="12" r="4.5" /><circle cx="12" cy="12" r="1" fill="currentColor" /></>),
  plan: svg(<><circle cx="5.5" cy="12" r="2.2" /><rect x="15" y="3.5" width="5.5" height="5" rx="1.2" /><rect x="15" y="15.5" width="5.5" height="5" rx="1.2" /><path d="M7.7 12h3.8M11.5 12V7.5c0-.8.7-1.5 1.5-1.5h2M11.5 12v4.5c0 .8.7 1.5 1.5 1.5h2" /></>),
  reports: svg(<><path d="M14 3.5H7a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8.5l-5-5Z" /><path d="M14 3.5v5h5M8.5 13h7M8.5 16.5h5" /></>),
  local: svg(<><rect x="3.5" y="4" width="17" height="6.5" rx="1.5" /><rect x="3.5" y="13.5" width="17" height="6.5" rx="1.5" /><path d="M7 7.25h.01M7 16.75h.01" /></>),
  key: svg(<><circle cx="8" cy="15.5" r="4.5" /><path d="M11.2 12.3 19.5 4M16 7.5l2.5 2.5" /></>),
  settings: svg(<><path d="M4 7h10M18 7h2M4 17h4M12 17h8" /><circle cx="16" cy="7" r="2" /><circle cx="10" cy="17" r="2" /></>),
  chevron: svg(<path d="m6 9 6 6 6-6" />),
};

/** Left rail for every page outside Start: new scan, the scan on screen, the results sections and the utility pages. */
export function Sidebar() {
  const { bundle, derived, rec, scan, unlocked } = useJade();
  const loc = useLocation();
  const id = scanId(bundle, derived, rec);
  const open = bundle ? bundle.findings.filter((f) => ["open", "needs_review"].includes(f.status)).length : rec?.free.scope.findings;
  const t = id?.grade ? tone(id.grade) : null;
  const item = (to: string, label: string, Ic: () => JSX.Element, extra?: ReactNode) => (
    <NavLink to={to} className={({ isActive }) => `sb-item ${isActive || (to === "/findings" && loc.pathname.startsWith("/findings")) ? "on" : ""}`}>
      <Ic /><span>{label}</span>{extra}
    </NavLink>
  );
  const lock = (to: string) => (!unlocked && to !== "/overview" ? <span className="sb-lock" aria-label="(full report)"><Icon.lock /></span> : null);
  return (
    <aside className="sidebar" aria-label="Jade">
      <Link to="/" className="sb-brand" aria-label="Jade, new scan"><Lockup size={26} /></Link>
      <Link to="/" className="sb-new" aria-disabled={scan.running}><NavIcon.scan />{scan.running ? "Scanning" : "New scan"}</Link>
      {id && (
        <>
          <p className="sb-label">Current scan</p>
          <Link to="/overview" className="sb-scan" title={id.name}>
            <span className="av" aria-hidden>{initials(id.name)}</span>
            <b>{id.name}</b>
            {id.grade && t && <span className="gr" style={{ color: t.ink, background: t.tint }} aria-label={`Grade ${id.grade}`}>{id.grade}</span>}
          </Link>
          <nav className="sb-nav" aria-label="Results">
            {item("/overview", "Overview", NavIcon.overview)}
            {item("/findings", "Findings", NavIcon.findings, lock("/findings") || (open != null ? <span className="sb-count">{open}</span> : null))}
            {item("/inventory", "Inventory", NavIcon.inventory, lock("/inventory"))}
            {item("/risk", "Risk", NavIcon.risk, lock("/risk"))}
            {item("/plan", "Plan", NavIcon.plan, lock("/plan"))}
            {item("/reports", "Reports", NavIcon.reports, lock("/reports"))}
          </nav>
        </>
      )}
      <nav className="sb-util" aria-label="More">
        {item("/local", "Run locally", NavIcon.local)}
        {item("/api-access", "API access", NavIcon.key)}
        {item("/settings", "Settings", NavIcon.settings)}
      </nav>
    </aside>
  );
}

const fmtDate = (d: Date) => d.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });

/** Identity row at the top of each results page: grade tile, name, kind, date and size, with the card download and Reports. */
export function PageHead() {
  const { bundle, derived, rec } = useJade();
  const id = scanId(bundle, derived, rec);
  if (!id) return null;
  const t = id.grade ? tone(id.grade) : null;
  return (
    <header className="phead">
      <span className={`phead-grade ${id.grade ? "" : "skel"}`} style={t ? { color: t.ink, background: t.tint, borderColor: t.ink + "33" } : undefined} aria-label={id.grade ? `Grade ${id.grade}` : "Grading"}>{id.grade || ""}</span>
      <div className="phead-id">
        <h1 title={id.name}>{id.name}</h1>
        <p>{[id.kind, id.date ? fmtDate(id.date) : "", id.size].filter(Boolean).join(" · ")}</p>
      </div>
      <div className="phead-act">
        {bundle && id.grade && id.score != null && <DownloadCardButton data={cardFor(bundle, id.grade, id.score)} className="btn" label="Download card" />}
        <Link to="/reports" className="btn dark">Reports</Link>
      </div>
    </header>
  );
}
