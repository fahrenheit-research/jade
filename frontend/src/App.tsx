import { useEffect } from "react";
import { Link, Navigate, NavLink, Route, Routes, useLocation } from "react-router-dom";
import { Lockup } from "./components/brand";
import { Icon } from "./components/ui";
import { ProjectStrip } from "./components/ProjectStrip";
import Findings from "./pages/Findings";
import InventoryPage from "./pages/Inventory";
import Lock from "./pages/Lock";
import Overview from "./pages/Overview";
import Plan from "./pages/Plan";
import Reports from "./pages/Reports";
import Risk from "./pages/Risk";
import Settings from "./pages/Settings";
import Local from "./pages/Local";
import ApiAccess from "./pages/ApiAccess";
import { LockedPage } from "./components/Locked";
import Start from "./pages/Start";
import { useJade } from "./store";

function Top() {
  const { bundle, rec, scan, unlocked } = useJade();
  const loc = useLocation();
  const has = !!bundle || !!rec;
  const onStart = loc.pathname === "/";
  const nav = (to: string, label: string) => <NavLink to={to} className={({ isActive }) => (isActive ? "active" : "")}>{label}{!unlocked && to !== "/overview" ? <span className="navlock" aria-label="(full report)"><Icon.lock /></span> : null}</NavLink>;
  return (
    <header className="topbar">
      <div className="in">
        <Link to="/" className="brandlink" aria-label="Jade, new scan"><Lockup size={26} /></Link>
        {has && !onStart && !UTIL.includes(loc.pathname) && (
          <nav className="navtabs" aria-label="Results">
            {nav("/overview", "Overview")}
            {nav("/findings", "Findings")}
            {nav("/inventory", "Inventory")}
            {nav("/risk", "Risk")}
            {nav("/plan", "Plan")}
            {nav("/reports", "Reports")}
          </nav>
        )}
        <div className="right">
          {loc.pathname !== "/api-access" && <Link to="/api-access" className="btn ghost sm">API access</Link>}
          {onStart && has && !scan.running && <Link to="/overview" className="btn ghost sm">Last result <Icon.arrow /></Link>}
          {loc.pathname !== "/local" && <Link to="/local" className="btn sm">Run locally</Link>}
          {!onStart && <Link to="/" className="btn jade sm" aria-disabled={scan.running}>{scan.running ? "Scanning" : "New scan"}</Link>}
        </div>
      </div>
    </header>
  );
}

/** Results pages that carry the project strip. The free overview keeps its own readiness card. */
const STRIP = ["overview", "findings", "inventory", "risk", "plan", "reports"];

/** Pages outside a scan result: no tabs and no project strip. */
const UTIL = ["/local", "/settings", "/api-access"];

export default function App() {
  const { locked, toast } = useJade();
  const loc = useLocation();
  useEffect(() => { document.title = "Jade Console"; }, []);
  useEffect(() => { window.scrollTo({ top: 0 }); }, [loc.pathname]);
  if (locked === null) return <div className="boot" aria-busy="true" />;
  if (locked) return <Lock />;
  return (
    <>
      <Top />
      <div className="view" key={loc.pathname.split("/")[1] || "start"}>
        {STRIP.includes(loc.pathname.split("/")[1]) && !["/overview", "/inventory"].includes(loc.pathname) && <div className="pstrip-wrap"><ProjectStrip /></div>}
        <Routes location={loc}>
          <Route path="/" element={<Start />} />
          <Route path="/overview" element={<Need><Overview /></Need>} />
          <Route path="/findings" element={<Need full="findings"><Findings /></Need>} />
          <Route path="/findings/:fid" element={<Need full="findings"><Findings /></Need>} />
          <Route path="/inventory" element={<Need full="inventory"><InventoryPage /></Need>} />
          <Route path="/risk" element={<Need full="risk"><Risk /></Need>} />
          <Route path="/plan" element={<Need full="plan"><Plan /></Need>} />
          <Route path="/reports" element={<Need full="reports"><Reports /></Need>} />
          <Route path="/settings" element={<Settings />} />
          <Route path="/local" element={<Local />} />
          <Route path="/api-access" element={<ApiAccess />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </div>
      <footer className="foot">
        <span>Jade gives readiness assessment and guidance only.</span>
        <span className="row" style={{ gap: 16 }}><Link to="/local">Run Jade locally</Link><Link to="/api-access">API access</Link><Link to="/settings"><Icon.lock /> Access and model</Link><a href="/">About Jade</a><span>Fahrenheit Research</span></span>
      </footer>
      {toast && <div className="toast" role="status">{toast}</div>}
    </>
  );
}

/** Result routes. `full` names a section of the full report: without an unlocked bundle it shows the locked state. */
function Need({ children, full }: { children: React.ReactNode; full?: string }) {
  const { bundle, rec, hydrated } = useJade();
  if (!hydrated) return <div className="boot" aria-busy="true" />;
  if (!bundle && !rec) return <Navigate to="/" replace />;
  if (full && !bundle) return <LockedPage section={full} />;
  return <>{children}</>;
}
