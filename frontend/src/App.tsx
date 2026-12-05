import { useEffect } from "react";
import { Link, Navigate, Route, Routes, useLocation } from "react-router-dom";
import { Lockup } from "./components/brand";
import { Icon } from "./components/ui";
import { I } from "./components/kit";
import { Sidebar } from "./components/Shell";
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
  const { bundle, rec, scan } = useJade();
  const loc = useLocation();
  const has = !!bundle || !!rec;
  const onStart = loc.pathname === "/";
  return (
    <header className="topbar">
      <div className="in">
        <Link to="/" className="brandlink" aria-label="Jade, new scan"><Lockup size={26} /></Link>
        <div className="right">
          {onStart ? <>
            <nav className="tb-links" aria-label="Console">
              <Link to="/local" aria-label="Run locally"><I.server /><span>Run locally</span></Link>
              <Link to="/api-access" aria-label="API access"><I.key /><span>API access</span></Link>
              <Link to="/settings" aria-label="Settings"><I.filters /><span>Settings</span></Link>
            </nav>
            {has && !scan.running && <Link to="/overview" className="btn dark sm tb-dash"><I.grid />Open dashboard</Link>}
          </> : <>
            {loc.pathname !== "/api-access" && <Link to="/api-access" className="btn ghost sm">API access</Link>}
            {loc.pathname !== "/local" && <Link to="/local" className="btn sm">Run locally</Link>}
            <Link to="/" className="btn jade sm" aria-disabled={scan.running}>{scan.running ? "Scanning" : "New scan"}</Link>
          </>}
        </div>
      </div>
    </header>
  );
}


export default function App() {
  const { locked, toast } = useJade();
  const loc = useLocation();
  useEffect(() => { document.title = "Jade Console"; }, []);
  useEffect(() => { window.scrollTo({ top: 0 }); }, [loc.pathname]);
  if (locked === null) return <div className="boot" aria-busy="true" />;
  if (locked) return <Lock />;
  const onStart = loc.pathname === "/";
  const section = loc.pathname.split("/")[1];
  const routes = (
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
  );
  const toastEl = toast && <div className="toast" role="status">{toast}</div>;
  if (onStart) {
    return (
      <>
        <Top />
        <div className="view" key="start">{routes}</div>
        <footer className="foot">
          <span>Jade gives readiness assessment and guidance only.</span>
          <span className="row" style={{ gap: 16 }}><Link to="/local">Run Jade locally</Link><Link to="/api-access">API access</Link><Link to="/settings"><Icon.lock /> Access and model</Link><a href="/">About Jade</a><span>Fahrenheit Research</span></span>
        </footer>
        {toastEl}
      </>
    );
  }
  return (
    <div className="shell">
      <Sidebar />
      <div className="shell-main">
        <div className="view" key={section}>
          {routes}
        </div>
        <footer className="shell-foot">Jade gives readiness assessment and guidance only. Fahrenheit Research.</footer>
      </div>
      {toastEl}
    </div>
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
