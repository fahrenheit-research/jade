import { useState } from "react";
import { Link } from "react-router-dom";
import { useJade } from "../store";
import { Icon } from "./ui";

/** What each locked part of the full report holds, in the words used on the free view. */
export const SECTIONS: Record<string, { title: string; body: string; rows: number }> = {
  findings: { title: "All findings", body: "Every finding with its file and line, explanation, suggested fix and patch, with filters and status tracking.", rows: 6 },
  inventory: { title: "Cryptographic inventory and CBOM", body: "Every algorithm, key, protocol and certificate in one inventory, exportable as CycloneDX 1.6.", rows: 5 },
  libraries: { title: "Library upgrade path", body: "Each cryptographic library with the version that adds ML-KEM and ML-DSA, and the source for it.", rows: 4 },
  certificates: { title: "Certificate inventory", body: "Certificates logged for the domain and its subdomains: issuers, key families, wildcards and expiries.", rows: 4 },
  risk: { title: "Risk by system", body: "Harvest-now-decrypt-later exposure, data lifetime and Mosca's inequality for each system.", rows: 5 },
  plan: { title: "Migration plan and timelines", body: "A four-phase plan with steps, effort and the published reference dates for each phase.", rows: 4 },
  reports: { title: "Board and engineering PDFs", body: "A two-page board report and a full engineering report, plus the scan data as JSON.", rows: 3 },
};

/** Decorative placeholder lines (no real data): they suggest the shape of the locked content. */
function Ghost({ rows = 4, tall }: { rows?: number; tall?: boolean }) {
  const widths = [92, 74, 86, 63, 80, 70, 88, 58];
  return (
    <div className={`ghostrows ${tall ? "tall" : ""}`} aria-hidden>
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="g-row">
          <i className="g-dot" style={{ background: ["#B23A26", "#C8643B", "#D9A52B", "#9AA59C", "#2C6C44"][i % 5] }} />
          <i className="g-bar" style={{ width: `${widths[i % widths.length]}%` }} />
          <i className="g-pill" />
        </div>
      ))}
    </div>
  );
}

export function LockedCard({ section, count, className = "c4" }: { section: string; count?: string; className?: string }) {
  const s = SECTIONS[section] || { title: section, body: "", rows: 4 };
  return (
    <div className={`card locked ${className}`}>
      <div className="ttl"><h3>{s.title}</h3><span className="chip neutral lockchip"><Icon.lock /> Full report</span></div>
      <p className="small muted">{s.body}</p>
      {count && <p className="lock-count num">{count}</p>}
      <Ghost rows={s.rows} />
    </div>
  );
}

/** The single call to action on a free view: buy this one scan's full report, or, where the team has
 * its own unlock PIN, open it by hand for a demonstration or a directly invoiced customer. */
export function UnlockPanel({ compact }: { compact?: boolean }) {
  const { teamUnlock, buyUnlock, payments, teamUnlockOn, price, payState, rec, say } = useJade();
  const [open, setOpen] = useState(false);
  const [soon, setSoon] = useState(false);
  const [pin, setPin] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  async function go(e: React.FormEvent) {
    e.preventDefault();
    if (!pin.trim()) return;
    setBusy(true); setErr("");
    try { await teamUnlock(pin.trim()); setPin(""); say("Full report unlocked for this scan."); }
    catch (x: any) { setErr(x.message || "That did not work."); }
    finally { setBusy(false); }
  }
  async function buy() {
    setErr("");
    try { await buyUnlock(); }
    catch (x: any) { setErr(x.message || "We could not start the payment just now."); }
  }
  const label = payState === "starting" ? "Taking you to Stripe"
    : payState === "confirming" ? "Confirming your payment"
    : price ? `Unlock the full report for ${price.display}` : "Unlock the full report";
  return (
    <section className={`unlock ${compact ? "compact" : ""}`} aria-label="Unlock the full report">
      <div className="u-tex" aria-hidden />
      <div className="u-body">
        <span className="eyebrow plain">Full report</span>
        <h2>Unlock the full report</h2>
        <p>All findings with fixes and patches, the cryptographic inventory and CBOM, the library upgrade path, the migration plan and the board and engineering PDFs.</p>
        <div className="u-actions">
          {payments
            ? <button className="btn primary lg" onClick={buy} disabled={!rec || payState !== ""} aria-describedby="u-soon">{label} <Icon.arrow /></button>
            : <button className="btn primary lg" onClick={() => setSoon(true)} aria-describedby="u-soon">Unlock the full report <Icon.arrow /></button>}
          {!open && rec && teamUnlockOn && <button className="linkbtn" onClick={() => setOpen(true)}>Team unlock</button>}
        </div>
        <p id="u-soon" className={`u-soon ${payments || soon ? "on" : ""}`} aria-live="polite">
          {payments
            ? "One payment, one report. It unlocks this scan in this browser for a year, and nothing is charged again."
            : soon ? "Online payment is coming soon. Until then, Fahrenheit Research can unlock a report for you." : "Online payment is coming soon."}
        </p>
        {err && !open && <p className="xs err-text">{err}</p>}
        {open && (
          <form className="u-team" onSubmit={go}>
            <label className="xs muted" htmlFor="u-pin">Team unlock for this scan</label>
            <div className="row" style={{ gap: 8, flexWrap: "nowrap" }}>
              <input id="u-pin" type="password" inputMode="numeric" autoComplete="off" placeholder="Team PIN" value={pin} onChange={(e) => setPin(e.target.value)} autoFocus />
              <button className="btn dark" disabled={busy || !pin.trim()}>{busy ? "Unlocking" : "Unlock"}</button>
              <button type="button" className="iconbtn" aria-label="Close team unlock" onClick={() => { setOpen(false); setErr(""); }}><Icon.close /></button>
            </div>
            {err && <p className="xs err-text">{err}</p>}
          </form>
        )}
      </div>
    </section>
  );
}

export function LockedPage({ section }: { section: string }) {
  const s = SECTIONS[section] || SECTIONS.findings;
  return (
    <div className="page">
      <div className="page-head">
        <div className="lead">
          <h2>{s.title}</h2>
          <p className="sub">{s.body}</p>
        </div>
        <Link to="/overview" className="btn ghost">Back to the summary</Link>
      </div>
      <div className="card locked big">
        <Ghost rows={8} tall />
        <div className="lock-over"><span className="lock-badge"><Icon.lock /></span><b>Part of the full report</b></div>
      </div>
      <UnlockPanel compact />
    </div>
  );
}
