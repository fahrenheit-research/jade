import { ReactNode, useState } from "react";
import { createPortal } from "react-dom";
import { JadeMark } from "./brand";
import { Badge, I, PageTitle } from "./kit";
import { Link } from "react-router-dom";
import { mockPayActive } from "../mockpay";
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
function GhostTable({ rows = 6 }: { rows?: number }) {
  const widths = [56, 44, 50, 38, 48, 42, 52, 36];
  return (
    <div className="ghosttbl" aria-hidden>
      <div className="gt-h"><i className="d" /><i className="b" style={{ width: "46%" }} /><i className="s" /><i className="t" /></div>
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="gt-r"><i className="d" /><i className="b" style={{ width: `${widths[i % widths.length]}%` }} /><i className="p" /><i className="t" /></div>
      ))}
    </div>
  );
}

const SEC_ICON: Record<string, ReactNode> = { findings: <I.list />, inventory: <I.box />, libraries: <I.layers />, certificates: <I.cert />, risk: <I.target />, plan: <I.plan />, reports: <I.file /> };

export function LockedCard({ section, count, className = "" }: { section: string; count?: string; className?: string }) {
  const s = SECTIONS[section] || { title: section, body: "", rows: 4 };
  return (
    <section className={`dk-card lk-card ${className}`}>
      <div className="lk-top"><span className="lk-ic" aria-hidden>{SEC_ICON[section] || <I.lock />}</span><h3>{s.title}</h3><Badge tone="outline" icon={<I.lock />}>Locked</Badge></div>
      <p>{s.body}</p>
      {count && <p className="lk-count"><I.list />{count}</p>}
    </section>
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
  // Wording follows the common hosted-checkout pattern: this button only opens Stripe's page, where the
  // buyer actually pays, so it says "Continue to checkout" rather than "Pay" or "Buy".
  const label = payState === "starting" ? "Opening secure checkout"
    : payState === "confirming" ? "Confirming your payment"
    : "Continue to checkout";
  return (
    <section className={`dk-card dk-unlock ${compact ? "compact" : ""}`} aria-label="Unlock the full report">
      <span className="lk-ic pro" aria-hidden><I.lock /></span>
      <div className="u-main">
        <Badge tone="ok">Full report</Badge>
        <h2>Unlock the full report: every finding, fix and plan</h2>
        <ul className="u-list">
          {["All findings with fixes and patches", "Cryptographic inventory and CBOM", "Library upgrade path", "Migration plan", "Board and engineering PDFs"].map((t) => (
            <li key={t}><svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden><path d="M5 12.5 10 17.5 19 7" /></svg>{t}</li>
          ))}
        </ul>
      </div>
      <div className="u-side">
        {mockPayActive && <span className="dk-bdg b-warn"><i />Mock payment · local only</span>}
        {price && <p className="u-price"><b>{price.display}</b><span>this scan</span></p>}
        {payments
          ? <>
              <button className={`btn dark u-pay ${payState ? "is-busy" : ""}`} onClick={buy} disabled={!rec || payState !== ""} aria-describedby="u-soon" aria-busy={!!payState}>
                {payState ? <span className="u-spin" aria-hidden /> : null}
                <span>{label}</span>
                {!payState && <I.arrow />}
              </button>
              <p className={`u-stripe ${payState === "starting" ? "go" : ""}`} aria-live="polite">
                <I.lock /><span>{payState === "starting" ? "Redirecting to Stripe" : "Secure payment by Stripe"}</span>
                {payState === "starting" && <i className="u-dots" aria-hidden><b /><b /><b /></i>}
              </p>
            </>
          : <button className="btn dark" onClick={() => setSoon(true)} aria-describedby="u-soon">Unlock full report<I.arrow /></button>}
        <p id="u-soon" className="u-soon" aria-live="polite">
          {payments
            ? "One payment, one report. It unlocks this scan in this browser for a year."
            : soon ? "Online payment is coming soon. Until then, Fahrenheit Research can unlock a report for you." : "Online payment is coming soon."}
        </p>
        {!open && rec && teamUnlockOn && <button type="button" className="dk-link u-team-btn" onClick={() => setOpen(true)}><I.users />Team unlock</button>}
        {err && !open && <p className="xs err-text">{err}</p>}
      </div>
      {open && (
        <form className="u-team2" onSubmit={go}>
          <label htmlFor="u-pin">Team unlock for this scan</label>
          <div className="u-team-row">
            <input id="u-pin" type="password" inputMode="numeric" autoComplete="off" placeholder="Team PIN" value={pin} onChange={(e) => setPin(e.target.value)} autoFocus />
            <button className="btn dark" disabled={busy || !pin.trim()}>{busy ? "Unlocking" : "Unlock"}</button>
            <button type="button" className="btn icon" aria-label="Close team unlock" onClick={() => { setOpen(false); setErr(""); }}><Icon.close /></button>
          </div>
          {err && <p className="xs err-text">{err}</p>}
        </form>
      )}
    </section>
  );
}

export function LockedPage({ section }: { section: string }) {
  const s = SECTIONS[section] || SECTIONS.findings;
  const { rec } = useJade();
  return (
    <div className="page dk">
      <PageTitle back={<Link to="/overview"><I.back />Back to the summary</Link>} icon={SEC_ICON[section] || <I.lock />} title={s.title}
        sub={[rec?.free.scope.name.replace(/ \(sample\)$/, ""), s.body]} actions={<Badge tone="outline" icon={<I.lock />}>Locked for this scan</Badge>} />
      <div className="dk-card lk-ghost">
        <GhostTable rows={6} />
        <span className="lk-over"><Badge tone="outline" icon={<I.lock />}>Part of the full report</Badge></span>
      </div>
      <UnlockPanel compact />
    </div>
  );
}

/**
 * Full-screen hand-off while the browser leaves for Stripe, and again while a returning payment is
 * confirmed. The buyer sees where they are going, what they are paying for, and that something is
 * happening, instead of a page that seems to freeze for a moment.
 */
export function PayHandoff() {
  const { payState, price } = useJade();
  if (!payState) return null;
  const going = payState === "starting";
  return createPortal(
    <div className={`ph ${going ? "go" : "back"}`} role="status" aria-live="assertive">
      <div className="ph-card">
        <div className="ph-hero" aria-hidden>
          <div className="ph-path" aria-hidden>
            <span className={`ph-node ph-mark ${going ? "" : "ph-target"}`}><JadeMark size={22} />{!going && <><i className="ph-ring" /><i className="ph-ring r2" /></>}</span>
            <span className="ph-line"><i /><i /><i /></span>
            <span className={`ph-node ph-dest ${going ? "ph-target" : ""}`}>
              <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                <rect x="5" y="10.5" width="14" height="9.5" rx="2.2" />
                <path className="ph-shackle" d="M8 10.5V8a4 4 0 0 1 8 0v2.5" />
                <circle cx="12" cy="15.2" r="1.1" fill="currentColor" stroke="none" />
              </svg>
              {going && <><i className="ph-ring" /><i className="ph-ring r2" /></>}
            </span>
          </div>
        </div>
        <h2>{going ? "Taking you to secure checkout" : "Confirming your payment"}</h2>
        <p>{going
          ? "You will pay on Stripe. Your card details never touch Jade."
          : "Checking the payment with Stripe. This takes a moment."}</p>
        <div className="ph-item">
          <span>Jade full report</span>
          <b>{price?.display ?? ""}</b>
        </div>
        <div className="ph-bar" aria-hidden><i /></div>
        <p className="ph-foot"><I.lock />{going ? "Secure payment by Stripe" : "Keep this tab open"}</p>
      </div>
    </div>,
    document.body,
  );
}
