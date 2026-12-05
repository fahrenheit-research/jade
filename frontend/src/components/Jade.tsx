import { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { JadeFree, JadeResult } from "../api";
import { downloadText, useJade } from "../store";
import { Icon, Sev } from "./ui";

const OFFLINE = "Jade's model is offline right now, so these results come from the rule checks only. The grade, findings and reports are complete; Jade's own analysis is added when the model is online.";

function Calls({ calls }: { calls: { label?: string; ok?: boolean; seconds?: number; tokens?: number }[] }) {
  if (!calls?.length) return null;
  return (
    <div className="jade-calls">
      {calls.map((c, i) => (
        <div key={i} className="jc"><span className={`dot ${c.ok ? "ok" : "bad"}`} /><span className="l">{c.label}</span><span className="num xs">{c.ok ? `${c.seconds ?? 0} s` : "no answer"}</span></div>
      ))}
    </div>
  );
}

/** Small model status line used on the start screen and in progress. */
export function JadeStatus() {
  const { info } = useJade();
  const j = info?.jade;
  if (!j) return null;
  return <span className={`chip ${j.online ? "ok" : "amber"}`} title={j.online ? "Jade v1 is answering." : OFFLINE}><span className="dot" />{j.online ? "Jade v1 model online" : "Model offline: rule-based results"}</span>;
}

/** Free view: what Jade did on this scan and its plain-English explanation of the top risks. */
export function JadeFreeCard({ j }: { j?: JadeFree }) {
  if (!j || !j.online) {
    return (
      <div className="card c12 jade-card off">
        <div className="ttl"><h3>Jade model analysis</h3><span className="chip amber"><span className="dot" />Model offline</span></div>
        <p className="small">{j?.notice || OFFLINE}</p>
      </div>
    );
  }
  const c = j.counts || ({} as any);
  return (
    <div className="card c12 jade-card">
      <div className="ttl"><h3>Jade model analysis</h3><span className="chip ok"><span className="dot" />Jade v1 · {j.seconds ?? 0} s</span></div>
      <div className="jade-stats">
        {([["Found by Jade", c.jade_findings], ["Agreed with the rules", c.both], ["Only Jade", c.jade_only], ["Set aside by the grounding check", c.ungrounded_dropped]] as [string, number][]).map(([k, v]) => (
          <div key={k} className="stat"><span className="v num">{v ?? 0}</span><span className="k xs">{k}</span></div>
        ))}
      </div>
      {j.explained?.length ? (
        <div className="jade-expl">
          {j.explained.map((e) => (
            <div key={e.id} className="je">
              <div className="row" style={{ gap: 8, justifyContent: "space-between", flexWrap: "nowrap" }}><b className="small">{e.title}</b><Sev s={e.severity as any} /></div>
              <div className="xs muted path">{e.file}:{e.line}</div>
              <p className="small">{e.text}</p>
            </div>
          ))}
        </div>
      ) : null}
      <p className="xs muted" style={{ marginTop: 12 }}>Explanations are written by Jade v1 and are readiness guidance only. The rule checks stay the ground truth for the grade. Jade's own findings, its CBOM{j.cbom_valid ? " (valid CycloneDX 1.6)" : ""}, the harvest-now-decrypt-later ranking{j.patch ? " and a drafted patch" : ""} are in the full report.</p>
    </div>
  );
}

/** Full view: everything Jade produced, beside the rule results. */
export function JadeFullCard({ j }: { j?: JadeResult }) {
  const [open, setOpen] = useState<string | null>(null);
  if (!j || !j.online) {
    return (
      <div className="card c12 jade-card off">
        <div className="ttl"><h3>Jade model analysis</h3><span className="chip amber"><span className="dot" />Model offline</span></div>
        <p className="small">{j?.notice || OFFLINE}</p>
      </div>
    );
  }
  const c = j.counts;
  const both = j.agreement.filter((r) => r.source === "both");
  const only = j.agreement.filter((r) => r.source === "jade");
  return (
    <div className="card c12 jade-card">
      <div className="ttl"><h3>Jade model analysis</h3><span className="chip ok"><span className="dot" />Jade v1 · {j.seconds} s</span></div>
      <div className="jade-stats">
        {([["Rule findings", c.rule_findings], ["Found by Jade", c.jade_findings], ["Agreed", c.both], ["Only Jade", c.jade_only], ["Grounding check removed", c.ungrounded_dropped]] as [string, number][]).map(([k, v]) => (
          <div key={k} className="stat"><span className="v num">{v ?? 0}</span><span className="k xs">{k}</span></div>
        ))}
      </div>
      {j.explained?.length ? (
        <div className="jade-expl">
          {j.explained.map((e) => (
            <div key={e.id} className="je">
              <div className="row" style={{ gap: 8, justifyContent: "space-between", flexWrap: "nowrap" }}><b className="small">{e.title}</b><Sev s={e.severity as any} /></div>
              <div className="xs muted path">{e.file}:{e.line}</div>
              <p className="small">{e.text}</p>
            </div>
          ))}
        </div>
      ) : null}
      <div className="jade-sections">
        <Section id="find" open={open} setOpen={setOpen} title={`Jade's findings (${both.length} agreed, ${only.length} only Jade)`}>
          <table className="jt"><thead><tr><th>Where</th><th>Algorithm</th><th>Severity</th><th>Source</th></tr></thead>
            <tbody>{[...both, ...only].slice(0, 300).map((r, i) => (
              <tr key={i}><td className="path">{r.file}:{r.line}</td><td>{r.algorithm}{r.key_size ? `-${r.key_size}` : ""}</td><td>{r.jade_severity || r.severity}</td><td>{r.source === "both" ? "Rules and Jade" : "Jade only"}</td></tr>
            ))}</tbody></table>
          <p className="xs muted">A Jade finding is kept only if its file was sent to Jade, its line lies inside the material sent and a cryptographic term appears within two lines ({c.ungrounded_dropped} removed by this check).</p>
        </Section>
        {j.cbom && (
          <Section id="cbom" open={open} setOpen={setOpen} title={`Jade's CBOM: ${j.cbom.present ? (j.cbom.valid ? "valid CycloneDX 1.6" : "not valid CycloneDX 1.6") : "not produced"}${j.cbom.components ? `, ${j.cbom.components.length} components` : ""}`}>
            {j.cbom.document && <button className="btn" onClick={() => downloadText(j.cbom!.document!, "jade-model.cbom.cdx.json", "application/json")}>Download Jade's CBOM</button>}
            <table className="jt"><thead><tr><th>Component</th><th>Type</th><th>Primitive</th><th>Quantum level</th></tr></thead>
              <tbody>{(j.cbom.components || []).slice(0, 200).map((x, i) => <tr key={i}><td>{x.name}</td><td>{x.assetType}</td><td>{x.primitive || ""}</td><td>{x.level ?? ""}</td></tr>)}</tbody></table>
          </Section>
        )}
        {j.hndl && j.hndl.ranking?.length > 0 && (
          <Section id="hndl" open={open} setOpen={setOpen} title={`Harvest-now-decrypt-later ranking (${j.hndl.ranking.length} systems)`}>
            <ol className="small">{j.hndl.ranking.map((r) => <li key={r.system}>{r.system}{r.score != null ? ` (score ${r.score})` : ""}</li>)}</ol>
            <p className="xs muted">Assumes data must stay confidential for {j.hndl.assumptions?.lifetime ?? 10} years and migration takes {j.hndl.assumptions?.migration ?? 3} years.</p>
          </Section>
        )}
        {j.patch && j.patch.found && (
          <Section id="patch" open={open} setOpen={setOpen} title={`Jade's draft patch for ${j.patch.target}`}>
            <pre className="diff">{j.patch.diff}</pre>
            <p className="xs muted">A draft for review. Test it before use.</p>
          </Section>
        )}
        {j.certificates && j.certificates.length > 0 && (
          <Section id="certs" open={open} setOpen={setOpen} title={`Jade's certificate inventory (${j.certificates.length})`}>
            <table className="jt"><thead><tr><th>Subject</th><th>Key</th><th>Quantum-vulnerable</th></tr></thead>
              <tbody>{j.certificates.map((x, i) => <tr key={i}><td>{x.subject_cn}</td><td>{x.key_algorithm}{x.key_size ? `-${x.key_size}` : ""}</td><td>{x.quantum_vulnerable ? "Yes" : "No"}</td></tr>)}</tbody></table>
          </Section>
        )}
        <Section id="calls" open={open} setOpen={setOpen} title="Model activity"><Calls calls={j.calls} /></Section>
      </div>
    </div>
  );
}

function Section({ id, open, setOpen, title, children }: { id: string; open: string | null; setOpen: (v: string | null) => void; title: string; children: React.ReactNode }) {
  const on = open === id;
  return (
    <div className={`jsec ${on ? "on" : ""}`}>
      <button className="jsec-h" aria-expanded={on} onClick={() => setOpen(on ? null : id)}><span>{title}</span><Icon.arrow /></button>
      {on && <div className="jsec-b">{children}</div>}
    </div>
  );
}

/** Dummy checkout. Test mode only: the card fields stay in this page and are never sent anywhere. */
export function Checkout({ onClose }: { onClose: () => void }) {
  const { payUnlock, applyUnlock, rec } = useJade();
  const [token, setToken] = useState<string | null>(null);
  const [opening, setOpening] = useState(false);
  async function finish() {
    if (token) { setOpening(true); try { await applyUnlock(token); } catch { /* the toast shows errors */ } }
    onClose();
  }
  const [stage, setStage] = useState<"form" | "paying" | "done" | "error">("form");
  const [card, setCard] = useState({ name: "", number: "4242 4242 4242 4242", exp: "12 / 34", cvc: "123" });
  const [err, setErr] = useState("");
  const [receipt, setReceipt] = useState("");
  useEffect(() => {
    const k = (e: KeyboardEvent) => { if (e.key === "Escape" && stage !== "paying") (stage === "done" ? finish() : onClose()); };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [stage, token]);
  async function pay(e: React.FormEvent) {
    e.preventDefault();
    setStage("paying"); setErr("");
    try {
      const [r] = await Promise.all([payUnlock(), new Promise((res) => setTimeout(res, 1800))]);
      setReceipt(r.receipt);
      setToken(r.unlock?.token || null);
      setCard({ name: "", number: "", exp: "", cvc: "" });
      setStage("done");
    } catch (x: any) { setErr(x.message || "That did not work."); setStage("error"); }
  }
  return createPortal(
    <div className="co-back" role="dialog" aria-modal="true" aria-label="Checkout" onClick={(e) => { if (e.target === e.currentTarget && stage !== "paying") (stage === "done" ? finish() : onClose()); }}>
      <div className="co">
        <div className="co-test"><b>Test mode:</b> no real payment is taken. Card details stay in this page and are never sent.</div>
        {stage === "done" ? (
          <div className="co-done">
            <span className="co-tick" aria-hidden>✓</span>
            <h2>Payment confirmed</h2>
            <p className="small">Jade Pro is active in this browser for the next 8 hours (test mode). Every scan you run now opens the full report.</p>
            <p className="xs muted mono">Receipt {receipt} · amount charged: none (test mode)</p>
            <button className="btn primary lg" onClick={finish} disabled={opening}>{opening ? "Opening the full report" : <>View the full report <Icon.arrow /></>}</button>
          </div>
        ) : (
          <div className="co-grid">
            <div className="co-plan">
              <span className="eyebrow plain">Plan</span>
              <h3>Jade Pro</h3>
              <p className="co-price"><b className="num">USD 49</b> <span className="xs muted">per month</span></p>
              <ul className="small">
                <li>Full findings with fixes and patches</li>
                <li>Cryptographic inventory and CBOM export</li>
                <li>Jade model analysis in full</li>
                <li>Risk by system and the migration plan</li>
                <li>Board and engineering PDF reports</li>
              </ul>
              {rec && <p className="xs muted">Unlocks: {rec.free.scope.name}</p>}
            </div>
            <form className="co-form" onSubmit={pay} autoComplete="off">
              <label>Name on card<input value={card.name} onChange={(e) => setCard({ ...card, name: e.target.value })} placeholder="Any name" autoComplete="off" name="jt-name" /></label>
              <label>Card number<input value={card.number} onChange={(e) => setCard({ ...card, number: e.target.value })} inputMode="numeric" autoComplete="off" name="jt-num" /></label>
              <div className="row" style={{ gap: 10, flexWrap: "nowrap" }}>
                <label style={{ flex: 1 }}>Expiry<input value={card.exp} onChange={(e) => setCard({ ...card, exp: e.target.value })} autoComplete="off" name="jt-exp" /></label>
                <label style={{ flex: 1 }}>CVC<input value={card.cvc} onChange={(e) => setCard({ ...card, cvc: e.target.value })} autoComplete="off" name="jt-cvc" /></label>
              </div>
              <p className="xs muted">Use the test card 4242 4242 4242 4242, or type anything. Nothing here leaves your browser.</p>
              {stage === "error" && <p className="xs err-text">{err}</p>}
              <button className="btn primary lg co-pay" disabled={stage === "paying"}>{stage === "paying" ? <><span className="co-spin" aria-hidden /> Processing payment</> : "Pay USD 49 (test)"}</button>
              <button type="button" className="linkbtn" onClick={onClose} disabled={stage === "paying"}>Cancel</button>
            </form>
          </div>
        )}
      </div>
    </div>,
    document.body,
  );
}
