import { useState } from "react";
import { shortModel } from "../api";
import { useJade } from "../store";

export default function Plan() {
  const { bundle, info, regeneratePlan, say, timelines } = useJade();
  const [busy, setBusy] = useState(false);
  const plan = bundle!.plan;
  const keyOk = !!info?.model.key_configured;
  async function regen() {
    setBusy(true);
    try { await regeneratePlan(keyOk); say("Migration plan regenerated"); } catch (e: any) { say(e.message); } finally { setBusy(false); }
  }
  const by = plan?.generated_by || "";
  const byModel = !by.startsWith("Jade rules");
  return (
    <div className="page">
      <div className="page-head">
        <div className="lead">
          <span className="eyebrow">Migration plan</span>
          <h1>{bundle!.project.name}</h1>
          <p className="sub">Four phases built from the open findings. Jade decides which work goes where; {keyOk ? "the model writes the narrative within guard rails." : "the narrative is Jade's own guidance while the model is not connected."}</p>
        </div>
        <button className="btn" disabled={busy} onClick={regen}>{busy ? "Writing the plan" : keyOk ? "Regenerate with the model" : "Regenerate"}</button>
      </div>
      {!plan ? <div className="card empty">No plan yet.</div> : (
        <>
          <div className="plan">
            {plan.phases.map((ph, i) => {
              const n = ph.steps.reduce((a, s) => a + s.finding_count, 0);
              return (
                <div key={ph.key} className="phase">
                  <div className="head tex-seigaiha">
                    <div className="row" style={{ justifyContent: "space-between", alignItems: "flex-start" }}>
                      <span className="no">{String(i + 1).padStart(2, "0")}</span>
                      <span className="chip neutral">{ph.window}</span>
                    </div>
                    <h2 style={{ marginTop: 10 }}>{ph.name}</h2>
                    <div className="brush short" style={{ margin: "8px 0", opacity: .5 }} />
                    <p className="small" style={{ color: "var(--body)" }}>{ph.summary}</p>
                    <p className="mono xs muted" style={{ marginTop: 10 }}>{n} findings · {ph.steps.length} steps</p>
                    {(timelines?.by_phase[ph.key] || []).length > 0 && (
                      <div className="refline">{timelines!.by_phase[ph.key].map((t) => <p key={t}>{t}</p>)}</div>
                    )}
                  </div>
                  {ph.steps.length === 0 && <div className="step small muted">Nothing to do in this phase.</div>}
                  {ph.steps.map((s) => (
                    <div key={s.key} className="step">
                      <h4>{s.title}</h4>
                      <p>{s.detail}</p>
                      <div className="meta">
                        <span className="chip neutral">{s.finding_count} findings</span>
                        <span className={`chip ${s.effort === "L" ? "blush" : s.effort === "M" ? "amber" : "ok"}`}>Effort {s.effort}</span>
                        {s.written_by === "model" && <span className="chip blue">Model text</span>}
                      </div>
                      <p className="mono xs muted" style={{ marginTop: 8, overflowWrap: "anywhere" }}>{s.systems.slice(0, 4).join(", ")}{s.systems.length > 4 ? ` +${s.systems.length - 4}` : ""}</p>
                    </div>
                  ))}
                </div>
              );
            })}
          </div>
          {timelines && (
            <section className="card timelines reveal" aria-labelledby="tl-h">
              <div className="ttl">
                <h3 id="tl-h">Reference timelines</h3>
                <span className="chip neutral">Checked {new Date(timelines.verified_on).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric" })}</span>
              </div>
              <p className="small muted" style={{ maxWidth: 760 }}>{timelines.note}</p>
              <div className="tl-grid">
                {timelines.sources.map((src) => (
                  <div key={src.id} className="tl-src">
                    <h4>{src.name}</h4>
                    <p className="xs muted">{src.status} · <a href={src.url} target="_blank" rel="noreferrer">Source</a></p>
                    <ol>
                      {src.milestones.map((m) => (
                        <li key={m.label}><span className="d num">{m.date}</span><span><b>{m.label}</b><span className="xs muted" style={{ display: "block" }}>{m.detail}</span></span></li>
                      ))}
                    </ol>
                  </div>
                ))}
              </div>
            </section>
          )}
          <p className="xs muted" style={{ marginTop: 16 }}>Narrative by {byModel ? <span className="mono">{shortModel(by.split(" via ")[0])}</span> : by}. Readiness guidance only.</p>
        </>
      )}
    </div>
  );
}
