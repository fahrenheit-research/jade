import { useState } from "react";
import { shortModel } from "../api";
import { useJade } from "../store";

const findings = (n: number) => `${n} ${n === 1 ? "finding" : "findings"}`;
const steps = (n: number) => `${n} ${n === 1 ? "step" : "steps"}`;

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
  const counts = (plan?.phases || []).map((ph) => ph.steps.reduce((a, st) => a + st.finding_count, 0));
  // phase windows read like "3 to 12 months"; the roadmap only draws when every window parses
  const parsed = (plan?.phases || []).map((ph) => /(\d+)\s*(?:to|-|–)\s*(\d+)\s*month/i.exec(ph.window));
  const spans = parsed.length && parsed.every(Boolean) ? parsed.map((m) => [Number(m![1]), Number(m![2])] as const) : null;
  const span = spans ? Math.max(12, Math.ceil(Math.max(...spans.map((x) => x[1])) / 6) * 6) : 36;
  const tick = span <= 36 ? 6 : 12;
  const ticks = Array.from({ length: Math.floor(span / tick) + 1 }, (_, i) => i * tick);
  return (
    <div className="page fr plan1">
      <div className="pl-head">
        <div>
          <h1>Migration plan</h1>
          <p>Four phases built from the open findings. Jade decides which work goes where; {keyOk ? "the model writes the narrative within guard rails." : "the narrative is Jade's own guidance while the model is not connected."}</p>
        </div>
        <button className="btn" disabled={busy} onClick={regen}>{busy ? "Writing the plan" : keyOk ? "Regenerate with the model" : "Regenerate"}</button>
      </div>
      {!plan ? <div className="card empty">No plan yet.</div> : (
        <>
          {spans && (
            <div className="pl-gantt" role="img" aria-label={plan.phases.map((ph) => `${ph.name}: ${ph.window}`).join("; ")}>
              <div /><div className="pl-ax">{ticks.map((m) => <span key={m} style={{ left: `${(m / span) * 100}%` }}>{m}</span>)}</div><div />
              {plan.phases.map((ph, i) => {
                const [a, b] = spans[i], narrow = (b - a) / span < 0.17;
                return (
                  <div className="pl-grow" key={ph.key}>
                    <div className="pl-gn"><b>{String(i + 1).padStart(2, "0")}</b>{ph.name}</div>
                    <div className="pl-gt">
                      <i className={`t${i % 4}`} style={{ left: `${(a / span) * 100}%`, width: `${((b - a) / span) * 100}%` }}>{!narrow && <em>{ph.window}</em>}</i>
                      {narrow && <em className="out" style={{ left: `calc(${(b / span) * 100}% + 10px)` }}>{ph.window}</em>}
                    </div>
                    <div className="pl-gc">{findings(counts[i])} · {steps(ph.steps.length)}</div>
                  </div>
                );
              })}
              <div /><div className="pl-unit">Months</div><div />
            </div>
          )}
          {plan.phases.map((ph, i) => (
            <section key={ph.key} className="pl-row" aria-labelledby={`ph-${ph.key}`}>
              <div className="pl-l">
                <span className="no">{String(i + 1).padStart(2, "0")}</span>
                <h2 id={`ph-${ph.key}`}>{ph.name}</h2>
                <span className="chip neutral">{ph.window}</span>
                <p>{ph.summary}</p>
                <p className="cnt">{findings(counts[i])} · {steps(ph.steps.length)}</p>
                {(timelines?.by_phase[ph.key] || []).length > 0 && (
                  <div className="refs">{timelines!.by_phase[ph.key].map((t) => <p key={t}>{t}</p>)}</div>
                )}
              </div>
              <div className="pl-steps">
                {ph.steps.length === 0 && <div className="pl-step empty-step">Nothing to do in this phase.</div>}
                {ph.steps.map((st) => (
                  <div key={st.key} className="pl-step">
                    <div>
                      <h4>{st.title}</h4>
                      <p>{st.detail}</p>
                    </div>
                    <div className="sm">
                      <span className="cnt">{findings(st.finding_count)}</span>
                      <span className={`eff e${st.effort}`}>Effort {st.effort}</span>
                      {st.written_by === "model" && <span className="chip blue">Model text</span>}
                      <span className="sys">{st.systems.slice(0, 4).join(", ")}{st.systems.length > 4 ? ` +${st.systems.length - 4}` : ""}</span>
                    </div>
                  </div>
                ))}
              </div>
            </section>
          ))}
          {timelines && (
            <section className="pl-tls" aria-labelledby="tl-h">
              <div className="hd">
                <h2 id="tl-h">Reference timelines</h2>
                <span className="chip neutral">Checked {new Date(timelines.verified_on).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric" })}</span>
              </div>
              <p className="nt">{timelines.note}</p>
              <div className="pl-tlc">
                {timelines.sources.map((src) => (
                  <div key={src.id}>
                    <h4>{src.name}</h4>
                    <p className="st">{src.status} · <a href={src.url} target="_blank" rel="noreferrer">Source</a></p>
                    <ol>
                      {src.milestones.map((m) => (
                        <li key={m.label}><span className="d">{m.date}</span><span><b>{m.label}</b><span className="x">{m.detail}</span></span></li>
                      ))}
                    </ol>
                  </div>
                ))}
              </div>
            </section>
          )}
          <p className="pl-foot">Narrative by {byModel ? <span className="mono">{shortModel(by.split(" via ")[0])}</span> : by}. Readiness guidance only.</p>
        </>
      )}
    </div>
  );
}
