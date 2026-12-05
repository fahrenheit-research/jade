import { useState } from "react";
import { shortModel } from "../api";
import { Badge, Card, Fold, I, Note, PageTitle } from "../components/kit";
import { useJade } from "../store";

const findings = (n: number) => `${n} ${n === 1 ? "finding" : "findings"}`;
const stepsW = (n: number) => `${n} ${n === 1 ? "step" : "steps"}`;
const PH_COL = ["#B23A26", "#C8643B", "#C9A227", "#9A968D"];
const EFFORT: Record<string, [string, number]> = { L: ["Large", 3], M: ["Medium", 2], S: ["Small", 1] };

function EffortBadge({ e }: { e: "S" | "M" | "L" }) {
  const [label, n] = EFFORT[e] || ["Medium", 2];
  return (
    <span className="dk-bdg b-outline pl-eff" title={`${label} effort`}>
      <span className="sig" aria-hidden>{[1, 2, 3].map((k) => <i key={k} className={k <= n ? "on" : ""} style={{ height: 3 + k * 2 }} />)}</span>{label}
    </span>
  );
}

export default function Plan() {
  const { bundle, info, regeneratePlan, say, timelines } = useJade();
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const plan = bundle!.plan;
  const keyOk = !!info?.model.key_configured;
  async function regen() {
    setBusy(true);
    try { await regeneratePlan(keyOk); say("Migration plan regenerated"); } catch (e: any) { say(e.message); } finally { setBusy(false); }
  }
  const by = plan?.generated_by || "";
  const byModel = !by.startsWith("Jade rules");
  const phases = plan?.phases || [];
  const counts = phases.map((ph) => ph.steps.reduce((a, st) => a + st.finding_count, 0));
  const totalF = counts.reduce((a, b) => a + b, 0);
  const totalS = phases.reduce((a, ph) => a + ph.steps.length, 0);
  const systems = new Set(phases.flatMap((ph) => ph.steps.flatMap((st) => st.systems))).size;
  const name = bundle!.site?.domain ?? bundle!.repo?.name ?? bundle!.project.name;

  return (
    <div className="page dk plan2">
      <PageTitle title="Migration plan" sub={[name, `${phases.length} ${phases.length === 1 ? "phase" : "phases"} built from the open findings`]}
        actions={<button className="btn" disabled={busy} onClick={regen}><I.refresh />{busy ? "Writing the plan" : keyOk ? "Regenerate with the model" : "Regenerate"}</button>} />
      {!plan ? <Card><div className="dk-empty"><b>No plan yet</b>Regenerate to build one from the open findings.</div></Card> : (
        <div className="dk-col">
          <Card icon={<I.plan />} title="Phases at a glance"
            sub={`${totalF} open ${totalF === 1 ? "finding" : "findings"} across ${systems} ${systems === 1 ? "system" : "systems"}, in ${stepsW(totalS)}. ${keyOk ? "The model writes the narrative within guard rails." : "The narrative is Jade's own guidance while the model is not connected."}`}
            right={<Badge tone="outline" icon={<I.list />}>{byModel ? shortModel(by.split(" via ")[0]) : "Jade rules"}</Badge>}>
            <div className="pl-bar" aria-hidden>{phases.map((ph, i) => <i key={ph.key} style={{ flexGrow: Math.max(1, counts[i]), background: PH_COL[i % 4] }} />)}</div>
            <div className="pl-tiles">
              {phases.map((ph, i) => (
                <a key={ph.key} href={`#ph-${ph.key}`} className="pl-tile">
                  <span className="pl-no" style={{ background: PH_COL[i % 4] }}>{i + 1}</span>
                  <span><b>{ph.name}</b><small>{ph.window}</small><em><strong>{counts[i]}</strong> {counts[i] === 1 ? "finding" : "findings"} · <strong>{ph.steps.length}</strong> {ph.steps.length === 1 ? "step" : "steps"}</em></span>
                </a>
              ))}
            </div>
          </Card>

          {phases.map((ph, i) => {
            const refs = timelines?.by_phase[ph.key] || [];
            const eff = (k: string) => ph.steps.filter((st) => st.effort === k).length;
            return (
              <section key={ph.key} id={`ph-${ph.key}`} className="dk-card pl-phase">
                <div className="dk-ch">
                  <span className="pl-no lg" style={{ background: PH_COL[i % 4] }}>{i + 1}</span>
                  <div className="dk-ch-t"><h2>{ph.name}</h2><p>Phase {i + 1} · {ph.window}</p></div>
                  <div className="dk-ch-r"><Badge tone="outline">{findings(counts[i])}</Badge><Badge tone="outline">{stepsW(ph.steps.length)}</Badge></div>
                </div>
                <div className="pl-body">
                  <div className="pl-side">
                    <p className="dk-prose dark">{ph.summary}</p>
                    <dl className="pl-effs">
                      {(["L", "M", "S"] as const).map((k) => <div key={k}><dt>{EFFORT[k][0]} effort</dt><dd>{stepsW(eff(k))}</dd></div>)}
                    </dl>
                    {refs.length > 0 && (
                      <details className="pl-refs">
                        <summary><I.clock />{refs.length} reference {refs.length === 1 ? "deadline" : "deadlines"}<span className="dk-cv"><I.chev /></span></summary>
                        <ul>{refs.map((t) => <li key={t}>{t}</li>)}</ul>
                      </details>
                    )}
                  </div>
                  <ol className="pl-steps2">
                    {ph.steps.length === 0 && <li className="dk-empty">Nothing to do in this phase.</li>}
                    {ph.steps.map((st, k) => {
                      const id = `${ph.key}/${st.key}`, isOpen = open === id;
                      return (
                        <li key={st.key} className={isOpen ? "open" : ""}>
                          <button type="button" aria-expanded={isOpen} onClick={() => setOpen(isOpen ? null : id)}>
                            <span className="n">{k + 1}</span>
                            <span className="tx"><b>{st.title}</b><code>{st.systems.slice(0, 3).join(", ")}{st.systems.length > 3 ? ` +${st.systems.length - 3}` : ""}</code></span>
                            <Badge tone="outline">{findings(st.finding_count)}</Badge>
                            <EffortBadge e={st.effort} />
                            <span className="cv" aria-hidden><I.chev /></span>
                          </button>
                          {isOpen && (
                            <div className="bd">
                              <p>{st.detail}</p>
                              {st.systems.length > 3 && <p className="muted">Systems: <code>{st.systems.join(", ")}</code></p>}
                              {st.written_by === "model" && <Badge tone="outline">Model text</Badge>}
                            </div>
                          )}
                        </li>
                      );
                    })}
                  </ol>
                </div>
              </section>
            );
          })}

          {timelines && (
            <Fold icon={<I.timer />} title="Reference timelines"
              sub={`Public migration deadlines · checked ${new Date(timelines.verified_on).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric" })}`}>
              <p className="dk-prose">{timelines.note}</p>
              <div className="pl-tlc2">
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
            </Fold>
          )}
          <Note>Narrative by {byModel ? shortModel(by.split(" via ")[0]) : by}. Jade gives readiness assessment and guidance only.</Note>
        </div>
      )}
    </div>
  );
}
