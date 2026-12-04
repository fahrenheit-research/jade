import { useState } from "react";
import { Link } from "react-router-dom";
import { Bundle, cap, PROVIDER_LABEL, reviewOf, SEV_COLOUR, SEVERITIES, shortCommit, shortModel, TRUNC_LABEL } from "../api";
import { CertInventory } from "../components/CertInventory";
import FreeOverview from "./FreeOverview";
import { CardData, DownloadCardButton, VERDICT } from "../components/ReadinessCard";
import { tone } from "../components/brand";
import { heat, Sev } from "../components/ui";
import { useJade } from "../store";

function Skeleton() {
  return (
    <div className="page" aria-busy="true">
      <div className="ov">
        <div className="ov-main">
          <div className="ov-card"><div className="skel" style={{ height: 180 }} /></div>
          <div className="ov-card"><div className="skel" style={{ height: 260 }} /></div>
        </div>
        <aside className="ov-side"><div className="ov-card sm"><div className="skel" style={{ height: 300 }} /></div></aside>
      </div>
    </div>
  );
}

export default function Overview() {
  const { bundle, derived, rec, report, say } = useJade();
  const [cf, setCf] = useState("all");
  const [busy, setBusy] = useState(false);
  if (!bundle) return rec ? <FreeOverview /> : null;
  const site = bundle.site;
  const repo = bundle.repo;
  const sc = bundle.scan;
  const cardFor = (grade: string, score: number): CardData => site ? {
    grade, score, kind: "Website", name: site.domain, date: new Date(site.scanned_at),
    meta: [["Host", `https://${site.domain}`], ["Address", site.ip], ["Checks", `${site.checks.length} TLS and certificate checks`]],
    basis: "Graded on TLS, key exchange and certificate checks.",
  } : repo ? {
    grade, score, kind: `${PROVIDER_LABEL[repo.provider] || repo.provider} repository`, name: repo.name, date: new Date(bundle.created_at * 1000),
    meta: [["Ref", repo.ref || "default branch"], ["Commit", repo.commit ? shortCommit(repo.commit) : "Not reported"], ["Files read", String(repo.files ?? sc.files_scanned)]],
    basis: "Weighted by the severity of open findings.", badges: repoBadges(repo),
  } : bundle.import ? {
    grade, score, kind: bundle.import.kind === "cbom" ? "CBOM import" : `SBOM import (${bundle.import.format})`, name: bundle.project.name.replace(/ \((SBOM|CBOM) import\)$/, ""), date: new Date(bundle.created_at * 1000),
    meta: [["Components", String(bundle.import.components)], ["Crypto libraries", String(bundle.import.crypto_libraries)], ["Crypto assets", String(bundle.import.crypto_assets)]],
    basis: importBasis(bundle),
  } : {
    grade, score, kind: /\(sample\)/i.test(bundle.project.name) || bundle.project.source_type === "sample" ? "Sample codebase" : "Uploaded archive", name: bundle.project.name.replace(" (sample)", ""), date: new Date(bundle.created_at * 1000),
    meta: [["Files read", String(sc.files_scanned)], ["Review", sc.model_used ? `Rules and ${shortModel(sc.model_name)}` : "Rule engine"]],
    basis: "Weighted by the severity of open findings.",
  };
  if (!derived) return <Skeleton />;
  const { risk, inventory } = derived;
  const r = site ? { ...risk.readiness, grade: site.grade, score: site.score } : risk.readiness;
  const active = bundle.findings.filter((f) => ["open", "needs_review"].includes(f.status));
  const hndlItems = active.filter((f) => f.data.quantum_vulnerable && ["key_exchange", "encryption"].includes(f.data.usage));
  const hndlAvg = hndlItems.length ? Math.round(hndlItems.reduce((n, f) => n + f.data.hndl_risk, 0) / hndlItems.length) : 0;
  const atRisk = risk.systems.filter((s) => s.mosca_at_risk);
  const byModel = bundle.findings.filter((f) => f.source === "model").length;
  const ruleReviewed = sc.model_used ? bundle.findings.filter((f) => f.status !== "rejected" && reviewOf(f) === "rules").length : 0;
  const guarded = bundle.findings.filter((f) => f.source === "model" && f.model_note).length;
  const needsReview = bundle.findings.filter((f) => f.status === "needs_review").length;
  const modelRows = bundle.findings.filter((f) => f.source === "model");
  const expRule = modelRows.filter((f) => (f.model_note || "").includes("rule explanation used")).length;
  const fixRule = modelRows.filter((f) => (f.model_note || "").includes("rule fix used")).length;
  const plan = bundle.plan;
  const dur = sc.finished_at && sc.started_at ? Math.round(sc.finished_at - sc.started_at) : 0;

  const t = tone(r.grade);
  const sevTotal = Math.max(1, SEVERITIES.reduce((n, s) => n + (r.by_severity[s] || 0), 0));
  const card = cardFor(r.grade, r.score);
  const fmtD = (d: Date) => d.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });
  const checkTabs: [string, string, number][] = [["all", "All", site?.checks.length ?? 0], ...(["pass", "warn", "fail", "info"] as const).map((s) => [s, CHECK_LABEL[s], site?.checks.filter((c) => c.status === s).length ?? 0] as [string, string, number])];
  const props: [string, React.ReactNode][] = [
    ["Source", card.kind],
    ...card.meta.map(([k, v]) => [k, v] as [string, React.ReactNode]),
    ["Scanned", `${fmtD(card.date)}${site ? "" : `, ${dur ? `${dur} s` : "under 1 s"}`}`],
    ["Systems", `${risk.systems.length} · ${atRisk.length} at risk`],
    ["HNDL exposure", `${hndlAvg} avg · ${hndlItems.length} findings`],
  ];

  return (
    <div className="page">
      <section className="ov-hero">
        <span className="ov-seal" style={{ color: t.ink }} aria-label={`Grade ${r.grade}`}>{r.grade}</span>
        <div className="ov-hero-body">
          <span className="ov-eb">{card.name} · {card.kind} · {r.score} / 100 · {t.label}</span>
          <h1>{VERDICT[r.grade] || VERDICT.F}</h1>
          <div className="ov-stats">
            {([["Open findings", r.open], ["Quantum-vulnerable", r.quantum_vulnerable], ["Post-quantum assets", r.post_quantum_assets], ["Systems", risk.systems.length]] as [string, number][]).map(([k, v]) => (
              <div key={k}><b>{v}</b><span>{k}</span></div>
            ))}
          </div>
          {bundle.import && <p className="ov-note">{importBasis(bundle)} Code, configuration and live connections were not part of this import.</p>}
        </div>
      </section>
      <div className="ov">
        <div className="ov-main">

          {site && (
            <section className="ov-card ov-checks">
              <div className="ov-h">
                <h3>Website checks</h3>
                <div className="ov-seg" role="tablist" aria-label="Filter checks">
                  {checkTabs.filter(([k, , n]) => k === "all" || n).map(([k, label, n]) => (
                    <button key={k} role="tab" aria-selected={cf === k} className={cf === k ? "on" : ""} onClick={() => setCf(k)}>{label} {n}</button>
                  ))}
                </div>
              </div>
              <div className="ov-tblwrap">
                <table className="ov-tbl">
                  <thead><tr><th>Result</th><th>Check</th><th className="hide-sm">Value</th><th className="hide-sm">What it means</th></tr></thead>
                  <tbody>
                    {site.checks.filter((c) => cf === "all" || c.status === cf).map((c) => (
                      <tr key={c.id}>
                        <td><span className={`chip ${CHECK_CHIP[c.status] || "neutral"}`}>{CHECK_LABEL[c.status] || "Info"}</span></td>
                        <td><b>{c.title}</b><code className="sm-only">{c.value}</code><p className="sm-only">{c.explanation}</p></td>
                        <td className="hide-sm"><code>{c.value}</code></td>
                        <td className="hide-sm"><p>{c.explanation}</p></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="ov-foot"><span className={`chip ${site.facts.hybrid_pq ? "ok" : "blush"}`}><span className="dot" />{site.facts.hybrid_pq ? "Hybrid ML-KEM offered" : "No post-quantum key exchange"}</span></div>
            </section>
          )}
          {site && (
            <section className="ov-card">
              <div className="ov-h"><h3>In plain English</h3><span className="ov-k">{site.explained_by === "model" ? `Written by ${shortModel(site.model)}` : "Rule summary"}</span></div>
              {site.explanation.split(/\n\n+/).map((para, i) => <p key={i} className="ov-prose">{para}</p>)}
              <p className="ov-note">Group {site.facts.negotiated_group || "unknown"} · cipher {site.facts.negotiated_cipher || "unknown"} · certificate {site.facts.cert_key} · {(site.duration_ms / 1000).toFixed(1)} s</p>
            </section>
          )}
          {site?.ct && <CertInventory ct={site.ct} />}

          <section className="ov-card">
            <div className="ov-h"><h3>Top risks</h3><Link to="/risk">Risk map →</Link></div>
            {risk.ranked.length ? (
              <div className="ov-list">
                {risk.ranked.slice(0, 5).map((x, i) => (
                  <Link key={x.id} to={`/findings/${x.id}`} className="ov-risk">
                    <span className="n">{i + 1}</span>
                    <div><b>{x.title}</b><code>{x.file}:{x.line}</code></div>
                    <span className="sc hide-sm" style={{ background: heat(x.score) }}>{x.score}</span>
                    <Sev s={x.severity} />
                  </Link>
                ))}
              </div>
            ) : <p className="ov-note">No open risks.</p>}
            {risk.ranked.length > 5 && <Link to="/findings" className="ov-more">View all {r.open} findings →</Link>}
          </section>

          <section className="ov-card">
            <div className="ov-h"><h3>Migration plan</h3><Link to="/plan">Full plan →</Link></div>
            {plan ? (
              <div className="ov-list">
                {plan.phases.map((p, i) => {
                  const n = p.steps.reduce((a, s) => a + s.finding_count, 0);
                  return (
                    <Link key={p.key} to="/plan" className={`ov-phase ${n ? "" : "quiet"}`}>
                      <span className="n">{i + 1}</span>
                      <div><b>{p.name}</b><small>{p.window}</small></div>
                      <span className="c">{n} {n === 1 ? "finding" : "findings"} · {p.steps.length} {p.steps.length === 1 ? "step" : "steps"}</span>
                    </Link>
                  );
                })}
              </div>
            ) : <p className="ov-note">No plan yet.</p>}
          </section>
        </div>

        <aside className="ov-side">
          <section className="ov-card sm">
            <h4 className="ov-sh">Open findings by severity</h4>
          <div className="ov-bar" role="img" aria-label={SEVERITIES.map((s) => `${cap(s)} ${r.by_severity[s] || 0}`).join(", ")}>
            {SEVERITIES.map((s) => (r.by_severity[s] ? <i key={s} style={{ flex: r.by_severity[s], background: SEV_COLOUR[s] }} /> : null))}
            {sevTotal === 1 && !r.open ? <i style={{ flex: 1, background: "var(--line-2)" }} /> : null}
          </div>
          <div className="ov-legend">
            {SEVERITIES.map((s) => (
              <Link key={s} to={`/findings?sev=${s}`}><i style={{ background: SEV_COLOUR[s] }} />{cap(s)} <b>{r.by_severity[s] || 0}</b></Link>
            ))}
          </div>
            <dl className="ov-props ov-props-sep">
              {props.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}
            </dl>
            {card.badges?.length ? <div className="row" style={{ gap: 6, marginTop: 10 }}>{card.badges.map((b) => <span key={b.label} className={`chip ${b.tone || "amber"}`} title={b.title}>{b.label}</span>)}</div> : null}
            <div className="ov-dls">
              <button className="btn sm primary pri" disabled={busy} onClick={async () => { setBusy(true); try { say(`Saved ${await report("board")}`); } catch (e: any) { say(e.message); } finally { setBusy(false); } }}>{busy ? "Preparing" : "Download report"}</button>
              <DownloadCardButton data={card} className="btn sm" label="Grade card" />
            </div>
          </section>

          <section className="ov-card sm">
            <div className="ov-h"><h4 className="ov-sh">Inventory</h4><Link to="/inventory">Open →</Link></div>
            <dl className="ov-nums">
              {([["Assets", inventory.totals.assets], ["Occurrences", inventory.totals.occurrences], ["Quantum-vulnerable", inventory.totals.quantum_vulnerable], ["Certificates", inventory.totals.certificates], ["Libraries", inventory.totals.libraries]] as [string, number][]).map(([k, v]) => (
                <div key={k}><dt>{k}</dt><dd>{v ?? 0}</dd></div>
              ))}
            </dl>
          </section>

          <section className="ov-card sm">
            <div className="ov-h"><h4 className="ov-sh">Model review</h4><span className={`chip ${sc.model_used ? "ok" : "amber"}`}>{sc.model_used ? "On" : "Off"}</span></div>
            {sc.model_used ? (
              <>
                <p className="ov-note mono" style={{ marginTop: 0, wordBreak: "break-all" }}>{shortModel(sc.model_name)}</p>
                <dl className="ov-nums">
                  {([["Reviewed by the model", byModel], ["Guard-rail edits", guarded], ["Need your review", needsReview], ["Own explanations", Math.max(0, byModel - expRule)], ["Own fixes", Math.max(0, byModel - fixRule)]] as [string, number][]).map(([k, v]) => (
                    <div key={k}><dt>{k}</dt><dd>{v}</dd></div>
                  ))}
                </dl>
                {ruleReviewed > 0 && <p className="ov-note">{ruleReviewed} more findings are rule-reviewed; the model takes the most severe and distinct first.</p>}
              </>
            ) : (
              <p className="ov-note" style={{ marginTop: 0 }}>Rule engine only. Set a model key on the server and scan again with model review on to review findings in context.</p>
            )}
          </section>
        </aside>
      </div>
    </div>
  );
}

const CHECK_CHIP: Record<string, string> = { pass: "ok", fail: "blush", warn: "amber", info: "neutral" };
const CHECK_LABEL: Record<string, string> = { pass: "Pass", fail: "Fail", warn: "Warn", info: "Info" };

export function repoBadges(repo: { truncated?: string | null | false; private?: boolean }) {
  const b: { label: string; title?: string; tone?: "amber" | "neutral" | "blue" }[] = [];
  if (repo.truncated) b.push({ label: "Partial scan", title: `Jade scanned the files it kept because ${TRUNC_LABEL[repo.truncated] || "a scan limit was reached"}.` });
  if (repo.private) b.push({ label: "Private", tone: "neutral", title: "Read with a one-time access token that was not stored." });
  return b;
}

export function importBasis(b: Pick<Bundle, "import">) {
  const i = b.import;
  if (!i) return "";
  return i.crypto_assets ? "This grade covers the libraries and cryptographic assets declared in the file." : "This grade covers libraries only.";
}
