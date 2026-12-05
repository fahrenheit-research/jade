import { ReactNode, useState } from "react";
import { Link } from "react-router-dom";
import { cap, SEV_COLOUR, SEVERITIES, shortModel } from "../api";
import { CertInventory } from "../components/CertInventory";
import FreeOverview from "./FreeOverview";
import { VERDICT } from "../components/ReadinessCard";
import { importBasis, repoBadges } from "../components/scanId";
import { NavIcon } from "../components/Shell";
import { tone } from "../components/brand";
import { Icon } from "../components/ui";
import { useJade } from "../store";
import { DeriveWait } from "../components/DeriveWait";
import { JadeFullCard } from "../components/Jade";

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
  const { bundle, derived, rec } = useJade();
  const [openFix, setOpenFix] = useState<number | null>(0);
  const [cf, setCf] = useState("all");
  if (!bundle) return rec ? <FreeOverview /> : null;
  if (!derived) return <DeriveWait loading={<Skeleton />} />;
  const site = bundle.site;
  const { risk, inventory } = derived;
  const r = site ? { ...risk.readiness, grade: site.grade, score: site.score } : risk.readiness;
  const t = tone(r.grade);
  const atRisk = risk.systems.filter((s) => s.mosca_at_risk);
  const plan = bundle.plan;
  const badges = bundle.repo ? repoBadges(bundle.repo) : [];
  const segIdx = Math.max(0, GRADES.indexOf(r.grade));

  const stats: [string, ReactNode][] = [
    ["Open findings", r.open],
    ["Quantum-vulnerable", r.quantum_vulnerable],
    site ? ["Post-quantum ready", site.facts.hybrid_pq ? "Yes" : "No"] : ["Systems at risk", `${atRisk.length} of ${risk.systems.length}`],
  ];

  const fixChecks = site ? [...site.checks.filter((c) => c.status === "fail"), ...site.checks.filter((c) => c.status === "warn")] : [];
  const sevMax = Math.max(1, ...SEVERITIES.map((s) => r.by_severity[s] || 0));
  const systems = [...risk.systems].sort((a, b) => Number(b.mosca_at_risk) - Number(a.mosca_at_risk) || b.overall - a.overall);
  const counts = site ? (["pass", "warn", "fail", "info"] as const).map((k) => [k, site.checks.filter((c) => c.status === k).length] as const) : [];
  const ct = site?.ct;

  return (
    <div className="page ov2">
      <section className="ov2-score">
        <div className="ov2-num">
          <div className="big"><b className="num">{r.score}</b><span>/100</span></div>
          <div className="meter" role="img" aria-label={`Grade ${r.grade}, ${t.label}`}>
            {GRADES.map((g, i) => <i key={g} style={i === segIdx ? { background: t.ink } : undefined} />)}
          </div>
          <p className="verdict">{VERDICT[r.grade] || VERDICT.F}</p>
          {bundle.import && <p className="ov2-note">{importBasis(bundle)} Code, configuration and live connections were not part of this import.</p>}
          {badges.length > 0 && <div className="row" style={{ gap: 6, marginTop: 10 }}>{badges.map((b) => <span key={b.label} className={`chip ${b.tone || "amber"}`} title={b.title}>{b.label}</span>)}</div>}
        </div>
        <dl className="ov2-stats">
          {stats.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}
        </dl>
      </section>

      <div className="ov2-grid">
        <div className="ov2-main">
          <section className="ov2-card">
            <div className="ov2-h"><h2>What to fix first</h2><span>{site ? `${fixChecks.length} of ${site.checks.length} checks` : `${r.open} open ${r.open === 1 ? "finding" : "findings"}`}</span></div>
            {site ? (
              fixChecks.length ? (
                <ol className="ov2-fix">
                  {fixChecks.map((c, i) => (
                    <li key={c.id} className={openFix === i ? "open" : ""}>
                      <button type="button" className="row-h" aria-expanded={openFix === i} onClick={() => setOpenFix(openFix === i ? null : i)}>
                        <span className="n">{i + 1}</span>
                        <span className="tx"><b>{c.title}</b><code>{c.value}</code></span>
                        <span className={`st st-${c.status}`}><i />{c.status === "fail" ? "Fail" : "Warning"}</span>
                        <span className="cv" aria-hidden><NavIcon.chevron /></span>
                      </button>
                      {openFix === i && <div className="body"><p>{c.explanation}</p></div>}
                    </li>
                  ))}
                </ol>
              ) : <p className="ov2-empty">Nothing to fix. Every check passed or is information only.</p>
            ) : risk.ranked.length ? (
              <ol className="ov2-fix">
                {risk.ranked.slice(0, 3).map((x, i) => (
                  <li key={x.id} className={openFix === i ? "open" : ""}>
                    <button type="button" className="row-h" aria-expanded={openFix === i} onClick={() => setOpenFix(openFix === i ? null : i)}>
                      <span className="n">{i + 1}</span>
                      <span className="tx"><b>{x.title}</b><code>{x.file}:{x.line}</code></span>
                      <span className={`st sev-${x.severity}`}><i />{cap(x.severity)}</span>
                      <span className="cv" aria-hidden><NavIcon.chevron /></span>
                    </button>
                    {openFix === i && (
                      <div className="body">
                        <p>Risk score {x.score} out of 100 in {x.system}.</p>
                        <Link to={`/findings/${x.id}`} className="ov2-link">Open the finding <Icon.arrow /></Link>
                      </div>
                    )}
                  </li>
                ))}
              </ol>
            ) : <p className="ov2-empty">No open risks.</p>}
          </section>

          {site ? (
            <>
              <details className="ov2-card ov2-coll">
                <summary>
                  <h2>All checks</h2>
                  <span className="ov2-dots">{counts.filter(([, n]) => n).map(([k, n]) => <span key={k}><i className={`d-${k}`} />{n} {CHECK_WORD[k](n)}</span>)}</span>
                  <span className="cv" aria-hidden><NavIcon.chevron /></span>
                </summary>
                <div className="ov2-coll-body">
                  <div className="ov-seg" role="tablist" aria-label="Filter checks" style={{ marginBottom: 12 }}>
                    {[["all", "All", site.checks.length] as const, ...counts.filter(([, n]) => n).map(([k, n]) => [k, CHECK_LABEL[k], n] as const)].map(([k, label, n]) => (
                      <button key={k} role="tab" aria-selected={cf === k} className={cf === k ? "on" : ""} onClick={() => setCf(k)}>{label} {n}</button>
                    ))}
                  </div>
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
              </details>
              {ct && (
                <details className="ov2-card ov2-coll ov2-ct">
                  <summary>
                    <h2>Certificate inventory</h2>
                    <span className="ov2-meta">{ct.status === "ok" ? <>{ct.partial ? "≥ " : ""}{ct.total ?? 0} certificates<span>{ct.expiring_30d ?? 0} expire in 30 days</span></> : "Not included"}</span>
                    <span className="cv" aria-hidden><NavIcon.chevron /></span>
                  </summary>
                  <div className="ov2-coll-body"><CertInventory ct={ct} /></div>
                </details>
              )}
            </>
          ) : (
            <section className="ov2-card">
              <div className="ov2-h"><h2>Findings by severity</h2><Link to="/findings" className="ov2-link">All findings <Icon.arrow /></Link></div>
              <div className="ov2-sev">
                {SEVERITIES.map((s) => (
                  <Link key={s} to={`/findings?sev=${s}`} className="row-s">
                    <span className="k">{cap(s)}</span>
                    <span className="bar"><i style={{ width: `${((r.by_severity[s] || 0) / sevMax) * 100}%`, background: SEV_COLOUR[s] }} /></span>
                    <b className="num">{r.by_severity[s] || 0}</b>
                  </Link>
                ))}
              </div>
            </section>
          )}

          <JadeFullCard j={bundle.jade} />
        </div>

        <aside className="ov2-side">
          {site ? (
            <>
              <section className="ov2-card">
                <div className="ov2-h"><h2>Connection</h2></div>
                <dl className="ov2-kv">
                  {([["Key exchange", site.facts.negotiated_group || "Unknown"], ["Cipher", site.facts.negotiated_cipher || "Unknown"], ["Certificate", site.facts.cert_key], ["Address", site.ip], ["Scan took", `${(site.duration_ms / 1000).toFixed(1)} s`]] as [string, string][]).map(([k, v]) => (
                    <div key={k}><dt>{k}</dt><dd><code>{v}</code></dd></div>
                  ))}
                </dl>
              </section>
              <details className="ov2-card ov2-coll">
                <summary><h2>Summary</h2><span className="cv" aria-hidden><NavIcon.chevron /></span></summary>
                <div className="ov2-coll-body">
                  {site.explanation.split(/\n\n+/).map((para, i) => <p key={i} className="ov2-prose">{para}</p>)}
                  <p className="ov2-note">{site.explained_by === "model" ? `Written by ${shortModel(site.model)}` : "Rule summary"}</p>
                </div>
              </details>
            </>
          ) : (
            <section className="ov2-card">
              <div className="ov2-h"><h2>Systems at risk</h2><span>{atRisk.length} of {risk.systems.length}</span></div>
              <ul className="ov2-sys">
                {systems.slice(0, 5).map((x) => (
                  <li key={x.name} title={`${x.name}: overall ${x.overall}${x.mosca_at_risk ? ", at risk under Mosca's inequality" : ""}`}>
                    <i className={x.mosca_at_risk ? "risk" : ""} /><code>{x.name}</code><span className="num">{x.overall}</span>
                  </li>
                ))}
              </ul>
              <Link to="/risk" className="ov2-link">All {risk.systems.length} {risk.systems.length === 1 ? "system" : "systems"} <Icon.arrow /></Link>
            </section>
          )}

          <nav className="ov2-card ov2-go" aria-label="Sections">
            <Link to="/inventory"><NavIcon.inventory /><span><b>Inventory</b><small>{inventory.totals.assets ?? 0} assets · {inventory.totals.quantum_vulnerable ?? 0} vulnerable</small></span><Icon.arrow /></Link>
            <Link to="/plan"><NavIcon.plan /><span><b>Migration plan</b><small>{plan ? `${plan.phases.length} phases` : "Not written yet"}</small></span><Icon.arrow /></Link>
            <Link to="/findings"><NavIcon.findings /><span><b>Findings</b><small>{r.open} open</small></span><Icon.arrow /></Link>
          </nav>
          <p className="ov2-foot">{bundle.jade?.online ? "Rule checks and Jade v1 model review." : "Rule checks only. The model is offline."}</p>
        </aside>
      </div>
    </div>
  );
}

const GRADES = ["A", "B", "C", "D", "E", "F"];
const CHECK_WORD: Record<string, (n: number) => string> = { pass: () => "passed", warn: (n) => (n === 1 ? "warning" : "warnings"), fail: () => "failed", info: () => "info" };
const CHECK_CHIP: Record<string, string> = { pass: "ok", fail: "blush", warn: "amber", info: "neutral" };
const CHECK_LABEL: Record<string, string> = { pass: "Pass", fail: "Fail", warn: "Warn", info: "Info" };

export { repoBadges, importBasis } from "../components/scanId";
