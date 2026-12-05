import { useState } from "react";
import { Link } from "react-router-dom";
import { cap, SEV_COLOUR, SEVERITIES, shortModel } from "../api";
import { CertInventory } from "../components/CertInventory";
import FreeOverview from "./FreeOverview";
import { VERDICT } from "../components/ReadinessCard";
import { importBasis, repoBadges } from "../components/scanId";
import { PageHead } from "../components/Shell";
import { Badge, Card, Fold, I, Note, SevBadge, Stat, Stats, sevSegs, Tabs } from "../components/kit";
import { tone } from "../components/brand";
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
  const [cf, setCf] = useState<"issues" | "pass" | "all">("issues");
  const [openCheck, setOpenCheck] = useState<string | null>(null);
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
  const bySev = r.by_severity;
  const fixChecks = site ? [...site.checks.filter((c) => c.status === "fail"), ...site.checks.filter((c) => c.status === "warn")] : [];
  const sevMax = Math.max(1, ...SEVERITIES.map((s) => bySev[s] || 0));
  const systems = [...risk.systems].sort((a, b) => Number(b.mosca_at_risk) - Number(a.mosca_at_risk) || b.overall - a.overall);
  const count = (k: string) => site ? site.checks.filter((c) => c.status === k).length : 0;
  const ct = site?.ct;
  const assets = inventory.totals.assets ?? 0, qv = inventory.totals.quantum_vulnerable ?? 0;
  const sevNote = [bySev.critical ? `${bySev.critical} critical` : "", bySev.high ? `${bySev.high} high` : ""].filter(Boolean).join(" · ") || (r.open ? `${r.open} open` : "Nothing open");
  const checksShown = site ? site.checks.filter((c) => cf === "all" || (cf === "pass" ? c.status === "pass" : c.status === "fail" || c.status === "warn")) : [];
  const checkSegs: [number, string][] = [[count("fail"), "#C8643B"], [count("warn"), "#C9A227"], [count("info"), "#A8A49B"], [count("pass"), "#2C6C44"]];

  return (
    <div className="page dk">
      <PageHead />
      <Stats>
        <Stat icon={<I.gauge />} label="Readiness score" value={r.score} of="/ 100" badge={<Badge tone={GRADE_BADGE[r.grade] || "fail"}>Grade {r.grade}</Badge>}>
          <div className="dk-meter" role="img" aria-label={`Grade ${r.grade}, ${t.label}`}>
            {GRADES.map((g, i) => <i key={g} style={i === segIdx ? { background: t.ink } : undefined} />)}
          </div>
          <div className="dk-meter-l" aria-hidden>{GRADES.map((g) => g === r.grade ? <b key={g}>{g}</b> : <span key={g}>{g}</span>)}</div>
          <p>{VERDICT[r.grade] || VERDICT.F}</p>
          {bundle.import && <p>{importBasis(bundle)} Code, configuration and live connections were not part of this import.</p>}
          {badges.length > 0 && <div className="row" style={{ gap: 6, marginTop: 10 }}>{badges.map((b) => <span key={b.label} className={`chip ${b.tone || "amber"}`} title={b.title}>{b.label}</span>)}</div>}
        </Stat>
        <Stat icon={<I.list />} label="Open findings" value={r.open}
          note={site ? `${fixChecks.length} ${fixChecks.length === 1 ? "check needs" : "checks need"} attention` : sevNote}
          bar={{ segs: site ? checkSegs : sevSegs(bySev) }} />
        <Stat icon={<I.lock />} label="Quantum-vulnerable" value={qv}
          note={`of ${assets} cryptographic ${assets === 1 ? "asset" : "assets"}`} bar={{ pct: assets ? (qv / assets) * 100 : 0 }} />
        {site ? (
          <Stat icon={<I.shield />} label="Post-quantum key exchange" value={site.facts.hybrid_pq ? "Yes" : "No"} note={site.facts.negotiated_group || "Not negotiated"} mono>
            <div style={{ marginTop: 12 }}>{site.facts.pq_negotiated
              ? <Badge tone="ok" dot>Hybrid post-quantum in use</Badge>
              : site.facts.hybrid_pq ? <Badge tone="warn" dot>Offered, not chosen</Badge> : <Badge tone="fail" dot>Classical key exchange only</Badge>}</div>
          </Stat>
        ) : (
          <Stat icon={<I.target />} label="Systems at risk" value={atRisk.length} of={`of ${risk.systems.length}`}
            note={atRisk.length ? "Data could outlive its protection" : "Every system migrates in time"}
            bar={{ pct: risk.systems.length ? (atRisk.length / risk.systems.length) * 100 : 0, colour: "#C8643B" }} />
        )}
      </Stats>

      <div className="dk-grid">
        <div className="dk-col">
          <Card icon={<I.flag />} title="What to fix first"
            sub={site ? "Failed and warning checks, most serious first" : "Highest risk findings, ranked by severity and exposure"}
            right={site ? <Badge>{fixChecks.length} of {site.checks.length}</Badge> : <Link to="/risk" className="dk-link">Risk ranking <I.arrow /></Link>}>
            {site ? (
              fixChecks.length ? (
                <ol className="dk-rows">
                  {fixChecks.map((c, i) => (
                    <li key={c.id} className={openFix === i ? "open" : ""}>
                      <button type="button" className="rh" aria-expanded={openFix === i} onClick={() => setOpenFix(openFix === i ? null : i)}>
                        <span className="n">{i + 1}</span>
                        <span className="tx"><b>{c.title}</b><code>{c.value}</code></span>
                        <Badge tone={c.status === "fail" ? "fail" : "warn"} dot>{c.status === "fail" ? "Fail" : "Warning"}</Badge>
                        <span className="cv" aria-hidden><I.chev /></span>
                      </button>
                      {openFix === i && <div className="bd"><p>{c.explanation}</p></div>}
                    </li>
                  ))}
                </ol>
              ) : <p className="dk-empty">Nothing to fix. Every check passed or is information only.</p>
            ) : risk.ranked.length ? (
              <ol className="dk-rows">
                {risk.ranked.slice(0, 4).map((x, i) => (
                  <li key={x.id} className={openFix === i ? "open" : ""}>
                    <button type="button" className="rh" aria-expanded={openFix === i} onClick={() => setOpenFix(openFix === i ? null : i)}>
                      <span className="n">{i + 1}</span>
                      <span className="tx"><b>{x.title}</b><code>{x.file}:{x.line}</code></span>
                      <SevBadge s={x.severity} />
                      <span className="cv" aria-hidden><I.chev /></span>
                    </button>
                    {openFix === i && (
                      <div className="bd">
                        <div className="meta"><span>Risk score <b>{x.score}</b> / 100</span><span>System <code>{x.system}</code></span></div>
                        <Link to={`/findings/${x.id}`} className="dk-link">Open the finding <I.arrow /></Link>
                      </div>
                    )}
                  </li>
                ))}
              </ol>
            ) : <p className="dk-empty">No open risks.</p>}
          </Card>

          {site ? (
            <>
              <Card flush icon={<I.checks />} title="All checks"
                sub={(["pass", "warn", "fail", "info"] as const).filter((k) => count(k)).map((k) => `${count(k)} ${CHECK_WORD[k](count(k))}`).join(" · ")}
                right={<Tabs label="Filter checks" value={cf} onChange={setCf} items={[["issues", "Issues", fixChecks.length], ["pass", "Passed", count("pass")], ["all", "All", site.checks.length]]} />}>
                <ul className="dk-checks">
                  {checksShown.map((c) => (
                    <li key={c.id} className={openCheck === c.id ? "open" : ""}>
                      <button type="button" aria-expanded={openCheck === c.id} onClick={() => setOpenCheck(openCheck === c.id ? null : c.id)}>
                        <Badge tone={CHECK_TONE[c.status] || "neutral"} dot>{CHECK_LABEL[c.status] || "Info"}</Badge>
                        <b>{c.title}</b>
                        <code>{c.value}</code>
                        <span className="cv" aria-hidden><I.chev /></span>
                      </button>
                      {openCheck === c.id && <p>{c.explanation}</p>}
                    </li>
                  ))}
                  {!checksShown.length && <li className="dk-empty">{cf === "issues" ? "No failed or warning checks." : "No checks here."}</li>}
                </ul>
              </Card>
              {ct && (
                <Fold icon={<I.cert />} title="Certificate inventory" className="dk-ct"
                  sub={ct.status === "ok" ? `${ct.partial ? "At least " : ""}${ct.total ?? 0} certificates in public logs · ${ct.expiring_30d ?? 0} expire in 30 days` : "Not included in this scan"}>
                  <CertInventory ct={ct} />
                </Fold>
              )}
            </>
          ) : (
            <Card icon={<I.bars />} title="Findings by severity" sub={`${r.open} open across ${bundle.scan.files_scanned} ${bundle.scan.files_scanned === 1 ? "file" : "files"}`}
              right={<Link to="/findings" className="dk-link">All findings <I.arrow /></Link>}>
              <div className="dk-sev">
                {SEVERITIES.map((s) => (
                  <Link key={s} to={`/findings?sev=${s}`}>
                    <span className="k">{cap(s)}</span>
                    <span className="bar"><i style={{ width: `${((bySev[s] || 0) / sevMax) * 100}%`, background: SEV_COLOUR[s] }} /></span>
                    <b className="num">{bySev[s] || 0}</b>
                  </Link>
                ))}
              </div>
            </Card>
          )}

          {bundle.jade?.online && <JadeFullCard j={bundle.jade} />}
        </div>

        <aside className="dk-col">
          {site ? (
            <Card icon={<I.plug />} title="Connection" sub={`Negotiated with ${site.domain}`}>
              <dl className="dk-kv">
                {([["Key exchange", site.facts.negotiated_group || "Unknown"], ["Cipher", site.facts.negotiated_cipher || "Unknown"], ["Certificate", site.facts.cert_key], ["Address", site.ip]] as [string, string][]).map(([k, v]) => (
                  <div key={k}><dt>{k}</dt><dd><code>{v}</code></dd></div>
                ))}
                <div><dt>Scan took</dt><dd>{(site.duration_ms / 1000).toFixed(1)} s</dd></div>
              </dl>
            </Card>
          ) : (
            <Card icon={<I.target />} title="Systems at risk" sub="Sorted by exposure, then risk score"
              right={<Badge tone={atRisk.length ? "fail" : "ok"}>{atRisk.length} of {risk.systems.length}</Badge>}>
              <ul className="dk-sys">
                {systems.slice(0, 5).map((x) => (
                  <li key={x.name}>
                    <i className={x.mosca_at_risk ? "risk" : ""} aria-hidden />
                    <span className="tx"><code>{x.name}</code><small>{x.mosca_at_risk ? "At risk before migration completes" : "Within its migration window"}</small></span>
                    <b className="num">{x.overall}</b>
                  </li>
                ))}
              </ul>
              <Link to="/risk" className="dk-link">All {risk.systems.length} {risk.systems.length === 1 ? "system" : "systems"} <I.arrow /></Link>
            </Card>
          )}

          <Card as="nav" icon={<I.layers />} title="Go deeper">
            <div className="dk-go">
              <Link to="/inventory"><span className="tile"><I.box /></span><span><b>Inventory</b><small>{assets} assets · {qv} vulnerable</small></span><I.right /></Link>
              <Link to="/plan"><span className="tile"><I.plan /></span><span><b>Migration plan</b><small>{plan ? `${plan.phases.length} phases` : "Not written yet"}</small></span><I.right /></Link>
              <Link to="/findings"><span className="tile"><I.list /></span><span><b>Findings</b><small>{r.open} open</small></span><I.right /></Link>
              <Link to="/reports"><span className="tile"><I.file /></span><span><b>Reports</b><small>PDF, CBOM and scan data</small></span><I.right /></Link>
            </div>
          </Card>

          {site && (
            <Fold icon={<I.file />} title="Summary" sub="What this scan means, in plain words">
              {site.explanation.split(/\n\n+/).map((para, i) => <p key={i} className="dk-prose">{para}</p>)}
              <p className="dk-prose muted">{site.explained_by === "model" ? `Written by ${shortModel(site.model)}` : "Rule summary"}</p>
            </Fold>
          )}
          <Note>{bundle.jade?.online ? "Rule checks and Jade v1 model review." : "Rule checks only. The model is offline."} Jade gives readiness assessment and guidance only.</Note>
        </aside>
      </div>
    </div>
  );
}

const GRADES = ["A", "B", "C", "D", "E", "F"];
const CHECK_WORD: Record<string, (n: number) => string> = { pass: () => "passed", warn: (n) => (n === 1 ? "warning" : "warnings"), fail: () => "failed", info: () => "info" };
const CHECK_TONE: Record<string, string> = { pass: "ok", fail: "fail", warn: "warn", info: "neutral" };
const CHECK_LABEL: Record<string, string> = { pass: "Pass", fail: "Fail", warn: "Warning", info: "Info" };
const GRADE_BADGE: Record<string, string> = { A: "ok", B: "ok", C: "warn", D: "warn", E: "sev-high", F: "fail" };

export { repoBadges, importBasis } from "../components/scanId";
