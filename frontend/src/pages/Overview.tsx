import { Link } from "react-router-dom";
import { Bundle, cap, PROVIDER_LABEL, reviewOf, SEV_COLOUR, SEVERITIES, shortCommit, shortModel, TRUNC_LABEL } from "../api";
import { CertInventory } from "../components/CertInventory";
import FreeOverview from "./FreeOverview";
import { CardData, ReadinessCard, ReadinessCardSkeleton } from "../components/ReadinessCard";
import { heat, Ring, Sev } from "../components/ui";
import { useJade } from "../store";

function Skeleton({ card }: { card?: CardData | null }) {
  return (
    <div className="page" aria-busy="true">
      {card ? <ReadinessCard data={card} /> : <ReadinessCardSkeleton />}
      <div className="statline" aria-hidden><div><b className="skel" style={{ width: 48, height: 26 }} /></div></div>
      <div className="bento" style={{ marginTop: 24 }}>
        <div className="card c5 skel-card"><div className="skel" style={{ height: 220 }} /></div>
        <div className="card c3 skel-card"><div className="skel" style={{ height: 220 }} /></div>
        <div className="card c4 skel-card"><div className="skel" style={{ height: 220 }} /></div>
      </div>
    </div>
  );
}

export default function Overview() {
  const { bundle, derived, rec } = useJade();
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
  if (!derived) return <Skeleton card={site ? cardFor(site.grade, site.score) : null} />;
  const { risk, inventory } = derived;
  const r = site ? { ...risk.readiness, grade: site.grade, score: site.score } : risk.readiness;
  const sevMax = Math.max(1, ...SEVERITIES.map((s) => r.by_severity[s] || 0));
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

  return (
    <div className="page">
      <ReadinessCard data={cardFor(r.grade, r.score)} />
      <div className="statline" aria-label="Summary">
        {([["Open findings", r.open], ["Quantum-vulnerable", r.quantum_vulnerable], ["Post-quantum assets", r.post_quantum_assets], ["Systems", risk.systems.length], ["Scan time", dur ? `${dur} s` : "Under 1 s"]] as [string, number | string][]).map(([k, v]) => (
          <div key={k}><b className="num">{v}</b><span>{k}</span></div>
        ))}
      </div>

      {bundle.import && <p className="scope-note"><b>{importBasis(bundle)}</b> Code, configuration and live connections were not part of this import.</p>}

      {site && (
        <div className="bento" style={{ marginTop: 24 }}>
          <div className="card c7">
            <div className="ttl"><h3>Website checks</h3><span className={`chip ${site.facts.hybrid_pq ? "ok" : "blush"}`}><span className="dot" />{site.facts.hybrid_pq ? "Hybrid ML-KEM offered" : "No post-quantum key exchange"}</span></div>
            <div className="checks">
              {site.checks.map((c) => (
                <div key={c.id} className="check-row">
                  <span className={`chip ${c.status === "pass" ? "ok" : c.status === "fail" ? "blush" : c.status === "warn" ? "amber" : "neutral"}`}>{c.status === "pass" ? "Pass" : c.status === "fail" ? "Fail" : c.status === "warn" ? "Warn" : "Info"}</span>
                  <span><b style={{ color: "var(--carbon)" }}>{c.title}</b><div className="v">{c.value}</div></span>
                  <span className="x small muted">{c.explanation}</span>
                </div>
              ))}
            </div>
          </div>
          <div className="card c5 cream">
            <div className="ttl"><h3>In plain English</h3><span className={`chip ${site.explained_by === "model" ? "ok" : "neutral"}`}><span className="dot" />{site.explained_by === "model" ? `Written by ${shortModel(site.model)}` : "Rule summary"}</span></div>
            {site.explanation.split(/\n\n+/).map((para, i) => <p key={i} style={{ color: "var(--carbon)", marginTop: i ? 10 : 0 }}>{para}</p>)}
            <div className="row" style={{ marginTop: 14 }}>
              <span className="chip neutral">Group: {site.facts.negotiated_group || "unknown"}</span>
              <span className="chip neutral">Cipher: {site.facts.negotiated_cipher || "unknown"}</span>
              <span className="chip neutral">Certificate: {site.facts.cert_key}</span>
            </div>
            <p className="xs muted" style={{ marginTop: 12 }}>Scanned {new Date(site.scanned_at).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" })} in {(site.duration_ms / 1000).toFixed(1)} s. Readiness guidance only.</p>
          </div>
        </div>
      )}
      {site?.ct && <div className="bento" style={{ marginTop: 24 }}><CertInventory ct={site.ct} /></div>}

      <div className="bento" style={{ marginTop: 24 }}>
        {/* Severity */}
        <div className="card c5">
          <div className="ttl"><h3>Findings by severity</h3><Link className="more" to="/findings">Open</Link></div>
          <div className="sevbars">
            {SEVERITIES.map((s) => (
              <Link key={s} to={`/findings?sev=${s}`} className="sevbar" style={{ textDecoration: "none", color: "var(--body)" }}>
                <span>{cap(s)}</span>
                <span className="track"><i className="grow-x" style={{ width: `${((r.by_severity[s] || 0) / sevMax) * 100}%`, backgroundColor: SEV_COLOUR[s] }} /></span>
                <span className="n">{r.by_severity[s] || 0}</span>
              </Link>
            ))}
          </div>
        </div>

        {/* HNDL */}
        <div className="card c3 jade tex-dots">
          <div className="ttl"><h3>HNDL exposure</h3></div>
          <div className="row" style={{ gap: 14, flexWrap: "nowrap" }}>
            <Ring value={hndlAvg} label="avg risk" size={112} />
          </div>
          <p className="small" style={{ marginTop: 10, color: "var(--carbon)" }}><b className="num">{hndlItems.length}</b> findings protect data in transit or at rest with quantum-vulnerable key exchange or encryption.</p>
        </div>

        {/* Mosca */}
        <div className="card c4">
          <div className="ttl"><h3>Systems at risk now</h3><span className="chip blush">{atRisk.length} of {risk.systems.length}</span></div>
          <p className="xs muted" style={{ marginBottom: 10 }}>Mosca's inequality, assuming {risk.years_to_crqc} years to a cryptographically relevant quantum computer.</p>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
            {risk.systems.slice(0, 14).map((s) => (
              <span key={s.name} title={`${s.name}: overall ${s.overall}`} className="mono xs" style={{ background: heat(s.overall), borderRadius: 8, padding: "4px 8px", color: "var(--carbon)", outline: s.mosca_at_risk ? "1.5px solid #C8643B" : "none" }}>{s.name}</span>
            ))}
          </div>
        </div>
        {/* Top risks */}
        <div className="card c7">
          <div className="ttl"><h3>Top risks</h3><Link className="more" to="/risk">Risk map</Link></div>
          <div className="list">
            {risk.ranked.slice(0, 5).map((x, i) => (
              <Link key={x.id} to={`/findings/${x.id}`} className="it">
                <span className="rank">{i + 1}</span>
                <span style={{ minWidth: 0 }}><div className="t">{x.title}</div><div className="s">{x.file}:{x.line} · {x.system}</div></span>
                <span className="row" style={{ gap: 8, flexWrap: "nowrap" }}><span className="num small hide-sm" style={{ background: heat(x.score), padding: "2px 8px", borderRadius: 8 }}>{x.score}</span><Sev s={x.severity} /></span>
              </Link>
            ))}
          </div>
        </div>

        {/* Model status */}
        <div className="card c5 ink">
          <div className="ttl"><h3 style={{ color: "#FBF8F3" }}>Model review</h3><span className={`chip ${sc.model_used ? "ok" : "amber"}`}><span className="dot" />{sc.model_used ? "On" : "Off"}</span></div>
          {sc.model_used ? (
            <>
              <p className="mono small" style={{ color: "#E9DFD1", wordBreak: "break-all" }}>{shortModel(sc.model_name)}</p>
              <div className="bento" style={{ gridTemplateColumns: "repeat(3, minmax(0,1fr))", gap: 10, marginTop: 14 }}>
                {([["Reviewed", byModel], ["Guard-rail edits", guarded], ["Need review", needsReview]] as [string, number][]).map(([k, v]) => (
                  <div key={k} className="stat"><span className="v" style={{ color: "#FBF8F3", fontSize: 28 }}>{v}</span><span className="k xs" style={{ color: "#BFB3A2" }}>{k}</span></div>
                ))}
              </div>
              <div style={{ display: "grid", gap: 10, marginTop: 16 }}>
                {([["Explanations in the model's words", byModel - expRule], ["Fixes in the model's words", byModel - fixRule]] as [string, number][]).map(([k, v]) => (
                  <div key={k} style={{ display: "grid", gridTemplateColumns: "1fr 40px", gap: 10, alignItems: "center" }}>
                    <div><div className="xs" style={{ color: "#E9DFD1", fontWeight: 600 }}>{k}</div>
                      <div style={{ height: 6, borderRadius: 999, background: "rgba(255,255,255,.12)", marginTop: 5, overflow: "hidden" }}><i style={{ display: "block", height: "100%", width: `${byModel ? (Math.max(0, v) / byModel) * 100 : 0}%`, background: "#6FAE86", borderRadius: 999 }} /></div></div>
                    <span className="num xs" style={{ color: "#FBF8F3", textAlign: "right" }}>{Math.max(0, v)}</span>
                  </div>
                ))}
              </div>
              {ruleReviewed > 0 && <p className="xs" style={{ color: "#E9DFD1", marginTop: 12 }}><b>{ruleReviewed}</b> further findings are rule-reviewed: on a large scan the model reviews the most severe and most distinct findings first.</p>}
              <p className="xs" style={{ color: "#BFB3A2", marginTop: 12 }}>Identity, quantum vulnerability and figures stay with the rule engine. The model judges context and writes the explanation where it passes the checks.</p>
            </>
          ) : (
            <>
              <p className="small" style={{ color: "#E9DFD1" }}>This scan used the rule engine's assessment only. Every finding still carries Jade's explanation, fix and, where one exists, a patch.</p>
              <div style={{ display: "grid", gap: 10, marginTop: 16 }}>
                {["The server sets a model key (FIREWORKS_API_KEY or JADE_MODEL_API_KEY).", "Run the scan again with \"Review findings with the model\" on.", "Each candidate is reviewed in context, inside the same guard rails."].map((t, i) => (
                  <div key={i} className="row" style={{ gap: 10, flexWrap: "nowrap", alignItems: "flex-start" }}>
                    <span className="num xs" style={{ width: 22, height: 22, borderRadius: "50%", border: "1px solid rgba(251,248,243,.3)", display: "grid", placeItems: "center", color: "#FBF8F3", flexShrink: 0 }}>{i + 1}</span>
                    <span className="small" style={{ color: "#CDBFAE" }}>{t}</span>
                  </div>
                ))}
              </div>
            </>
          )}
        </div>

        {/* CBOM */}
        <div className="card c5">
          <div className="ttl"><h3>Cryptographic bill of materials</h3><Link className="more" to="/inventory">Inventory</Link></div>
          <div className="cbom-grid">
            {([["Assets", inventory.totals.assets], ["Occurrences", inventory.totals.occurrences], ["Quantum-vulnerable", inventory.totals.quantum_vulnerable], ["Certificates", inventory.totals.certificates], ["Libraries", inventory.totals.libraries]] as [string, number][]).map(([k, v]) => (
              <div key={k} className="stat">
                <span className="v" style={{ fontSize: 26 }}>{v ?? 0}</span><span className="k xs">{k}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Plan timeline */}
        <div className="card c7">
          <div className="ttl"><h3>Migration plan</h3><Link className="more" to="/plan">Full plan</Link></div>
          {plan ? (
            <div className="timeline">
              {plan.phases.map((p, i) => {
                const n = p.steps.reduce((a, s) => a + s.finding_count, 0);
                return (
                  <div key={p.key} className={`tl ${n ? "on" : ""}`}>
                    <span className="n">{i + 1}</span>
                    <h4>{p.name}</h4>
                    <div className="w">{p.window}</div>
                    <div className="c">{n} findings · {p.steps.length} steps</div>
                    {p.steps.slice(0, 2).map((st) => <div key={st.key} className="xs muted" style={{ marginTop: 6, lineHeight: 1.35 }}>{st.title}</div>)}
                  </div>
                );
              })}
            </div>
          ) : <p className="small muted">No plan yet.</p>}
        </div>

      </div>
    </div>
  );
}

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
