import { cap, FreeView, PROVIDER_LABEL, SEV_COLOUR, SEVERITIES, shortCommit, USAGE_LABEL } from "../api";
import { LockedCard, UnlockPanel } from "../components/Locked";
import { CardData, ReadinessCard } from "../components/ReadinessCard";
import { Sev } from "../components/ui";
import { useJade } from "../store";
import { JadeFreeCard } from "../components/Jade";
import { repoBadges } from "../components/scanId";

function cardFromFree(f: FreeView, date: Date): CardData {
  const s = f.scope;
  if (s.website) return {
    grade: f.grade, score: f.score, kind: "Website", name: s.website.domain, date,
    meta: [["Host", `https://${s.website.domain}`], ["Checks", "TLS, key exchange and certificate"], ["Certificates in logs", s.website.certificates_in_ct_logs != null ? String(s.website.certificates_in_ct_logs) : "Not available"]],
    basis: "Graded on TLS, key exchange and certificate checks.",
  };
  if (s.repository) {
    const r = s.repository;
    return {
      grade: f.grade, score: f.score, kind: `${PROVIDER_LABEL[r.provider] || r.provider} repository`, name: r.name, date,
      meta: [["Ref", r.ref || "default branch"], ["Commit", r.commit ? shortCommit(r.commit) : "Not reported"], ["Files read", String(r.files ?? s.files_scanned)]],
      basis: "Weighted by the severity of open findings.", badges: repoBadges(r),
    };
  }
  if (s.import) {
    const i = s.import;
    return {
      grade: f.grade, score: f.score, kind: i.kind === "cbom" ? "CBOM import" : `SBOM import (${i.format})`, name: s.name.replace(/ \((SBOM|CBOM) import\)$/, ""), date,
      meta: [["Components", String(i.components)], ["Crypto assets", String(i.crypto_assets)], ["Findings", String(s.findings)]],
      basis: i.crypto_assets ? "This grade covers the libraries and cryptographic assets declared in the file." : "This grade covers libraries only.",
    };
  }
  const sample = s.source_type === "sample" || /\(sample\)/i.test(s.name);
  return {
    grade: f.grade, score: f.score, kind: sample ? "Sample codebase" : "Uploaded archive", name: s.name.replace(" (sample)", ""), date,
    meta: [["Files read", String(s.files_scanned)], ["Review", s.model_used ? "Rules and Jade v1" : "Rule engine"]],
    basis: "Weighted by the severity of open findings.",
  };
}

/** The free view: grade card, score, verdict, scope and the top three findings. Everything else is in the full report. */
export default function FreeOverview() {
  const { rec } = useJade();
  if (!rec) return null;
  const f = rec.free;
  const s = f.scope;
  const sevMax = Math.max(1, ...SEVERITIES.map((k) => s.by_severity[k] || 0));
  const isSite = !!s.website;
  const isImport = !!s.import;
  return (
    <div className="page free fr">
      <ReadinessCard data={cardFromFree(f, new Date(rec.created_at * 1000))} />
      <div className="statline" aria-label="Summary">
        {([["Findings", s.findings], ["Quantum-vulnerable", s.quantum_vulnerable], ["Systems", s.systems], [isSite ? "Checks" : isImport ? "Components" : "Files read", isSite ? s.website?.checks || "TLS" : isImport ? s.import!.components : s.files_scanned], ["Review", s.model_used ? "Rules and Jade" : "Rule engine"]] as [string, number | string][]).map(([k, v]) => (
          <div key={k}><b className="num">{v}</b><span>{k}</span></div>
        ))}
      </div>
      {isImport && !s.import!.crypto_assets && <p className="scope-note"><b>This grade covers libraries only.</b> Code, configuration and live connections were not part of this import.</p>}

      <div className="bento" style={{ marginTop: 24 }}>
        <div className="card c7">
          <div className="ttl"><h3>Top three findings</h3><span className="xs muted">Ranked by risk</span></div>
          {f.top_findings.length === 0 ? <p className="small muted">No open findings. The full report lists what was checked.</p> : (
            <div className="topf">
              {f.top_findings.map((x, i) => (
                <div key={x.id} className="tf">
                  <span className="rank">{i + 1}</span>
                  <div style={{ minWidth: 0 }}>
                    <div className="row" style={{ gap: 8, justifyContent: "space-between", flexWrap: "nowrap" }}>
                      <b className="t">{x.title}</b><Sev s={x.severity} />
                    </div>
                    <div className="s path" title={`${x.file}:${x.line}`}>{x.file}:{x.line} · {x.system}</div>
                    {x.summary && <p className="small sum">{x.summary}</p>}
                    <div className="row" style={{ gap: 6, marginTop: 8 }}>
                      <span className="chip neutral">{x.algorithm}</span>
                      {USAGE_LABEL[x.usage] && <span className="chip neutral">{USAGE_LABEL[x.usage]}</span>}
                      {x.quantum_vulnerable ? <span className="chip qv">Quantum-vulnerable</span> : null}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
        <div className="card c5 soft">
          <div className="ttl"><h3>Scope</h3><span className="chip neutral">{s.website ? "Website" : s.repository ? "Repository" : s.import ? (s.import.kind === "cbom" ? "CBOM" : "SBOM") : s.source_type === "sample" || /\(sample\)/i.test(s.name) ? "Sample" : "Archive"}</span></div>
          <p className="small" style={{ color: "var(--carbon)" }}>{f.verdict}</p>
          <div className="sevbars" style={{ marginTop: 14 }}>
            {SEVERITIES.map((k) => (
              <div key={k} className="sevbar">
                <span>{cap(k)}</span>
                <span className="track"><i className="grow-x" style={{ width: `${((s.by_severity[k] || 0) / sevMax) * 100}%`, backgroundColor: SEV_COLOUR[k] }} /></span>
                <span className="n">{s.by_severity[k] || 0}</span>
              </div>
            ))}
          </div>
          <p className="xs muted" style={{ marginTop: 14 }}>{s.findings} findings across {s.systems} {s.systems === 1 ? "system" : "systems"}. {f.note}</p>
        </div>
      </div>

      <div className="bento" style={{ marginTop: 16 }}><JadeFreeCard j={f.jade} /></div>

      <div className="sect-head"><h2>In the full report</h2><span className="xs muted">{f.locked_sections.length ? "Locked for this scan" : ""}</span></div>
      <div className="bento">
        <LockedCard section="findings" className="c6" count={`${s.findings} findings`} />
        <LockedCard section="inventory" className="c6" />
        {isSite
          ? <LockedCard section="certificates" className="c4" count={s.website?.certificates_in_ct_logs != null ? `${s.website.certificates_in_ct_logs} certificates in public logs` : undefined} />
          : <LockedCard section="libraries" className="c4" />}
        <LockedCard section="plan" className="c4" />
        <LockedCard section="reports" className="c4" />
      </div>
      <UnlockPanel />
    </div>
  );
}
