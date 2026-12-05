import { cap, FreeView, PROVIDER_LABEL, SEV_COLOUR, SEVERITIES, shortCommit, USAGE_LABEL } from "../api";
import { LockedCard, UnlockPanel } from "../components/Locked";
import { CardData, DownloadCardButton } from "../components/ReadinessCard";
import { useState } from "react";
import { Badge, Card, I, Note, PageTitle, SevBadge, Stat, Stats, sevSegs } from "../components/kit";
import { tone } from "../components/brand";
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

const GRADES = ["A", "B", "C", "D", "E", "F"];
const GRADE_BADGE: Record<string, string> = { A: "ok", B: "ok", C: "warn", D: "warn", E: "sev-high", F: "fail" };

/** The free view: grade, key numbers, the top three findings and severity, then what the full report adds. */
export default function FreeOverview() {
  const { rec } = useJade();
  const [openTop, setOpenTop] = useState<number | null>(0);
  if (!rec) return null;
  const f = rec.free;
  const s = f.scope;
  const sevMax = Math.max(1, ...SEVERITIES.map((k) => s.by_severity[k] || 0));
  const isSite = !!s.website;
  const isImport = !!s.import;
  const card = cardFromFree(f, new Date(rec.created_at * 1000));
  const t = tone(f.grade);
  const segIdx = Math.max(0, GRADES.indexOf(f.grade));
  const bySev = s.by_severity;
  const sevNote = [bySev.critical ? `${bySev.critical} critical` : "", bySev.high ? `${bySev.high} high` : ""].filter(Boolean).join(" · ") || "None critical or high";
  const review = s.model_used ? "Rules and Jade v1" : "Rule engine";
  const j = f.jade;
  return (
    <div className="page dk free2">
      <PageTitle grade={f.grade} title={card.name}
        sub={[card.kind, card.date.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" }), <Badge tone="outline" icon={<I.lock />}>Free summary</Badge>]}
        actions={<DownloadCardButton data={card} className="btn" label="Download card" />} />

      <Stats>
        <Stat icon={<I.gauge />} label="Readiness score" value={f.score} of="/ 100" badge={<Badge tone={GRADE_BADGE[f.grade] || "fail"}>Grade {f.grade}</Badge>}>
          <div className="dk-meter" role="img" aria-label={`Grade ${f.grade}, ${t.label}`}>{GRADES.map((g, i) => <i key={g} style={i === segIdx ? { background: t.ink } : undefined} />)}</div>
          <div className="dk-meter-l" aria-hidden>{GRADES.map((g) => g === f.grade ? <b key={g}>{g}</b> : <span key={g}>{g}</span>)}</div>
          <p>{f.verdict}</p>
        </Stat>
        <Stat icon={<I.list />} label="Findings" value={s.findings} note={sevNote} bar={{ segs: sevSegs(bySev) }} />
        <Stat icon={<I.lock />} label="Quantum-vulnerable" value={s.quantum_vulnerable} note={`across ${s.systems} ${s.systems === 1 ? "system" : "systems"}`} />
        <Stat icon={<I.file />} label={isSite ? "Checks" : isImport ? "Components" : "Files read"} value={isSite ? s.website?.checks || 0 : isImport ? s.import!.components : s.files_scanned} note={`Review: ${s.model_used ? "Rules and Jade" : "Rules"}`} />
      </Stats>
      {isImport && !s.import!.crypto_assets && <p className="dk-note" style={{ marginBottom: 16 }}><I.info /><span><b>This grade covers libraries only.</b> Code, configuration and live connections were not part of this import.</span></p>}

      <div className="dk-grid">
        <Card icon={<I.flag />} title="Top three findings" sub="Ranked by risk. The full report has every finding with its fix." right={<Badge>{f.top_findings.length} of {s.findings}</Badge>}>
          {f.top_findings.length === 0 ? <p className="dk-empty">No open findings. The full report lists what was checked.</p> : (
            <ol className="dk-rows">
              {f.top_findings.map((x, i) => (
                <li key={x.id} className={openTop === i ? "open" : ""}>
                  <button type="button" className="rh" aria-expanded={openTop === i} onClick={() => setOpenTop(openTop === i ? null : i)}>
                    <span className="n">{i + 1}</span>
                    <span className="tx"><b>{x.title}</b><code>{x.file}:{x.line}</code></span>
                    <SevBadge s={x.severity} />
                    <span className="cv" aria-hidden><I.chev /></span>
                  </button>
                  {openTop === i && (
                    <div className="bd">
                      {x.summary && <p>{x.summary}</p>}
                      <div className="fr-tags">
                        <Badge tone="outline">{x.algorithm}</Badge>
                        {USAGE_LABEL[x.usage] && <Badge tone="outline">{USAGE_LABEL[x.usage]}</Badge>}
                        {x.quantum_vulnerable ? <Badge tone="qv">Quantum-vulnerable</Badge> : null}
                        <span className="sys">{x.system}</span>
                      </div>
                    </div>
                  )}
                </li>
              ))}
            </ol>
          )}
        </Card>
        <Card icon={<I.bars />} title="Findings by severity" sub={`${s.findings} open in ${s.systems} ${s.systems === 1 ? "system" : "systems"}`}>
          <div className="dk-sev">
            {SEVERITIES.map((k) => (
              <div key={k} className="row-s">
                <span className="k">{cap(k)}</span>
                <span className="bar"><i style={{ width: `${((bySev[k] || 0) / sevMax) * 100}%`, background: SEV_COLOUR[k] }} /></span>
                <b className="num">{bySev[k] || 0}</b>
              </div>
            ))}
          </div>
        </Card>
      </div>

      <div className="free-two">
        <Card icon={<I.info />} title="Scan details" sub={card.basis}>
          <dl className="dk-kv">
            {card.meta.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}
            {!card.meta.some(([k]) => k === "Review") && <div><dt>Review</dt><dd>{review}</dd></div>}
            <div><dt>Systems</dt><dd>{s.systems}</dd></div>
          </dl>
        </Card>
        <Card icon={<I.chip />} title="Jade model" sub="Model analysis for this scan" right={j?.online ? <Badge tone="ok" dot>Jade v1 · {j.seconds ?? 0} s</Badge> : <Badge tone="warn" dot>Offline</Badge>}>
          {j?.online ? (
            <dl className="dk-kv">
              {([["Found by Jade", j.counts?.jade_findings], ["Agreed with the rules", j.counts?.both], ["Only Jade", j.counts?.jade_only], ["Set aside by the grounding check", j.counts?.ungrounded_dropped]] as [string, number | undefined][]).map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v ?? 0}</dd></div>)}
            </dl>
          ) : (
            <>
              <p className="dk-prose dark">Results come from the rule checks only. The grade, findings and reports are complete.</p>
              <p className="dk-prose muted">Jade's own analysis is added when the model is back online.</p>
            </>
          )}
        </Card>
      </div>
      {j?.online && (j.explained?.length ?? 0) > 0 && <div className="free-jade"><JadeFreeCard j={j} /></div>}
      <Note>{f.note || "Jade gives readiness assessment and guidance only."}</Note>

      <div className="dk-sec-h"><h2>In the full report</h2><span>{f.locked_sections.length ? "Locked for this scan" : ""}</span></div>
      <div className="lk-grid three">
        <LockedCard section="findings" count={`${s.findings} findings`} />
        <LockedCard section="inventory" />
        {isSite
          ? <LockedCard section="certificates" count={s.website?.certificates_in_ct_logs != null ? `${s.website.certificates_in_ct_logs} certificates in public logs` : undefined} />
          : <LockedCard section="libraries" />}
      </div>
      <div className="lk-grid two">
        <LockedCard section="plan" />
        <LockedCard section="reports" />
      </div>
      <UnlockPanel />
    </div>
  );
}
