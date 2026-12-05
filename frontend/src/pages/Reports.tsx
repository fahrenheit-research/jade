import { ReactNode, useState } from "react";
import { Link } from "react-router-dom";
import { Badge, Card, I, PageTitle, SevBadge, Stat, Stats } from "../components/kit";
import { downloadText, lean, useJade } from "../store";

export default function Reports() {
  const { bundle, report, cbom, say } = useJade();
  const [busy, setBusy] = useState("");
  const run = async (k: string, fn: () => Promise<string>) => {
    setBusy(k);
    try { say(`Saved ${await fn()}`); } catch (e: any) { say(e.message); } finally { setBusy(""); }
  };
  const b = bundle!;
  const items = b.findings;
  const accepted = items.filter((x) => x.status === "accepted" && x.data.patch);
  const open = items.filter((x) => ["open", "needs_review"].includes(x.status)).length;
  const dismissed = items.filter((x) => x.status === "dismissed" || x.status === "false_positive").length;
  const files = b.site ? null : b.repo?.files ?? b.scan.files_scanned;
  const name = b.site?.domain ?? b.repo?.name ?? b.project.name;
  const exportPatch = () => { downloadText(accepted.map((x) => `# ${x.id}: ${x.data.file}:${x.data.line_start}\n${x.data.patch}\n`).join(""), "jade-accepted-fixes.patch", "text/x-diff"); say("Saved jade-accepted-fixes.patch"); };
  const cards: { k: string; title: string; body: string; icon: ReactNode; fmt: string; tags: string[]; foot: string; action: () => Promise<string> }[] = [
    { k: "board", title: "Board report", body: "The grade, systems at risk and the plan, for directors.", icon: <I.board />, fmt: "PDF", tags: ["Grade and score", "Systems at risk", "Migration plan"], foot: "2 pages", action: () => report("board") },
    { k: "eng", title: "Engineering report", body: "Every open finding with its location and suggested fix.", icon: <I.file />, fmt: "PDF", tags: ["Open findings", "File and line", "Suggested fixes"], foot: "All open findings", action: () => report("engineering") },
    { k: "cbom", title: "CBOM", body: "Your cryptographic bill of materials, for inventory tools.", icon: <I.box />, fmt: "JSON", tags: ["Algorithms", "Key sizes", "Libraries"], foot: "CycloneDX 1.6", action: cbom },
    { k: "bundle", title: "Scan data", body: "The complete scan, to reopen or compare later.", icon: <I.db />, fmt: "JSON", tags: ["Findings", "Statuses", "Plan"], foot: "Complete scan",
      action: async () => { const n = `jade-scan-${b.scan.id}.json`; downloadText(JSON.stringify(lean(b), null, 1), n, "application/json"); return n; } },
  ];

  return (
    <div className="page dk reports2">
      <PageTitle title="Reports" sub={[name, "Every file reflects current statuses, including dismissed findings and accepted fixes."]}
        actions={<button className="btn" disabled={!accepted.length} onClick={exportPatch}><I.share />Export patch file</button>} />

      <Stats>
        <Stat icon={<I.list />} label="Findings covered" value={items.length} note={b.site ? `From ${b.site.checks.length} checks` : `From ${files} ${files === 1 ? "file" : "files"} read`} />
        <Stat icon={<I.alert />} label="Open" value={open} note="Open or awaiting review" />
        <Stat icon={<I.check />} label="Accepted fixes" value={accepted.length} note="Ready to export as a patch" />
        <Stat icon={<I.x />} label="Dismissed" value={dismissed} note="Still listed in every report" />
      </Stats>

      <div className="dk-sec-h"><h2>Downloads</h2><span>Generated on demand from this scan</span></div>
      <div className="rp-grid">
        {cards.map((c) => (
          <section key={c.k} className="dk-card rp-card">
            <div className="rp-top"><span className="rp-ic">{c.icon}</span><Badge tone="outline">{c.fmt}</Badge></div>
            <h3>{c.title}</h3>
            <p>{c.body}</p>
            <div className="rp-tags">{c.tags.map((t) => <span key={t}>{t}</span>)}</div>
            <div className="rp-foot">
              <span>{c.foot}</span>
              <button className="btn" disabled={!!busy} onClick={() => run(c.k, c.action)}><I.download />{busy === c.k ? "Preparing" : "Download"}</button>
            </div>
          </section>
        ))}
      </div>

      <div className="dk-sec-h"><h2>Accepted fixes</h2><span>Jade never edits a repository</span></div>
      <Card icon={<I.code />} title="Patch file" sub="Accepted fixes export as one patch file you apply and review yourself." right={<Badge tone="outline">{accepted.length} accepted</Badge>}>
        {accepted.length ? (
          <>
            <ul className="rp-fixes">
              {accepted.map((x) => (
                <li key={x.id}>
                  <SevBadge s={x.data.severity} />
                  <Link to={`/findings/${x.id}?status=all`} className="tx"><b>{x.title}</b><code>{x.data.file}:{x.data.line_start}</code></Link>
                </li>
              ))}
            </ul>
            <button className="btn dark" onClick={exportPatch}><I.download />Export all accepted fixes</button>
          </>
        ) : (
          <div className="rp-empty">
            <span className="rp-ic"><I.code /></span>
            <b>No accepted fixes yet</b>
            <p>Accept a suggested fix on any finding and it will appear here, ready to export.</p>
            <Link to="/findings" className="btn">Review findings</Link>
          </div>
        )}
      </Card>
    </div>
  );
}
