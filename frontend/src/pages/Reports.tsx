import { useState } from "react";
import { Icon } from "../components/ui";
import { downloadText, lean, useJade } from "../store";

export default function Reports() {
  const { bundle, report, cbom, say } = useJade();
  const [busy, setBusy] = useState("");
  const run = async (k: string, fn: () => Promise<string>) => {
    setBusy(k);
    try { say(`Saved ${await fn()}`); } catch (e: any) { say(e.message); } finally { setBusy(""); }
  };
  const accepted = bundle!.findings.filter((x) => x.status === "accepted" && x.data.patch);
  const cards: { k: string; title: string; body: string; icon: JSX.Element; action: () => Promise<string>; label: string; tone?: string }[] = [
    { k: "board", title: "Board report", body: "Two pages for directors: the readiness grade, what it means, systems at risk and the four-phase plan.", icon: <Icon.doc />, action: () => report("board"), label: "Download PDF", tone: "cream tex-seigaiha" },
    { k: "eng", title: "Engineering report", body: "Every open finding with its location, explanation and suggested fix, grouped for the teams that will do the work.", icon: <Icon.doc />, action: () => report("engineering"), label: "Download PDF" },
    { k: "cbom", title: "CycloneDX CBOM", body: "The cryptographic bill of materials as CycloneDX 1.6 JSON, ready for your software inventory tools.", icon: <Icon.cube />, action: cbom, label: "Download JSON", tone: "jade tex-dots" },
    { k: "bundle", title: "Scan data", body: "The complete scan as JSON: findings, statuses, systems and plan. Keep it to reopen or compare later.", icon: <Icon.cube />, label: "Download JSON",
      action: async () => { const n = `jade-scan-${bundle!.scan.id}.json`; downloadText(JSON.stringify(lean(bundle!), null, 1), n, "application/json"); return n; } },
  ];
  return (
    <div className="page">
      <div className="page-head">
        <div className="lead">
          <span className="eyebrow">Reports</span>
          <h1>{bundle!.project.name}</h1>
          <p className="sub">Reports reflect the current statuses, so dismissed findings and accepted fixes are taken into account.</p>
        </div>
      </div>
      <div className="bento">
        {cards.map((c, i) => (
          <div key={c.k} className={`card hover choice ${i < 2 ? "c6" : "c6"} ${c.tone || ""}`}>
            <div className="ic">{c.icon}</div>
            <h2>{c.title}</h2>
            <p className="muted">{c.body}</p>
            <div><button className="btn dark" disabled={!!busy} onClick={() => run(c.k, c.action)}>{busy === c.k ? "Preparing" : c.label}</button></div>
          </div>
        ))}
        <div className="card c12">
          <div className="ttl"><h3>Accepted fixes</h3><span className="chip ok">{accepted.length}</span></div>
          <p className="small muted">Accepting a fix downloads a patch file. Jade never edits a repository.</p>
          <div style={{ marginTop: 10 }}>
            <button className="btn" disabled={!accepted.length} onClick={() => { downloadText(accepted.map((x) => `# ${x.id}: ${x.data.file}:${x.data.line_start}\n${x.data.patch}\n`).join(""), "jade-accepted-fixes.patch", "text/x-diff"); say("Saved jade-accepted-fixes.patch"); }}>Export all accepted fixes</button>
          </div>
        </div>
      </div>
    </div>
  );
}
