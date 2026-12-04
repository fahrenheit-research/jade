import { useState } from "react";
import { PROVIDER_LABEL } from "../api";
import { tone } from "./brand";
import { useJade } from "../store";

const fmtDate = (d: Date) => d.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });

/** The scan's identity, shown once under the top bar on every results page: grade, name, kind, date and score. */
export function ProjectStrip() {
  const { bundle, derived, rec, report, say } = useJade();
  const [busy, setBusy] = useState(false);
  if (!bundle && !rec) return null;

  let name = "", kind = "", date: Date | null = null, grade: string | undefined, score: number | undefined;
  if (bundle) {
    const site = bundle.site, repo = bundle.repo;
    name = site ? site.domain : repo ? repo.name : bundle.project.name.replace(/ \((sample|SBOM import|CBOM import)\)$/, "");
    kind = site ? "Website" : repo ? `${PROVIDER_LABEL[repo.provider] || repo.provider} repository`
      : bundle.import ? (bundle.import.kind === "cbom" ? "CBOM import" : "SBOM import")
      : /\(sample\)/i.test(bundle.project.name) || bundle.project.source_type === "sample" ? "Sample codebase" : "Uploaded archive";
    date = site ? new Date(site.scanned_at) : new Date(bundle.created_at * 1000);
    grade = site?.grade ?? derived?.risk.readiness.grade;
    score = site?.score ?? derived?.risk.readiness.score;
  } else if (rec) {
    const f = rec.free;
    name = f.scope.name.replace(/ \(sample\)$/, "");
    kind = { repository: "Repository", website: "Website", archive: "Uploaded archive", sbom: "SBOM import", cbom: "CBOM import", sample: "Sample codebase" }[f.scope.kind] || "Scan";
    date = new Date(rec.created_at * 1000);
    grade = f.grade; score = f.score;
  }
  const t = grade ? tone(grade) : null;

  return (
    <div className="pstrip">
      <span className={`pstrip-grade ${grade ? "" : "skel"}`} style={t ? { color: t.ink, background: t.tint } : undefined} aria-label={grade ? `Grade ${grade}` : "Grading"}>{grade || ""}</span>
      <div className="pstrip-id">
        <h1 title={name}>{name}</h1>
        <p>
          {kind}{date ? <> · scanned {fmtDate(date)}</> : null}
          {score != null && t ? <> · {score} / 100 · {t.label}</> : null}
        </p>
      </div>
      {bundle && (
        <button className="btn sm" disabled={busy} onClick={async () => { setBusy(true); try { say(`Saved ${await report("board")}`); } catch (e: any) { say(e.message); } finally { setBusy(false); } }}>
          {busy ? "Preparing" : "Download report"}
        </button>
      )}
    </div>
  );
}
