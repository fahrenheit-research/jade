import { Bundle, Derived, PROVIDER_LABEL, ResultRec, shortCommit, TRUNC_LABEL } from "../api";
import { CardData } from "./ReadinessCard";

/** Name, kind, date, grade and a short size note for the scan on screen, from the full bundle or the sealed free result. */
export interface ScanId { name: string; kind: string; date: Date | null; grade?: string; score?: number; size: string }

export function scanId(bundle: Bundle | null, derived: Derived | null, rec: ResultRec | null): ScanId | null {
  if (bundle) {
    const site = bundle.site, repo = bundle.repo, sc = bundle.scan;
    const name = site ? site.domain : repo ? repo.name : bundle.project.name.replace(/ \((sample|SBOM import|CBOM import)\)$/, "");
    const kind = site ? "Website" : repo ? `${PROVIDER_LABEL[repo.provider] || repo.provider} repository`
      : bundle.import ? (bundle.import.kind === "cbom" ? "CBOM import" : "SBOM import")
      : /\(sample\)/i.test(bundle.project.name) || bundle.project.source_type === "sample" ? "Sample codebase" : "Uploaded archive";
    const n = site ? site.checks.length : bundle.import ? bundle.import.components : repo?.files ?? sc.files_scanned;
    const unit = site ? "check" : bundle.import ? "component" : "file";
    return {
      name, kind,
      date: site ? new Date(site.scanned_at) : new Date(bundle.created_at * 1000),
      grade: site?.grade ?? derived?.risk.readiness.grade,
      score: site?.score ?? derived?.risk.readiness.score,
      size: n != null ? `${n} ${unit}${n === 1 ? "" : "s"}` : "",
    };
  }
  if (rec) {
    const f = rec.free;
    return {
      name: f.scope.name.replace(/ \(sample\)$/, ""),
      kind: { repository: "Repository", website: "Website", archive: "Uploaded archive", sbom: "SBOM import", cbom: "CBOM import", sample: "Sample codebase" }[f.scope.kind] || "Scan",
      date: new Date(rec.created_at * 1000), grade: f.grade, score: f.score,
      size: f.scope.website?.checks ? `${f.scope.website.checks} checks` : f.scope.import ? `${f.scope.import.components} components` : f.scope.files_scanned ? `${f.scope.files_scanned} files` : "",
    };
  }
  return null;
}

export const initials = (n: string) => n.replace(/[^A-Za-z0-9 ]/g, " ").split(/\s+/).filter(Boolean).slice(0, 2).map((w) => w[0]).join("").toUpperCase() || "?";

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

/** Data for the downloadable grade card. */
export function cardFor(bundle: Bundle, grade: string, score: number): CardData {
  const site = bundle.site, repo = bundle.repo, sc = bundle.scan;
  return site ? {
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
    meta: [["Files read", String(sc.files_scanned)], ["Review", bundle.jade?.online ? "Rules and Jade v1" : "Rule engine"]],
    basis: "Weighted by the severity of open findings.",
  };
}
