export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Status = "open" | "needs_review" | "accepted" | "dismissed" | "false_positive" | "rejected";

export interface FindingData {
  id: string; file: string; line_start: number; line_end: number; language: string;
  category: "code" | "config" | "certificate" | "dependency"; algorithm: string; key_size: number | null;
  library: string | null; protocol: string | null; usage: string; quantum_vulnerable: boolean; severity: Severity;
  hndl_risk: number; confidence: number; rationale: string; suggested_fix: string; patch: string | null;
}

/** A finding row exactly as the server stores it. The browser keeps these in the bundle. */
export interface Finding {
  id: string; scan_id: string; project_id: string; fingerprint: string; status: Status; status_reason: string | null;
  system: string; rule_id: string; title: string; source: "model" | "rules"; snippet: string; model_note: string | null;
  extra: Record<string, any>; data: FindingData;
}

export interface Scan {
  id: string; status: string; phase: string; files_found: number; files_scanned: number; candidates: number; reviewed: number;
  findings: number; model_calls: number; needs_review: number; rejected: number; model_name: string; model_used: number;
  started_at: number; finished_at: number | null; error: string | null; log: { t: number; msg: string }[];
}

export interface SystemRow { project_id?: string; name: string; data_lifetime_years: number; internet_exposure: number; edited: number | boolean }
export interface Step { key: string; title: string; detail: string; systems: string[]; finding_ids: string[]; finding_count: number; effort: "S" | "M" | "L"; written_by?: string }
export interface Phase { key: string; name: string; window: string; summary: string; steps: Step[] }
export interface PlanData { phases: Phase[]; totals: { open_findings: number; systems: number }; generated_by: string }

export interface SiteCheck { id: string; title: string; status: "pass" | "warn" | "fail" | "info"; value: string; explanation: string }
export interface Site {
  domain: string; ip: string; grade: string; score: number; scanned_at: string; duration_ms: number; checks: SiteCheck[]; summary: string;
  explanation: string; explained_by: "model" | "rules"; model: string | null;
  facts: { hybrid_pq: boolean; pq_groups: string[]; negotiated_group: string | null; pq_negotiated: boolean; negotiated_cipher: string | null;
    tls_versions: Record<string, boolean>; cert_key: string; cert_signature: string; chain_valid: boolean; days_to_expiry: number | null; hsts: string | null };
}

export interface RepoMeta {
  provider: "github" | "gitlab" | "bitbucket"; host: string; name: string; url: string; ref: string; requested_ref?: string | null;
  commit: string | null; archive_kb?: number; files?: number; fetch_ms?: number; skipped?: Record<string, number>;
  truncated?: "size" | "files" | "time" | "stream" | "" | null | false; private?: boolean; entries?: number;
}
export interface CTCert {
  crtsh_id: number | string; common_name: string | null; names: string[]; name_count: number; issuer: string; not_before: string | null; not_after: string | null;
  wildcard: boolean; key_algorithm: string | null; key_size: number | null; signature_algorithm: string | null; url: string;
}
export interface CTInventory {
  status: "ok" | "unavailable"; source?: "crt.sh" | "certspotter"; domain: string; reason?: string; total?: number; unique_names?: number;
  wildcards?: number; wildcard_names?: string[]; issuers?: { name: string; count: number }[]; issuer_count?: number; expiring_30d?: number;
  expiring_90d?: number; next_expiry?: string | null; median_lifetime_days?: number | null; max_lifetime_days?: number | null;
  key_families_inferred?: Record<string, number>; key_families_measured?: Record<string, number>; key_types?: Record<string, number>;
  signature_algorithms?: Record<string, number>; sampled?: number; certificates?: CTCert[]; partial?: boolean; queried_at?: string; fallback_from?: string;
}
export interface ImportMeta { kind: "sbom" | "cbom"; format: string; filename?: string; components: number; crypto_libraries: number; crypto_assets: number; unmapped_assets?: number; from_jade_cli?: boolean; truncated?: boolean }

/** The free view the server sends in clear for every scan. */
export interface FreeFinding { id: string; title: string; severity: Severity; algorithm: string; usage: string; quantum_vulnerable: boolean; system: string; file: string; line: number; hndl_risk: number; summary: string }
export interface FreeView {
  view: "free"; scan_id: string; grade: string; score: number; verdict: string;
  scope: {
    kind: "repository" | "website" | "archive" | "sbom" | "cbom" | "sample"; name: string; files_scanned: number; findings: number;
    by_severity: Partial<Record<Severity, number>>; quantum_vulnerable: number; systems: number; model_used: boolean; source_type?: string;
    repository?: { provider: string; name: string; url: string; ref: string; commit: string | null; files: number; truncated?: string | null | false; private?: boolean };
    website?: { domain: string; certificates_in_ct_logs?: number | null; ct_status?: string | null; checks?: number };
    import?: { kind: string; format: string; components: number; crypto_assets: number; crypto_libraries?: number };
  };
  top_findings: FreeFinding[]; locked_sections: string[]; note: string; jade?: JadeFree;
}
export interface Entitlement { mode: "dev" | "enforced"; scan_id: string; unlocked: boolean; locked_sections?: string[] }
/** What the browser keeps for one result: the free view, the sealed full result and (once unlocked) the token. */
export interface ResultRec { scan_id: string; free: FreeView; sealed: string; token?: string | null; mode: "dev" | "enforced"; created_at: number; kind?: string }
export interface PQSupport { status: "supported" | "upgrade" | "unknown" | "none" | "check"; label: string; note: string; min_version?: string; algorithms?: string; source?: string }
export interface Milestone { date: string; year: number; label: string; detail: string }
export interface Timelines { verified_on: string; note: string; sources: { id: string; name: string; status: string; url: string; milestones: Milestone[] }[]; by_phase: Record<string, string[]> }

export interface Bundle {
  v: number; site?: Site & { ct?: CTInventory }; repo?: RepoMeta; import?: ImportMeta;
  project: { id: string; name: string; source_type: string; created_at: number; git_branch?: string | null; git_commit?: string | null };
  scan: Scan; findings: Finding[]; systems: SystemRow[]; plan: PlanData | null; sources: Record<string, string[]>;
  years_to_crqc: number; created_at: number; jade?: JadeResult;
}

export interface Readiness { score: number; grade: string; open: number; by_severity: Record<Severity, number>; quantum_vulnerable: number; post_quantum_assets: number }
export interface Sys {
  name: string; hndl: number; lifetime_years: number; lifetime_score: number; exposure: number; effort: number;
  migration_years: number; overall: number; mosca_at_risk: boolean; open_findings: number; quantum_vulnerable: number; edited: boolean;
}
export interface Ranked { id: string; title: string; file: string; line: number; system: string; algorithm: string; severity: Severity; usage: string; score: number; hndl_risk: number; quantum_vulnerable: boolean; status: Status }
export interface RiskData { years_to_crqc: number; systems: Sys[]; ranked: Ranked[]; readiness: Readiness }
export interface Asset {
  name: string; algorithm: string; key_size: number | null; library: string | null; protocol: string | null; usages: string[];
  locations: { file: string; line: number; finding_id: string }[]; count: number; quantum_vulnerable: boolean;
  max_severity: Severity; asset_type: string; files: string[];
}
export interface Cert { subject: string; issuer: string; key_algorithm: string; key_size: number; signature_algorithm: string; not_after: string; is_ca: boolean; files: string[] }
export interface Library { name: string; versions: string[]; files: string[]; pq?: PQSupport | null; package?: string | null }
export interface Inventory { assets: Asset[]; certificates: Cert[]; libraries: Library[]; totals: Record<string, number> }
export interface Derived { risk: RiskData; inventory: Inventory; systems: SystemRow[] }

export interface Info {
  hosted: boolean; version: string;
  model: { endpoint_host: string; name: string; key_configured: boolean; enabled: boolean; concurrency: number; max_tokens: number };
  limits: { upload_mb: number; request_body_mb: number; scans_per_hour: number; time_budget_s: number; site_scans_per_hour?: number; repo_scans_per_hour?: number; repo_archive_mb?: number; repo_max_files?: number };
  samples?: { id: string; name: string; blurb: string; download: string | null; available: boolean }[];
  network: { offline_mode: boolean; allowed_host: string | null; blocked_attempts: number; model_requests: number };
  jade?: { configured: boolean; online: boolean; name: string };
}

export interface JadeExplained { id: string; title: string; file: string; line: number; severity: string; algorithm?: string; text: string }
export interface JadeCounts { rule_findings: number; jade_findings: number; both: number; jade_only: number; rules_only: number; ungrounded_dropped: number }
export interface JadeFree { online: boolean; name?: string; notice?: string | null; counts?: JadeCounts; seconds?: number; calls?: { label?: string; ok?: boolean; seconds?: number; tokens?: number }[];
  explained?: JadeExplained[]; cbom_valid?: boolean; hndl_systems?: number; patch?: boolean }
export interface JadeResult {
  online: boolean; name?: string; notice?: string; seconds: number; counts: JadeCounts; calls: { task: string; label?: string; ok?: boolean; seconds?: number; tokens?: number }[];
  agreement: { file: string; line: number; algorithm: string; key_size?: number | null; severity?: string; jade_severity?: string | null; source: "both" | "jade" | "rules" }[];
  explained?: JadeExplained[]; certificates?: { subject_cn?: string; key_algorithm?: string; key_size?: number; quantum_vulnerable?: boolean }[];
  cbom?: { present: boolean; valid: boolean; error?: string | null; components?: { name: string; assetType?: string; primitive?: string; level?: number }[]; document?: string; truncated?: boolean };
  hndl?: { ranking: { rank: number; system: string; score?: number | null }[]; assumptions?: { lifetime: number; migration: number } };
  patch?: { target: string; found: boolean; diff: string };
}
/** What the unlock button costs, in the visitor's currency, as the server worked it out. */
export interface CheckoutPrice { amount: number; currency: string; display: string; currencies: string[] }

/** Which unlock routes this deployment actually offers. */
export interface Entitlement { mode: "dev" | "enforced"; payments: boolean; team_unlock: boolean }

export class LockedError extends Error {}
export class PaywallError extends Error {}

/** Unlock token for the result on screen; sent as X-Jade-Unlock on routes that take the full bundle back. */
let unlockToken: string | null = null;
export const setUnlockToken = (t: string | null | undefined) => { unlockToken = t || null; };
const unlockHeader = (): Record<string, string> => (unlockToken ? { "X-Jade-Unlock": unlockToken } : {});

async function handle(r: Response) {
  if (r.ok) return r;
  let msg = `${r.status} ${r.statusText}`;
  let code = "";
  try {
    const j = await r.json();
    msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail);
    code = j.code || "";
  } catch { /* not JSON */ }
  if (r.status === 402) throw new PaywallError(msg);
  if (r.status === 401 && code === "locked") {
    window.dispatchEvent(new CustomEvent("jade:locked"));
    throw new LockedError(msg);
  }
  throw new Error(msg);
}

export async function req<T>(method: string, url: string, body?: unknown): Promise<T> {
  const r = await handle(await fetch(url, {
    method, credentials: "same-origin",
    headers: body !== undefined ? { "Content-Type": "application/json", ...unlockHeader() } : unlockHeader(),
    body: body !== undefined ? JSON.stringify(body) : undefined,
  }));
  const ct = r.headers.get("content-type") || "";
  return (ct.includes("json") ? r.json() : r.text()) as Promise<T>;
}

export const api = {
  get: <T,>(u: string) => req<T>("GET", u),
  post: <T,>(u: string, b?: unknown) => req<T>("POST", u, b ?? {}),
};

export function saveBlob(blob: Blob, name: string) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 3000);
}

/** POST JSON and save the binary reply as a download. */
export async function postDownload(url: string, body: unknown, fallbackName: string) {
  const r = await handle(await fetch(url, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json", ...unlockHeader() }, body: JSON.stringify(body) }));
  const cd = r.headers.get("content-disposition") || "";
  const name = /filename="([^"]+)"/.exec(cd)?.[1] || fallbackName;
  saveBlob(await r.blob(), name);
  return name;
}

export interface ScanEvent { type: string; [k: string]: any }

/** Start a hosted scan and read the NDJSON stream. Works whether or not the platform streams the body. */
export type ScanBody = FormData | { target: string; use_model: boolean } | { url: string; ref?: string; use_model: boolean; token?: string; username?: string };
export interface ResultEvent { type: "result"; free?: FreeView; sealed?: string; entitlement?: Entitlement; locked?: boolean; bundle?: Bundle }
export async function streamScan(form: ScanBody, onEvent: (e: ScanEvent) => void, signal?: AbortSignal): Promise<ResultEvent> {
  const json = !(form instanceof FormData);
  const endpoint = !json ? "/api/hosted/scan" : "url" in form ? "/api/hosted/repo-scan" : "/api/hosted/site-scan";
  const r = await handle(await fetch(endpoint, json
    ? { method: "POST", body: JSON.stringify(form), headers: { "Content-Type": "application/json" }, credentials: "same-origin", signal }
    : { method: "POST", body: form as FormData, credentials: "same-origin", signal }));
  const reader = r.body?.getReader();
  let buf = "";
  let result: ResultEvent | null = null;
  let error = "";
  const take = (line: string) => {
    if (!line.trim()) return;
    let e: ScanEvent;
    try { e = JSON.parse(line); } catch { return; }
    if (e.type === "result") { result = e as unknown as ResultEvent; e = { type: "result" }; }
    else if (e.type === "error") error = e.detail;
    onEvent(e);
  };
  if (reader) {
    const dec = new TextDecoder();
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let i;
      while ((i = buf.indexOf("\n")) >= 0) { take(buf.slice(0, i)); buf = buf.slice(i + 1); }
    }
  } else {
    buf = await r.text();
  }
  buf.split("\n").forEach(take);
  if (error) throw new Error(error);
  if (!result) throw new Error("The scan ended without a result. The request may have run out of time; try again with the model pass off.");
  return result;
}

/** Upload an SBOM (CycloneDX or SPDX) or a CBOM from jade-cli. One JSON reply in the same envelope as a scan. */
export async function importBom(file: Blob, fileName: string, kind: "sbom" | "cbom"): Promise<ResultEvent> {
  const fd = new FormData();
  fd.set("file", file, fileName);
  const r = await handle(await fetch(`/api/hosted/${kind}-import`, { method: "POST", body: fd, credentials: "same-origin" }));
  return r.json();
}

/** Open the full bundle for a sealed result with an unlock token (streamed by the server). */
export async function openFull(sealed: string, token?: string | null): Promise<Bundle> {
  const r = await handle(await fetch("/api/hosted/full", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ sealed, unlock_token: token || undefined }) }));
  const j = await r.json();
  return j.bundle as Bundle;
}

export const REVIEW_LABEL = { model: "Model-reviewed", rules: "Rule-reviewed" } as const;
/** Which pass assessed a finding: extra.review from v5 scans, else the finding source. */
export const reviewOf = (f: { source: string; extra?: Record<string, any> }): "model" | "rules" => (f.extra?.review === "rules" ? "rules" : f.extra?.review === "model" || f.source === "model" ? "model" : "rules");
export const TRUNC_LABEL: Record<string, string> = {
  size: "the repository is larger than the scan limit", files: "it has more relevant files than the scan limit",
  time: "the download ran out of time", stream: "the archive stream ended early",
};

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
export const SEV_COLOUR: Record<Severity, string> = { critical: "#B23A26", high: "#C8643B", medium: "#D9A52B", low: "#9AA59C", info: "#2C6C44" };
export const STATUS_LABEL: Record<Status, string> = {
  open: "Open", needs_review: "Needs review", accepted: "Fix accepted", dismissed: "Dismissed",
  false_positive: "False positive", rejected: "Set aside by model",
};
export const USAGE_LABEL: Record<string, string> = {
  key_exchange: "Key exchange", signature: "Signature", encryption: "Encryption", hashing: "Hashing", random: "Random", other: "Other",
};
export const LANG_LABEL: Record<string, string> = {
  python: "Python", java: "Java", go: "Go", javascript: "JavaScript", typescript: "TypeScript", c: "C", cpp: "C++", csharp: "C#",
  nginx: "nginx", apache: "Apache", haproxy: "HAProxy", openssh: "OpenSSH", openvpn: "OpenVPN", wireguard: "WireGuard",
  ipsec: "IPsec", tls: "TLS endpoint", http: "HTTP headers", kubernetes: "Kubernetes", terraform: "Terraform", ansible: "Ansible", certificate: "Certificate", dependency: "Dependency",
};
export const lang = (l: string) => LANG_LABEL[l] ?? l;
export const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
export const shortCommit = (c?: string | null) => (c ? c.slice(0, 7) : "");
export const PROVIDER_LABEL: Record<string, string> = { github: "GitHub", gitlab: "GitLab", bitbucket: "Bitbucket" };
export const shortModel = (m?: string | null) => (m ? m.split("/").pop() || m : "");
