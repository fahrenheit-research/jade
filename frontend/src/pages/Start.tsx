import { useMemo, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { JadeStatus } from "../components/Jade";
import { Icon, InkProgress, Tick } from "../components/ui";
import { useJade } from "../store";
import { MAX_SEND, slimZip } from "../zip";

const STAGES: [string, string[]][] = [
  ["Read the files", ["walking"]],
  ["Find cryptography", ["prepass"]],
  ["Model review", ["model"]],
  ["Risk and plan", ["aggregating", "planning", "done"]],
];
const SITE_STAGES: [string, string[]][] = [
  ["Connect", ["walking"]],
  ["TLS checks", ["prepass"]],
  ["Model review", ["model"]],
  ["Grade and plan", ["aggregating", "planning", "done"]],
];

function fmt(sec: number) {
  const m = Math.floor(sec / 60), s = Math.floor(sec % 60);
  return m ? `${m} min ${String(s).padStart(2, "0")} s` : `${s} s`;
}
const mb = (n: number) => `${(n / 1024 / 1024).toFixed(n > 10 * 1024 * 1024 ? 0 : 1)} MB`;

const GIT_RE = /^(https?:\/\/)?(www\.)?(github\.com|gitlab\.com|bitbucket\.org)\/[^/\s]+\/[^/\s]+/i;
const SITE_RE = /^(https?:\/\/)?([a-z0-9-]+\.)+[a-z]{2,}(:443)?(\/\S*)?$/i;
type Kind = "git" | "site" | "zip" | "sbom" | "cbom" | "none" | "unknown";
const BOM_MAX = 4 * 1024 * 1024;

/** Tell a code archive from a bill of materials by name and content. CycloneDX JSON or XML, SPDX JSON or tag-value. */
async function detectFile(f: File): Promise<{ kind: "zip" | "sbom" | "cbom"; label: string } | { error: string }> {
  const head = new Uint8Array(await f.slice(0, 4).arrayBuffer());
  if (/\.zip$/i.test(f.name) || (head[0] === 0x50 && head[1] === 0x4b)) return { kind: "zip", label: "Archive" };
  if (f.size > BOM_MAX) return { error: `That file is ${mb(f.size)}. A bill of materials can be up to 4 MB; for code, choose a .zip.` };
  const text = await f.text();
  const t = text.slice(0, 200000);
  const cdxJson = /"bomFormat"\s*:\s*"CycloneDX"/i.test(t);
  const cdxXml = /<bom[\s>]/.test(t) && /cyclonedx/i.test(t);
  const spdxJson = /"spdxVersion"\s*:/.test(t);
  const spdxTag = /^\s*SPDXVersion:\s*SPDX-/m.test(t);
  if (!(cdxJson || cdxXml || spdxJson || spdxTag)) return { error: "Choose a .zip of your code, or an SBOM in CycloneDX (JSON or XML) or SPDX (JSON or tag-value)." };
  const label = cdxJson ? "CycloneDX JSON" : cdxXml ? "CycloneDX XML" : spdxJson ? "SPDX JSON" : "SPDX tag-value";
  if (cdxJson && /"cryptographic-asset"/.test(text)) return { kind: "cbom", label: "CycloneDX CBOM" };
  return { kind: "sbom", label };
}

/** Overall progress across every stage, so the bar moves forward smoothly from start to finish. */
function overall(phase: string, s: { files_found: number; files_scanned: number; candidates: number; reviewed: number }, model: boolean) {
  const r = (a: number, b: number, k: number) => a + (b - a) * Math.max(0, Math.min(1, k));
  switch (phase) {
    case "fetching": return 6;
    case "walking": return 14;
    case "prepass": return r(18, model ? 34 : 70, s.files_found ? s.files_scanned / s.files_found : 0.5);
    case "model": return r(36, 90, s.candidates ? s.reviewed / s.candidates : 0);
    case "aggregating": return 92;
    case "planning": return 96;
    case "done": return 100;
    default: return 3;
  }
}

const PER_PAGE = 8;
/** Recent scan names end in "(website)" or "(sample)"; anything else is code. */
function scanType(name: string): { k: "site" | "code"; label: string; name: string } {
  if (/\s\(website\)$/i.test(name)) return { k: "site", label: "Website", name: name.replace(/\s\(website\)$/i, "") };
  if (/\s\(sample\)$/i.test(name)) return { k: "code", label: "Sample codebase", name: name.replace(/\s\(sample\)$/i, "") };
  return { k: "code", label: "Codebase", name };
}
const initials = (n: string) => n.replace(/[^A-Za-z0-9 ]/g, " ").split(/\s+/).filter(Boolean).slice(0, 2).map((w) => w[0]).join("").toUpperCase() || "?";
const ico = (d: string) => () => <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round"><path d={d} /></svg>;
/** Card copy for the bundled samples: a sector label and a one-line summary of the full blurb. */
const SAMPLE_META: Record<string, { cat: string; line: string; icon: ReturnType<typeof ico> }> = {
  northwind: { cat: "Mixed estate", line: "Services, web servers, VPN and SSH across six languages.", icon: ico("M5 12a2 2 0 1 0 0-.01M17 6a2 2 0 1 0 0-.01M17 18a2 2 0 1 0 0-.01M7 12h4m0 0V7.5a1.5 1.5 0 0 1 1.5-1.5H15m-4 6v4.5a1.5 1.5 0 0 0 1.5 1.5H15") },
  meridian: { cat: "Payments", line: "A payments API with RSA signing and ECDH session keys.", icon: ico("M4 10h16M12 4l8 4H4l8-4ZM6 10v7m4-7v7m4-7v7m4-7v7M4 20h16") },
  kestrel: { cat: "Healthcare", line: "Patient records with RSA key wrapping and 3DES archives.", icon: ico("M12 20s-7-4.4-7-10a4 4 0 0 1 7-2.6A4 4 0 0 1 19 10c0 5.6-7 10-7 10ZM8 12h2l1-2 2 4 1-2h2") },
  atlas: { cat: "Energy", line: "Meter firmware, a Go gateway and VPN tunnels at the edge.", icon: ico("M13 3 5 14h6l-1 7 8-11h-6l1-7Z") },
};
const when = (t: number) => new Date(t * 1000).toLocaleString("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });

export default function Start() {
  const { info, scan, startScan, recent, openRecent, say } = useJade();
  const nav = useNavigate();
  const keyOk = !!info?.model.key_configured;
  const [useModel] = useState(true);
  const [text, setText] = useState("");
  const [ref, setRef] = useState("");
  const [token, setToken] = useState("");
  const [user, setUser] = useState("");
  const [help, setHelp] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [fileKind, setFileKind] = useState<{ kind: "zip" | "sbom" | "cbom"; label: string } | null>(null);
  const [over, setOver] = useState(false);
  const [prep, setPrep] = useState("");
  const [rf, setRf] = useState<"all" | "site" | "code">("all");
  const [rq, setRq] = useState("");
  const [rp, setRp] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  const field = useRef<HTMLInputElement>(null);
  const samples = (info?.samples || [{ id: "northwind", name: "Northwind Ledger (sample)", blurb: "", download: null, available: true }]).filter((x) => x.available);
  const model = keyOk && useModel;
  const cap = (info?.limits.upload_mb ?? 20) * 1024 * 1024;

  const kind: Kind = useMemo(() => {
    if (file) return fileKind?.kind || "zip";
    const t = text.trim();
    if (!t) return "none";
    if (GIT_RE.test(t)) return "git";
    if (SITE_RE.test(t)) return "site";
    return "unknown";
  }, [text, file, fileKind]);
  const ready = kind === "git" || kind === "site" || kind === "zip" || kind === "sbom" || kind === "cbom";
  const bitbucket = kind === "git" && /bitbucket\.org/i.test(text);

  const hint = {
    none: "Paste a website such as example.org or a GitHub, GitLab or Bitbucket address, or drop a .zip of your code or an SBOM.",
    site: `Website: Jade connects on port 443 and grades TLS, key exchange and the certificate chain. ${model ? "About 20 seconds." : "A few seconds."}`,
    git: "Git repository: Jade streams the archive, keeps only the files it can assess and deletes them after the scan. Large repositories are supported.",
    sbom: file ? `SBOM (${fileKind?.label}): ${file.name}. Jade maps the libraries to their post-quantum readiness. The grade covers libraries only.` : "",
    cbom: file ? `CBOM (${fileKind?.label}): ${file.name}. Jade grades the cryptographic assets it declares, without any source code.` : "",
    zip: file ? `Archive: ${file.name}, ${mb(file.size)}. Binaries and build folders are removed in your browser first.` : "",
    unknown: "That does not look like a website or a repository address yet.",
  }[kind];

  async function pick(f: File | null) {
    if (!f) return;
    const d = await detectFile(f);
    if ("error" in d) { say(d.error); return; }
    setFileKind(d); setFile(f); setText("");
  }

  async function go() {
    if (!ready) { field.current?.focus(); return; }
    let ok = false;
    if (kind === "site") {
      ok = await startScan({ source: "site", target: text.trim().replace(/^https?:\/\//i, "").split(/[/?#]/)[0], useModel: model });
    } else if (kind === "git") {
      const tok = token.trim();
      setToken(""); // used for this one request only
      ok = await startScan({ source: "git", url: text.trim(), ref: ref.trim() || undefined, token: tok || undefined, username: (bitbucket && user.trim()) || undefined, useModel: model });
    } else if ((kind === "sbom" || kind === "cbom") && file) {
      ok = await startScan({ source: kind, file, fileName: file.name, useModel: false });
    } else if (kind === "zip" && file) {
      if (file.size > cap) { say(`That archive is ${mb(file.size)}. The limit is ${mb(cap)}.`); return; }
      let blob: Blob;
      try {
        setPrep("Preparing the archive in your browser");
        const s = await slimZip(file);
        if (s.sentBytes > MAX_SEND) { setPrep(""); say(`After removing binaries and build folders the archive is still ${mb(s.sentBytes)}. Upload a smaller part of the repository (under 4 MB packed).`); return; }
        if (s.kept === 0) { setPrep(""); say("The archive holds no source, configuration or certificate files."); return; }
        blob = s.blob;
      } catch (e: any) { setPrep(""); say(e.message); return; }
      setPrep("");
      ok = await startScan({ source: "upload", file: blob, fileName: file.name, useModel: model });
    }
    if (ok) nav("/overview");
  }

  async function goSample(id: string, name: string) {
    const ok = await startScan({ source: "sample", sample: id, sampleName: name, useModel: model });
    if (ok) nav("/overview");
  }

  const stages = scan.kind === "git" ? [["Fetch the archive", ["fetching"]] as [string, string[]], ...STAGES] : scan.kind === "site" ? SITE_STAGES
    : scan.kind === "bom" ? [["Read the bill of materials", ["prepass"]], ["Grade and plan", ["done"]]] as [string, string[]][] : STAGES;
  const stageIdx = stages.findIndex(([, ks]) => ks.includes(scan.phase));
  const pct = overall(scan.phase, scan, !!scan.model);
  const showProgress = scan.running || !!scan.error;
  const icon = kind === "git" ? <Icon.branch /> : kind === "zip" ? <Icon.zip /> : kind === "sbom" || kind === "cbom" ? <Icon.cube /> : kind === "site" ? <Icon.globe /> : <Icon.search />;

  return (
    <div className="page start">
      <section className={`hero dk ${over ? "over" : ""}`}
        onDragOver={(e) => { if (showProgress) return; e.preventDefault(); setOver(true); }}
        onDragLeave={(e) => { if (e.currentTarget === e.target) setOver(false); }}
        onDrop={(e) => { e.preventDefault(); setOver(false); pick(e.dataTransfer.files?.[0] || null); }}>
        <span className="hero-eb">Jade · Post-quantum readiness</span>
        <h1>Is your cryptography <span className="soft">ready for quantum?</span></h1>
        <p className="lead">Scan a website or a codebase. Get a grade from A to F and a plan for what to change first.</p>

        {!showProgress && (
          <form className="omni-wrap" onSubmit={(e) => { e.preventDefault(); go(); }}>
            <div className={`omni k-${kind}`}>
              <span className="omni-ic" aria-hidden>{icon}</span>
              {file ? (
                <span className="omni-file"><b>{file.name}</b><span className="muted">{mb(file.size)}</span>
                  <button type="button" className="iconbtn" aria-label="Remove the file" onClick={() => { setFile(null); setFileKind(null); }}><Icon.close /></button></span>
              ) : (
                <input ref={field} aria-label="Website, Git repository address or zip" placeholder="Website, Git link or .zip"
                  value={text} onChange={(e) => setText(e.target.value)} autoComplete="off" spellCheck={false} inputMode="url" autoFocus />
              )}
              <button type="button" className="iconbtn attach" onClick={() => input.current?.click()} aria-label="Choose a .zip or an SBOM file" title="Choose a .zip or an SBOM (CycloneDX or SPDX)"><Icon.upload /></button>
              <input ref={input} type="file" accept=".zip,application/zip,.json,.xml,.spdx,.cdx,.txt" hidden onChange={(e) => { pick(e.target.files?.[0] || null); e.target.value = ""; }} />
              <button className="btn primary lg" type="submit" aria-disabled={!ready || !!prep} data-ready={ready}>{prep ? "Preparing" : "Scan"} <Icon.arrow /></button>
            </div>
            {kind === "git" && (
              <div className="git-extra">
                <div className={`git-fields ${bitbucket && token ? "three" : ""}`}>
                  <label><span>Branch or tag <em>optional</em></span>
                    <input aria-label="Branch or tag (optional)" placeholder="Default branch" value={ref} onChange={(e) => setRef(e.target.value)} autoComplete="off" spellCheck={false} /></label>
                  <label><span>Access token (private repositories) <em>optional</em></span>
                    <input type="password" aria-label="Access token for a private repository (optional)" placeholder="Read-only token" value={token} onChange={(e) => setToken(e.target.value)} autoComplete="off" spellCheck={false} /></label>
                  {bitbucket && token && (
                    <label><span>Bitbucket username</span>
                      <input aria-label="Bitbucket username (for app passwords)" placeholder="For app passwords" value={user} onChange={(e) => setUser(e.target.value)} autoComplete="off" spellCheck={false} /></label>
                  )}
                </div>
                <p className="xs muted tok-note">Use a read-only token. It is used once for this download and never stored. <button type="button" className="linkbtn" aria-expanded={help} onClick={() => setHelp(!help)}>Which token?</button></p>
                {help && (
                  <ul className="tok-help xs">
                    <li><b>GitHub</b>: a fine-grained personal access token with Contents: read on the repository. <a href="https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens" target="_blank" rel="noreferrer">GitHub guide</a></li>
                    <li><b>GitLab</b>: a personal, project or group access token with the read_repository scope. <a href="https://docs.gitlab.com/user/profile/personal_access_tokens/" target="_blank" rel="noreferrer">GitLab guide</a></li>
                    <li><b>Bitbucket</b>: a repository access token with Repositories: read, or an app password with your username. <a href="https://support.atlassian.com/bitbucket-cloud/docs/repository-access-tokens/" target="_blank" rel="noreferrer">Bitbucket guide</a></li>
                  </ul>
                )}
              </div>
            )}
            {kind === "none" && !prep ? (
              <div className="modes">
                <button type="button" onClick={() => field.current?.focus()}><Icon.globe /> Website</button>
                <button type="button" onClick={() => field.current?.focus()}><Icon.branch /> Git repository</button>
                <button type="button" onClick={() => input.current?.click()}><Icon.doc /> .zip or SBOM</button>
              </div>
            ) : (
              <p className={`hint ${kind === "unknown" ? "warn" : ""}`} aria-live="polite">{prep || hint}</p>
            )}
            <div className="local-row">
              <Link className="btn local-btn" to="/local">Run Jade locally</Link>
              <span>For code that cannot leave your network</span>
            </div>
          </form>
        )}
        {!showProgress && <div className="hero-status"><JadeStatus /></div>}
        {over && <div className="drop-veil" aria-hidden><Icon.upload /> Drop a .zip or an SBOM to scan it</div>}
      </section>

      {showProgress ? (
        <section className="panel progress-panel" aria-live="polite">
          <div className="ttl">
            <h3>{scan.running ? "Scanning" : "Scan stopped"} <span className="muted" style={{ fontWeight: 600 }}>{scan.name}</span></h3>
            <span className="num small muted">{fmt(scan.elapsed)}</span>
          </div>
          <InkProgress value={scan.running ? pct : scan.error ? pct : 100} busy={scan.running} />
          <div className="stages">
            {stages.map(([label, ks], i) => {
              const done = i < stageIdx || scan.phase === "done";
              return (
                <div key={label} className={`stage ${done ? "done" : i === stageIdx ? "on" : ""}`}>
                  <span className="b">{done && <Tick size={10} />}</span>{label}{ks.includes("model") && !scan.model ? <span className="muted"> (off)</span> : null}
                </div>
              );
            })}
          </div>
          <div className="row small muted" style={{ justifyContent: "space-between" }}>
            <span className="num">{scan.files_found} files · {scan.candidates} candidates · {scan.reviewed} reviewed</span>
            <span>{info?.jade?.online ? "Rule checks, then Jade v1" : "Rule checks only (model offline)"}</span>
          </div>
          {scan.error && <div className="notice err">{scan.error}</div>}
          {scan.log.length > 0 && (
            <details className="logbox"><summary>Scan log</summary>
              <div className="log">{scan.log.map((l, i) => <div key={i}><span className="tm">{String(Math.round(l.t)).padStart(3, " ")} s</span>{l.msg}</div>)}</div>
            </details>
          )}
          {scan.running ? <p className="xs muted">Keep this tab open. {scan.kind === "site" ? "A website takes about ten to thirty seconds." : scan.kind === "git" ? "A small repository takes about half a minute; a very large one can take several minutes." : scan.kind === "bom" ? "A bill of materials takes a few seconds." : "A sample takes one to three minutes with the model review."}</p>
            : <div><button className="btn" onClick={() => window.location.reload()}>Start again</button></div>}
        </section>
      ) : (
        <div className="start-main">
          <section className="samples-row" id="samples" aria-labelledby="samples-h">
            <div className="sr-head"><h2 id="samples-h">Try a sample</h2><span>Fictional systems with known weaknesses</span></div>
            <div className="sr-grid">
              {samples.map((x) => {
                const name = x.name.replace(" (sample)", "");
                const m = SAMPLE_META[x.id];
                const Ic = m?.icon || Icon.cube;
                return (
                  <div key={x.id} className="sr-card">
                    <div className="top"><span className="ic" aria-hidden><Ic /></span>{m && <span className="cat">{m.cat}</span>}</div>
                    <h3>{name}</h3>
                    <p title={x.blurb || undefined}>{m?.line || x.blurb}</p>
                    <button type="button" className="run" onClick={() => goSample(x.id, x.name)} aria-label={`Run the ${name} sample`}>Run sample <Icon.arrow /></button>
                  </div>
                );
              })}
            </div>
            {samples.some((x) => x.download) && (
              <p className="sr-zips">Testing uploads? Demo archives: {samples.filter((x) => x.download).map((x, i, a) => (
                <span key={x.id}><a href={x.download!} download>{x.name.replace(" (sample)", "")}</a>{i < a.length - 1 ? ", " : "."}</span>
              ))}</p>
            )}
          </section>
          <section className="recent-col" aria-labelledby="recent-h">
            {(() => {
              const rows = recent.filter((r) => (rf === "all" || scanType(r.name).k === rf) && (!rq.trim() || r.name.toLowerCase().includes(rq.trim().toLowerCase())));
              const pages = Math.max(1, Math.ceil(rows.length / PER_PAGE));
              const pg = Math.min(rp, pages - 1);
              const shown = rows.slice(pg * PER_PAGE, pg * PER_PAGE + PER_PAGE);
              const open = async (id: string) => { await openRecent(id); nav("/overview"); };
              return (
                <div className="box">
                  <div className="toolbar">
                    <h2 id="recent-h">Recent scans{recent.length > 0 && <span className="count">{recent.length}</span>}</h2>
                    <div className="seg" role="tablist" aria-label="Filter scans">
                      {([["all", "All"], ["site", "Websites"], ["code", "Code"]] as const).map(([k, l]) => (
                        <button key={k} role="tab" aria-selected={rf === k} className={rf === k ? "on" : ""} onClick={() => { setRf(k); setRp(0); }}>{l}</button>
                      ))}
                    </div>
                    <label className="search"><Icon.search /><input aria-label="Search scans" placeholder="Search scans" value={rq} onChange={(e) => { setRq(e.target.value); setRp(0); }} /></label>
                  </div>
                  {recent.length === 0 ? <p className="empty-row">Scans you run appear here. They are kept in this browser only.</p>
                    : rows.length === 0 ? <p className="empty-row">No scans match.</p> : (
                    <table className="t recent-tbl">
                      <thead><tr><th>Target</th><th className="hide-sm">Type</th><th className="g">Grade</th><th className="r">Findings</th><th className="hide-sm">Scanned</th><th className="hide-sm" aria-label="Open" /></tr></thead>
                      <tbody>
                        {shown.map((r) => {
                          const ty = scanType(r.name);
                          return (
                            <tr key={r.id} className="click" onClick={() => open(r.id)}>
                              <td><span className="tgt"><span className="av" aria-hidden>{initials(ty.name)}</span><span className="tn"><b className="clip" title={ty.name}>{ty.name}</b><span className="sm-only xs muted">{ty.label} · {when(r.created_at)}</span></span></span></td>
                              <td className="hide-sm ty">{ty.label}</td>
                              <td className="g">{r.grade ? <span className={`gr g-${r.grade.toUpperCase()}`}>{r.grade}</span> : <span className="gr">?</span>}</td>
                              <td className="r num">{r.findings}</td>
                              <td className="hide-sm num xs muted">{when(r.created_at)}</td>
                              <td className="r hide-sm"><button className="row-open" aria-label={`Open ${ty.name}`} onClick={(e) => { e.stopPropagation(); open(r.id); }}><Icon.arrow /></button></td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  )}
                  {pages > 1 && (
                    <div className="pager">
                      <span>Showing {pg * PER_PAGE + 1}–{Math.min(rows.length, (pg + 1) * PER_PAGE)} of {rows.length} {rows.length === 1 ? "scan" : "scans"} · kept in this browser</span>
                        <span className="pg">
                          <button aria-label="Previous page" disabled={pg === 0} onClick={() => setRp(pg - 1)}>‹</button>
                          {Array.from({ length: pages }, (_, i) => <button key={i} className={i === pg ? "on" : ""} aria-current={i === pg ? "page" : undefined} onClick={() => setRp(i)}>{i + 1}</button>)}
                          <button aria-label="Next page" disabled={pg >= pages - 1} onClick={() => setRp(pg + 1)}>›</button>
                        </span>
                    </div>
                  )}
                </div>
              );
            })()}
          </section>
          <p className="trust xs muted">Results stay in this browser. Private keys are never read. Access tokens are used once and never stored. Private, local and cloud metadata addresses are refused.</p>
        </div>
      )}
    </div>
  );
}
