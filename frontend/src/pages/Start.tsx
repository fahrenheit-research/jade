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
const ico = (body: JSX.Element) => () => <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden>{body}</svg>;
/** Card copy for the bundled samples: a sector label and a one-line summary of the full blurb. */
const SAMPLE_META: Record<string, { cat: string; line: string; icon: ReturnType<typeof ico> }> = {
  northwind: { cat: "Mixed estate", line: "Services, web servers, VPN and SSH across six languages.", icon: ico(<><circle cx="5.5" cy="12" r="2.5" /><circle cx="18.5" cy="5.5" r="2.5" /><circle cx="18.5" cy="18.5" r="2.5" /><path d="M8 12h3.5M11.5 12V7.5c0-1.1.9-2 2-2H16M11.5 12v4.5c0 1.1.9 2 2 2H16" /></>) },
  meridian: { cat: "Payments", line: "A payments API with RSA signing and ECDH session keys.", icon: ico(<><path d="M3 9.5 12 4l9 5.5H3Z" /><path d="M5.5 10v7M10 10v7M14 10v7M18.5 10v7M3 20h18" /></>) },
  kestrel: { cat: "Healthcare", line: "Patient records with RSA key wrapping and 3DES archives.", icon: ico(<><path d="M12 20.5S3.5 15.3 3.5 9.2A4.7 4.7 0 0 1 12 6.4a4.7 4.7 0 0 1 8.5 2.8c0 6.1-8.5 11.3-8.5 11.3Z" /><path d="M7 12.5h2.6l1.4-2.6 2 4.6 1.4-2h2.6" /></>) },
  atlas: { cat: "Energy", line: "Meter firmware, a Go gateway and VPN tunnels at the edge.", icon: ico(<path d="M13.5 2.5 4.5 14h7l-1 7.5 9-11.5h-7l1-7.5Z" />) },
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
  /** After a scan returns, how many steps the card shows as done while it plays out before opening the results. */
  const [hold, setHold] = useState<number | null>(null);
  const stepCount = useRef(0);

  /** Keep the scan card on screen long enough to read: a fast scan ticks through its steps, then opens the results. */
  async function finish(ok: boolean, t0: number) {
    if (!ok) return;
    const sleep = (ms: number) => new Promise((r) => window.setTimeout(r, ms));
    if (Date.now() - t0 < 3000) {
      setHold(0);
      for (let i = 1; i <= stepCount.current; i++) { await sleep(320); setHold(i); }
      await sleep(500);
    } else {
      setHold(stepCount.current);
      await sleep(400);
    }
    nav("/overview");
  }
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
    const t0 = Date.now();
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
    await finish(ok, t0);
  }

  async function goSample(id: string, name: string) {
    const t0 = Date.now();
    const ok = await startScan({ source: "sample", sample: id, sampleName: name, useModel: model });
    await finish(ok, t0);
  }

  const stages = scan.kind === "git" ? [["Fetch the archive", ["fetching"]] as [string, string[]], ...STAGES] : scan.kind === "site" ? SITE_STAGES
    : scan.kind === "bom" ? [["Read the bill of materials", ["prepass"]], ["Grade and plan", ["done"]]] as [string, string[]][] : STAGES;
  const stageIdx = stages.findIndex(([, ks]) => ks.includes(scan.phase));
  const pct = overall(scan.phase, scan, !!scan.model);
  stepCount.current = stages.length;
  const holding = hold !== null && !scan.running && !scan.error;
  const showProgress = scan.running || !!scan.error || holding;
  const icon = kind === "git" ? <Icon.branch /> : kind === "zip" ? <Icon.zip /> : kind === "sbom" || kind === "cbom" ? <Icon.cube /> : kind === "site" ? <Icon.globe /> : <Icon.search />;

  return (
    <div className="page start">
      <section className={`hero dk ${over ? "over" : ""} ${showProgress ? "busy" : ""}`}
        onDragOver={(e) => { if (showProgress) return; e.preventDefault(); setOver(true); }}
        onDragLeave={(e) => { if (e.currentTarget === e.target) setOver(false); }}
        onDrop={(e) => { e.preventDefault(); setOver(false); pick(e.dataTransfer.files?.[0] || null); }}>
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
        <section className="panel progress-panel scan-card" aria-live="polite">
          <div className="sc-head">
            <span className="av" aria-hidden>{initials(scanType(scan.name || "").name)}</span>
            <div className="sc-name">
              <span className={`sc-state ${scan.error ? "err" : ""}`}>{scan.running ? "Scanning" : scan.error ? "Scan stopped" : holding && hold! >= stages.length ? "Done" : "Finishing"}{(scan.running || (holding && hold! < stages.length)) && <i aria-hidden />}</span>
              <h3 title={scan.name}>{scanType(scan.name || "").name || "Your scan"}</h3>
            </div>
            <div className="sc-time"><span>Elapsed</span><b className="num">{fmt(scan.elapsed)}</b></div>
          </div>
          <InkProgress value={scan.running ? pct : scan.error ? pct : holding ? Math.max(pct, Math.round((hold! / Math.max(1, stages.length)) * 100)) : 100} busy={scan.running || (holding && hold! < stages.length)} />
          <ol className="sc-steps">
            {stages.map(([label, ks], i) => {
              const skipped = ks.includes("model") && !scan.model;
              const done = !skipped && (holding ? i < hold! : i < stageIdx || scan.phase === "done");
              const on = !skipped && !done && (holding ? i === hold : i === stageIdx);
              const state = skipped ? "skip" : done ? "done" : on ? (scan.error ? "stop" : "on") : "wait";
              const note = { skip: "Skipped, model offline", done: "Done", on: "In progress", stop: "Stopped here", wait: "Waiting" }[state];
              return (
                <li key={label} className={`st-${state}`} aria-current={on ? "step" : undefined}>
                  <span className="dot" aria-hidden>{state === "done" && <Tick size={11} />}</span>
                  <span className="lb"><b>{label}</b><small>{note}</small></span>
                </li>
              );
            })}
          </ol>
          {scan.error && <div className="notice err">{scan.error}</div>}
          <div className="sc-foot">
            {scan.kind !== "site" && scan.kind !== "bom" && (
              <dl className="sc-stats">
                <div><dt>Files</dt><dd className="num">{scan.files_found}</dd></div>
                <div><dt>Candidates</dt><dd className="num">{scan.candidates}</dd></div>
                <div><dt>Reviewed</dt><dd className="num">{scan.reviewed}</dd></div>
              </dl>
            )}
            {holding ? <p>Scan complete. Opening the results.</p> : scan.running ? <p>{scan.kind === "site" ? "A website takes ten to thirty seconds." : scan.kind === "git" ? "A small repository takes about half a minute; a very large one can take several minutes." : scan.kind === "bom" ? "A bill of materials takes a few seconds." : "A sample takes one to three minutes with the model review."} Keep this tab open.</p>
              : <div><button className="btn" onClick={() => window.location.reload()}>Start again</button></div>}
          </div>
          {scan.log.length > 0 && (
            <details className="logbox"><summary>Scan log</summary>
              <div className="log">{scan.log.map((l, k) => <div key={k}><span className="tm">{String(Math.round(l.t)).padStart(3, " ")} s</span>{l.msg}</div>)}</div>
            </details>
          )}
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
        </div>
      )}
    </div>
  );
}
