import { useMemo, useState } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import { cap, Finding, lang, REVIEW_LABEL, reviewOf, SEVERITIES, Status, STATUS_LABEL, USAGE_LABEL } from "../api";
import { CodeView, Diff, Prose, QV, Sev, StatusChip } from "../components/ui";
import { downloadText, useJade } from "../store";

const SEV_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export default function Findings() {
  const { bundle, say } = useJade();
  const { fid } = useParams();
  const nav = useNavigate();
  const [params, setParams] = useSearchParams();
  const items = bundle!.findings;
  const f = { sev: params.get("sev") || "", lang: params.get("lang") || "", alg: params.get("alg") || "", qv: params.get("qv") || "", status: params.get("status") || "active", q: params.get("q") || "" };
  const setF = (k: string, v: string) => { const p = new URLSearchParams(params); if (v) p.set(k, v); else p.delete(k); setParams(p, { replace: true }); };

  const opts = useMemo(() => {
    const s = (fn: (x: Finding) => string) => [...new Set(items.map(fn))].sort();
    return { langs: s((x) => x.data.language), algs: s((x) => x.data.algorithm) };
  }, [items]);
  /** Only mark each row's review when a scan mixes model-reviewed and rule-reviewed findings. */
  const mixed = useMemo(() => !!bundle!.scan.model_used && items.some((x) => x.extra?.review === "rules") && items.some((x) => reviewOf(x) === "model"), [items]);
  const counts = useMemo(() => {
    const c: Record<string, number> = {};
    items.forEach((x) => { c[x.status] = (c[x.status] || 0) + 1; });
    return c;
  }, [items]);
  const sevCounts = useMemo(() => {
    const c: Record<string, number> = {};
    items.filter((x) => ["open", "needs_review"].includes(x.status)).forEach((x) => { c[x.data.severity] = (c[x.data.severity] || 0) + 1; });
    return c;
  }, [items]);

  const rows = useMemo(() => items.filter((x) => {
    const d = x.data;
    if (f.sev && d.severity !== f.sev) return false;
    if (f.lang && d.language !== f.lang) return false;
    if (f.alg && d.algorithm !== f.alg) return false;
    if (f.qv && String(d.quantum_vulnerable) !== (f.qv === "yes" ? "true" : "false")) return false;
    if (f.status === "active" && !["open", "needs_review"].includes(x.status)) return false;
    if (f.status && !["active", "all"].includes(f.status) && x.status !== f.status) return false;
    if (f.q && !`${d.file} ${d.algorithm} ${x.title} ${x.system}`.toLowerCase().includes(f.q.toLowerCase())) return false;
    return true;
  }).sort((a, b) => SEV_ORDER[a.data.severity] - SEV_ORDER[b.data.severity] || b.data.hndl_risk - a.data.hndl_risk || a.data.file.localeCompare(b.data.file)),
  [items, params]);

  const sel = fid ? items.find((x) => x.id === fid) : undefined;
  const accepted = items.filter((x) => x.status === "accepted" && x.data.patch);

  return (
    <div className="page">
      <div className="page-head">
        <div className="lead">
          <span className="eyebrow">Findings</span>
          <h1>{bundle!.project.name}</h1>
          <p className="sub">{rows.length} shown of {items.length} · {counts.needs_review || 0} need review · {counts.accepted || 0} fixes accepted</p>
        </div>
        {accepted.length > 0 && (
          <button className="btn" onClick={() => {
            downloadText(accepted.map((x) => `# ${x.id}: ${x.data.file}:${x.data.line_start}\n${x.data.patch}\n`).join(""), "jade-accepted-fixes.patch", "text/x-diff");
            say("Saved jade-accepted-fixes.patch");
          }}>Export accepted fixes ({accepted.length})</button>
        )}
      </div>

      <div className="row" style={{ marginBottom: 12 }}>
        <div className="seg" role="tablist" aria-label="Severity">
          <button className={!f.sev ? "on" : ""} onClick={() => setF("sev", "")}>All</button>
          {SEVERITIES.map((s) => <button key={s} className={f.sev === s ? "on" : ""} onClick={() => setF("sev", s)}>{cap(s)}<span className="n">{sevCounts[s] || 0}</span></button>)}
        </div>
        <input className="search grow" style={{ minWidth: 200, maxWidth: 320 }} placeholder="Search file, system, algorithm" value={f.q} onChange={(e) => setF("q", e.target.value)} />
      </div>
      <div className="row" style={{ marginBottom: 16 }}>
        <select value={f.status} onChange={(e) => setF("status", e.target.value)} aria-label="Status">
          <option value="active">Open and needs review</option>
          <option value="all">All statuses</option>
          {(Object.keys(STATUS_LABEL) as Status[]).map((s) => <option key={s} value={s}>{STATUS_LABEL[s]} ({counts[s] || 0})</option>)}
        </select>
        <select value={f.lang} onChange={(e) => setF("lang", e.target.value)} aria-label="Language">
          <option value="">All languages and formats</option>
          {opts.langs.map((l) => <option key={l} value={l}>{lang(l)}</option>)}
        </select>
        <select value={f.alg} onChange={(e) => setF("alg", e.target.value)} aria-label="Algorithm">
          <option value="">All algorithms</option>
          {opts.algs.map((a) => <option key={a} value={a}>{a}</option>)}
        </select>
        <select value={f.qv} onChange={(e) => setF("qv", e.target.value)} aria-label="Quantum-vulnerable">
          <option value="">Quantum-vulnerable: any</option>
          <option value="yes">Quantum-vulnerable: yes</option>
          <option value="no">Quantum-vulnerable: no</option>
        </select>
        {[...params.keys()].length > 0 && <button className="btn ghost sm" onClick={() => setParams({}, { replace: true })}>Clear filters</button>}
      </div>

      <div className={sel ? "split" : ""}>
        <div className="tablewrap" style={{ maxHeight: sel ? "calc(100vh - 120px)" : undefined }}>
          <table className="t">
            <thead><tr><th>Severity</th><th>Finding</th>{!sel && <th className="hide-sm">Algorithm</th>}{!sel && <th className="hide-sm">Usage</th>}{!sel && <th className="r hide-sm">HNDL</th>}<th className="hide-sm">Status</th></tr></thead>
            <tbody>
              {rows.map((x) => (
                <tr key={x.id} className={`click ${x.id === fid ? "sel" : ""}`} onClick={() => nav(`/findings/${x.id}?${params}`)}>
                  <td><Sev s={x.data.severity} /></td>
                  <td style={{ minWidth: 200 }}>
                    <div className="t1">{x.title}</div>
                    <div className="t2 path" title={`${x.data.file}:${x.data.line_start}`}>{x.data.file}:{x.data.line_start}{mixed && <span className={`revtag rt-${reviewOf(x)}`}>{reviewOf(x) === "model" ? "Model" : "Rules"}</span>}</div>
                    <div className="show-sm" style={{ marginTop: 6 }}><StatusChip s={x.status} /></div>
                  </td>
                  {!sel && <td className="hide-sm"><span style={{ fontWeight: 600, color: "var(--carbon)" }}>{x.data.algorithm}</span>{x.data.key_size ? <span className="mono xs muted"> {x.data.key_size}</span> : null}{x.data.quantum_vulnerable ? <span className="chip qv" style={{ marginLeft: 8, padding: "0 7px", fontSize: 10.5 }}>QV</span> : null}</td>}
                  {!sel && <td className="small hide-sm">{USAGE_LABEL[x.data.usage]}</td>}
                  {!sel && <td className="r num hide-sm">{x.data.hndl_risk}</td>}
                  <td className="hide-sm"><StatusChip s={x.status} /></td>
                </tr>
              ))}
              {rows.length === 0 && <tr><td colSpan={6} className="empty">Nothing matches these filters.</td></tr>}
            </tbody>
          </table>
        </div>
        {sel && <Detail key={sel.id} x={sel} onClose={() => nav(`/findings?${params}`)} />}
      </div>
    </div>
  );
}

function Detail({ x, onClose }: { x: Finding; onClose: () => void }) {
  const { bundle, setStatus, say } = useJade();
  const [reasonFor, setReasonFor] = useState<"dismissed" | "false_positive" | null>(null);
  const [reason, setReason] = useState("");
  const d = x.data;
  const cert = x.extra?.certificate;
  const src = bundle!.sources?.[d.file];

  function accept() {
    if (!d.patch) return;
    const header = `# Jade by Fahrenheit Research: suggested fix for ${x.id}\n# ${d.file}:${d.line_start} ${d.algorithm}\n# Apply with: git apply ${x.id}.patch\n# Review before applying. Readiness guidance only.\n`;
    downloadText(header + d.patch, `${x.id}.patch`, "text/x-diff");
    setStatus([x.id], "accepted", "Fix accepted; patch exported");
    say(`Patch saved as ${x.id}.patch. Jade does not change your repository.`);
  }

  return (
    <div className="card detail">
      <section>
        <div className="row" style={{ alignItems: "flex-start" }}>
          <div className="grow">
            <div className="row" style={{ marginBottom: 8, gap: 6 }}><Sev s={d.severity} /><QV v={d.quantum_vulnerable} /><StatusChip s={x.status} /></div>
            <h2>{x.title}</h2>
            <div className="mono xs muted path" style={{ marginTop: 6 }}>{x.id} · {d.file}:{d.line_start}{d.line_end !== d.line_start ? `-${d.line_end}` : ""}</div>
          </div>
          <button className="btn sm" onClick={onClose} aria-label="Close">Close</button>
        </div>
      </section>
      <section>
        {src ? <CodeView lines={src} start={d.line_start} end={d.line_end} /> :
          cert ? (
            <dl className="kv">
              <dt>Subject</dt><dd>{cert.subject}</dd>
              <dt>Issuer</dt><dd>{cert.issuer}{cert.self_signed ? " (self-signed)" : ""}</dd>
              <dt>Key</dt><dd className="mono">{cert.key_algorithm} {cert.key_size}{cert.curve ? ` (${cert.curve})` : ""}</dd>
              <dt>Signature</dt><dd className="mono">{cert.signature_algorithm}</dd>
              <dt>Valid</dt><dd className="mono">{String(cert.not_before).slice(0, 10)} to {String(cert.not_after).slice(0, 10)}</dd>
              <dt>CA</dt><dd>{cert.is_ca ? "Yes" : "No"}</dd>
            </dl>
          ) : <div className="notice ok small">{x.extra?.private_key ? "Private key material. Jade does not open or display private keys." : `Source not shown for this ${d.category}.`} <span className="mono">{x.snippet}</span></div>}
      </section>
      <section>
        <div className="row" style={{ marginBottom: 8 }}>
          <h3 className="grow">Jade's explanation</h3>
          <span className={`chip review ${reviewOf(x) === "model" ? "blue" : "neutral"}`} title={reviewOf(x) === "rules" && x.extra?.review === "rules" ? "On a large scan the model reviews the most severe and most distinct findings first; this one keeps the rule engine's assessment." : undefined}><span className="dot" />{REVIEW_LABEL[reviewOf(x)]}</span>
        </div>
        <p style={{ color: "var(--carbon)" }}><Prose text={d.rationale} /></p>
        <dl className="kv" style={{ marginTop: 14 }}>
          <dt>Algorithm</dt><dd>{d.algorithm}{d.key_size ? ` · ${d.key_size} bits` : ""}</dd>
          <dt>Usage</dt><dd>{USAGE_LABEL[d.usage]}</dd>
          <dt>Library</dt><dd>{d.library ?? "Not identified"}{d.protocol ? ` · ${d.protocol}` : ""}</dd>
          <dt>Language</dt><dd>{lang(d.language)} · {d.category}</dd>
          <dt>HNDL risk</dt><dd className="mono">{d.hndl_risk}/100</dd>
          <dt>Confidence</dt><dd className="mono">{Math.round(d.confidence * 100)}%</dd>
          <dt>System</dt><dd className="mono">{x.system}</dd>
        </dl>
        {x.model_note && (x.status === "needs_review"
          ? <div className="notice warn small" style={{ marginTop: 12 }}>{x.model_note}</div>
          : <p className="xs muted" style={{ marginTop: 12 }}>{x.source === "model" ? "Guard rails: " : ""}{x.model_note.replace(/[.\s]+$/, "")}.</p>)}
        {x.status_reason && x.status_reason !== x.model_note && <div className="notice ok small" style={{ marginTop: 8 }}>Status note: {x.status_reason}</div>}
      </section>
      <section>
        <h3>Suggested fix</h3>
        <p style={{ marginTop: 6 }}><Prose text={d.suggested_fix} /></p>
        {d.patch ? <div style={{ marginTop: 10 }}><Diff patch={d.patch} /></div> : <p className="xs muted" style={{ marginTop: 8 }}>No automatic patch for this finding; the change needs design work.</p>}
      </section>
      <section>
        {reasonFor ? (
          <div style={{ display: "grid", gap: 8 }}>
            <label className="small" style={{ fontWeight: 700, color: "var(--carbon)" }}>{reasonFor === "dismissed" ? "Why dismiss this finding?" : "Why is this a false positive?"}</label>
            <textarea rows={3} value={reason} onChange={(e) => setReason(e.target.value)} placeholder={reasonFor === "dismissed" ? "Accepted risk: internal only, retired next quarter" : "Test fixture, not used at runtime"} />
            <div className="row"><button className="btn" onClick={() => setReasonFor(null)}>Cancel</button><button className="btn dark" disabled={!reason.trim()} onClick={() => { setStatus([x.id], reasonFor, reason.trim()); setReasonFor(null); setReason(""); }}>Save</button></div>
          </div>
        ) : (
          <div className="row">
            <button className="btn jade" disabled={!d.patch} onClick={accept} title="Downloads a .patch file. Jade never edits your repository.">Accept fix (export patch)</button>
            <button className="btn" onClick={() => setReasonFor("dismissed")}>Dismiss</button>
            <button className="btn" onClick={() => setReasonFor("false_positive")}>False positive</button>
            {x.status !== "open" && <button className="btn ghost" onClick={() => setStatus([x.id], "open", null)}>Reopen</button>}
          </div>
        )}
        <p className="xs muted" style={{ marginTop: 10 }}>Changes are kept in this browser and update the risk, plan inputs and reports.</p>
      </section>
    </div>
  );
}
