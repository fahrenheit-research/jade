import { useMemo, useState } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import { cap, Finding, lang, REVIEW_LABEL, reviewOf, SEV_COLOUR, SEVERITIES, Status, STATUS_LABEL, USAGE_LABEL } from "../api";
import { CodeView, Diff, Icon, Prose, QV, Sev, StatusChip } from "../components/ui";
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

  const active = (counts.open || 0) + (counts.needs_review || 0);
  const statusTabs: [string, string, number][] = [["active", "Open", active], ...(["needs_review", "accepted", "dismissed", "false_positive", "rejected"] as Status[]).filter((s) => counts[s]).map((s) => [s, STATUS_LABEL[s], counts[s]] as [string, string, number]), ["all", "All", items.length]];
  const accepted = items.filter((x) => x.status === "accepted" && x.data.patch);

  return (
    <div className="page findings">
      <div className="page-head">
        <div className="lead">
          <h2>Findings</h2>
          <p className="sub soft">{rows.length} shown of {items.length} · {counts.needs_review || 0} need review · {counts.accepted || 0} fixes accepted · open a row to see the fix</p>
        </div>
        {accepted.length > 0 && (
          <button className="btn" onClick={() => {
            downloadText(accepted.map((x) => `# ${x.id}: ${x.data.file}:${x.data.line_start}\n${x.data.patch}\n`).join(""), "jade-accepted-fixes.patch", "text/x-diff");
            say("Saved jade-accepted-fixes.patch");
          }}>Export accepted fixes ({accepted.length})</button>
        )}
      </div>

      <div className="fx-meter" aria-hidden>
        {SEVERITIES.map((s) => <i key={s} style={{ flexGrow: sevCounts[s] || 0, background: SEV_COLOUR[s] }} />)}
        {!SEVERITIES.some((s) => sevCounts[s]) && <i style={{ flexGrow: 1 }} />}
      </div>
      <div className="fx-sev" role="group" aria-label="Filter by severity">
        <button aria-pressed={!f.sev} className={!f.sev ? "on" : ""} onClick={() => setF("sev", "")}>All <b>{SEVERITIES.reduce((n, s) => n + (sevCounts[s] || 0), 0)}</b></button>
        {SEVERITIES.map((s) => (
          <button key={s} aria-pressed={f.sev === s} className={f.sev === s ? "on" : ""} onClick={() => setF("sev", f.sev === s ? "" : s)}>
            <i style={{ background: SEV_COLOUR[s] }} />{cap(s)} <b>{sevCounts[s] || 0}</b>
          </button>
        ))}
      </div>

      <div className="fx-tools">
        <label className="search inv-search"><Icon.search /><input aria-label="Search findings" placeholder="Search file, system, algorithm" value={f.q} onChange={(e) => setF("q", e.target.value)} /></label>
        <select className="fx-sel" value={f.lang} onChange={(e) => setF("lang", e.target.value)} aria-label="Language">
          <option value="">All languages and formats</option>
          {opts.langs.map((l) => <option key={l} value={l}>{lang(l)}</option>)}
        </select>
        <select className="fx-sel" value={f.alg} onChange={(e) => setF("alg", e.target.value)} aria-label="Algorithm">
          <option value="">All algorithms</option>
          {opts.algs.map((a) => <option key={a} value={a}>{a}</option>)}
        </select>
        <select className="fx-sel" value={f.qv} onChange={(e) => setF("qv", e.target.value)} aria-label="Quantum-vulnerable">
          <option value="">Quantum-vulnerable: any</option>
          <option value="yes">Quantum-vulnerable: yes</option>
          <option value="no">Quantum-vulnerable: no</option>
        </select>
        {[...params.keys()].some((k) => k !== "status") && <button className="btn ghost sm" onClick={() => setParams(f.status === "active" ? {} : { status: f.status }, { replace: true })}>Clear filters</button>}
        <span className="grow" />
        <div className="ov-seg fx-status" role="group" aria-label="Status">
          {statusTabs.map(([k, label, n]) => (
            <button key={k} aria-pressed={f.status === k} className={f.status === k ? "on" : ""} onClick={() => setF("status", k === "active" ? "" : k)}>{label} {n}</button>
          ))}
        </div>
      </div>

      <div className="fx-list">
        {rows.length > 0 && <div className="fx-cols" aria-hidden><span>Severity</span><span>Finding</span><span className="hide-sm">Algorithm</span><span className="hide-sm">Usage</span><span className="hide-sm">HNDL</span><span>Status</span><span /></div>}
        {rows.map((x) => {
          const open = x.id === fid;
          return (
            <div key={x.id} className={`fx-row ${open ? "open" : ""}`}>
              <button className="fx-head" aria-expanded={open} onClick={() => nav(open ? `/findings?${params}` : `/findings/${x.id}?${params}`, { replace: true })}>
                <span className="fx-sv"><Sev s={x.data.severity} /></span>
                <span className="fx-t">
                  <b>{x.title}</b>
                  <code title={`${x.data.file}:${x.data.line_start}`}>{x.data.file}:{x.data.line_start}{mixed && <span className={`revtag rt-${reviewOf(x)}`}>{reviewOf(x) === "model" ? "Model" : "Rules"}</span>}</code>
                </span>
                <span className="fx-alg hide-sm"><b>{x.data.algorithm}</b>{x.data.key_size ? <code> {x.data.key_size}</code> : null}{x.data.quantum_vulnerable ? <span className="chip qv">QV</span> : null}</span>
                <span className="fx-use hide-sm">{USAGE_LABEL[x.data.usage]}</span>
                <span className="fx-h hide-sm" aria-label={`HNDL risk ${x.data.hndl_risk}`}>{x.data.hndl_risk}<i style={{ ["--w" as string]: `${x.data.hndl_risk}%` }} /></span>
                <span className="fx-s"><StatusChip s={x.status} /></span>
                <span className="fx-chev" aria-hidden><svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M6 9l6 6 6-6" /></svg></span>
              </button>
              {open && <Detail key={x.id} x={x} onClose={() => nav(`/findings?${params}`, { replace: true })} />}
            </div>
          );
        })}
        {rows.length === 0 && <div className="empty">Nothing matches these filters.</div>}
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
    <div className="fx-ex">
      <div className="fx-l">
        <div className="row" style={{ gap: 6, marginBottom: 12 }}><QV v={d.quantum_vulnerable} /><span className="mono xs muted path">{x.id} · {d.file}:{d.line_start}{d.line_end !== d.line_start ? `-${d.line_end}` : ""}</span><button type="button" className="btn sm fx-close" onClick={onClose} aria-label="Close">Close</button></div>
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
        {reasonFor ? (
          <div style={{ display: "grid", gap: 8 }}>
            <label className="small" style={{ fontWeight: 700, color: "var(--carbon)" }}>{reasonFor === "dismissed" ? "Why dismiss this finding?" : "Why is this a false positive?"}</label>
            <textarea rows={3} value={reason} onChange={(e) => setReason(e.target.value)} placeholder={reasonFor === "dismissed" ? "Accepted risk: internal only, retired next quarter" : "Test fixture, not used at runtime"} />
            <div className="row"><button className="btn" onClick={() => setReasonFor(null)}>Cancel</button><button className="btn primary" disabled={!reason.trim()} onClick={() => { setStatus([x.id], reasonFor, reason.trim()); setReasonFor(null); setReason(""); }}>Save</button></div>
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
      <div className="fx-r">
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
        <h3>Suggested fix</h3>
        <p style={{ marginTop: 6 }}><Prose text={d.suggested_fix} /></p>
        {d.patch ? <div style={{ marginTop: 10 }}><Diff patch={d.patch} /></div> : <p className="xs muted" style={{ marginTop: 8 }}>No automatic patch for this finding; the change needs design work.</p>}
      </section>
      </div>
    </div>
  );
}
