import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { cap, Finding, lang, REVIEW_LABEL, reviewOf, SEVERITIES, Status, STATUS_LABEL, USAGE_LABEL } from "../api";
import { Badge, Card, I, PageTitle, Pager, SevBadge, Stat, Stats, sevSegs, Tabs } from "../components/kit";
import { Select } from "../components/Select";
import { CodeView, Diff, Icon, Prose } from "../components/ui";
import { downloadText, useJade } from "../store";

const SEV_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const PER = 25;
const STATUS_TONE: Record<Status, string> = { open: "outline", needs_review: "warn", accepted: "ok", dismissed: "neutral", false_positive: "neutral", rejected: "neutral" };
const SORTS: Record<string, [string, (a: Finding, b: Finding) => number]> = {
  severity: ["Severity", (a, b) => SEV_ORDER[a.data.severity] - SEV_ORDER[b.data.severity] || b.data.hndl_risk - a.data.hndl_risk || a.data.file.localeCompare(b.data.file)],
  hndl: ["HNDL risk", (a, b) => b.data.hndl_risk - a.data.hndl_risk || SEV_ORDER[a.data.severity] - SEV_ORDER[b.data.severity]],
  file: ["File", (a, b) => a.data.file.localeCompare(b.data.file) || a.data.line_start - b.data.line_start],
  algorithm: ["Algorithm", (a, b) => a.data.algorithm.localeCompare(b.data.algorithm) || SEV_ORDER[a.data.severity] - SEV_ORDER[b.data.severity]],
};


const hndlColour = (v: number) => (v >= 70 ? "#B23A26" : v >= 45 ? "#C8643B" : "#C9A227");

/** The filtered, sorted findings for the current URL, shared by the list and the detail page's previous / next. */
function useRows() {
  const { bundle } = useJade();
  const [params] = useSearchParams();
  const items = bundle!.findings;
  const f = { sev: params.get("sev") || "", lang: params.get("lang") || "", alg: params.get("alg") || "", qv: params.get("qv") || "", status: params.get("status") || "active", q: params.get("q") || "", sort: params.get("sort") || "severity" };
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
  }).sort((SORTS[f.sort] || SORTS.severity)[1]), [items, params]);
  return { items, rows, f, params };
}

export default function Findings() {
  const { fid } = useParams();
  return fid ? <Detail key={fid} fid={fid} /> : <List />;
}

function List() {
  const { bundle, say } = useJade();
  const nav = useNavigate();
  const { items, rows, f, params } = useRows();
  const [, setParams] = useSearchParams();
  const [more, setMore] = useState(!!(f.lang || f.alg || f.qv));
  const page = Math.max(0, Number(params.get("page") || 0));
  const setF = (k: string, v: string) => { const p = new URLSearchParams(params); if (v) p.set(k, v); else p.delete(k); if (k !== "page") p.delete("page"); setParams(p, { replace: true }); };

  const opts = useMemo(() => {
    const s = (fn: (x: Finding) => string) => [...new Set(items.map(fn))].sort();
    return { langs: s((x) => x.data.language), algs: s((x) => x.data.algorithm) };
  }, [items]);
  const mixed = useMemo(() => !!bundle!.scan.model_used && items.some((x) => x.extra?.review === "rules") && items.some((x) => reviewOf(x) === "model"), [items]);
  const counts = useMemo(() => { const c: Record<string, number> = {}; items.forEach((x) => { c[x.status] = (c[x.status] || 0) + 1; }); return c; }, [items]);
  const activeItems = items.filter((x) => ["open", "needs_review"].includes(x.status));
  const sevCounts = useMemo(() => { const c: Record<string, number> = {}; activeItems.forEach((x) => { c[x.data.severity] = (c[x.data.severity] || 0) + 1; }); return c; }, [items]);
  const active = activeItems.length;
  const qvOpen = activeItems.filter((x) => x.data.quantum_vulnerable).length;
  const set = (counts.dismissed || 0) + (counts.false_positive || 0);
  const files = new Set(items.map((x) => x.data.file)).size;
  const accepted = items.filter((x) => x.status === "accepted" && x.data.patch);
  const pages = Math.max(1, Math.ceil(rows.length / PER));
  const pg = Math.min(page, pages - 1);
  const shown = rows.slice(pg * PER, pg * PER + PER);
  const name = bundle!.site?.domain ?? bundle!.repo?.name ?? bundle!.project.name;
  const sevNote = [sevCounts.critical ? `${sevCounts.critical} critical` : "", sevCounts.high ? `${sevCounts.high} high` : ""].filter(Boolean).join(" · ") || "None critical or high";
  const statusOpts = [
    { value: "", label: "Open and needs review" }, { value: "all", label: "All statuses" },
    ...(["open", "needs_review", "accepted", "dismissed", "false_positive", "rejected"] as Status[]).map((s) => ({ value: s, label: `${STATUS_LABEL[s]} (${counts[s] || 0})` })),
  ];
  const filtered = [...params.keys()].some((k) => !["status", "sort", "page"].includes(k));
  useEffect(() => { if (page !== pg) setF("page", pg ? String(pg) : ""); }, [pg]);

  return (
    <div className="page dk findings2">
      <PageTitle title="Findings" sub={[name, `${items.length} ${items.length === 1 ? "finding" : "findings"} in ${files} ${files === 1 ? "file" : "files"}`]}
        actions={accepted.length > 0 && (
          <button className="btn" onClick={() => {
            downloadText(accepted.map((x) => `# ${x.id}: ${x.data.file}:${x.data.line_start}\n${x.data.patch}\n`).join(""), "jade-accepted-fixes.patch", "text/x-diff");
            say("Saved jade-accepted-fixes.patch");
          }}><I.download />Export accepted fixes ({accepted.length})</button>
        )} />

      <Stats>
        <Stat icon={<I.list />} label="Open" value={active} note={sevNote} bar={{ segs: sevSegs(sevCounts) }} />
        <Stat icon={<I.eye />} label="Needs review" value={counts.needs_review || 0} note="Model and rules disagree, or confidence is low" />
        <Stat icon={<I.lock />} label="Quantum-vulnerable" value={qvOpen} of={`of ${active}`} note="Open findings broken by a quantum computer" />
        <Stat icon={<I.check />} label="Fixes accepted" value={counts.accepted || 0} note={`${set} dismissed or false positive`} />
      </Stats>

      <Card flush>
        <div className="dk-tools">
          <Tabs label="Filter by severity" value={(f.sev || "all") as string} onChange={(k) => setF("sev", k === "all" ? "" : k)}
            items={[["all", "All", active], ...SEVERITIES.map((s) => [s, cap(s), sevCounts[s] || 0] as [string, string, number])]} />
          <span className="grow" />
          <label className="search dk-search"><Icon.search /><input aria-label="Search findings" placeholder="Search title, file, algorithm or system" value={f.q} onChange={(e) => setF("q", e.target.value)} /></label>
        </div>
        <div className="dk-tools dk-tools2">
          <Select prefix="Status" value={f.status === "active" ? "" : f.status} onChange={(v) => setF("status", v)} ariaLabel="Status" options={statusOpts} className="dk-sel" />
          <Select prefix="Sort" value={f.sort} onChange={(v) => setF("sort", v === "severity" ? "" : v)} ariaLabel="Sort" options={Object.entries(SORTS).map(([k, [l]]) => ({ value: k, label: l }))} className="dk-sel" />
          <button type="button" className={`btn dk-more ${more ? "on" : ""}`} aria-expanded={more} onClick={() => setMore(!more)}><I.filters />More filters</button>
          {filtered && <button type="button" className="btn ghost" onClick={() => setParams(new URLSearchParams([...params].filter(([k]) => ["status", "sort"].includes(k))), { replace: true })}>Clear filters</button>}
          <span className="grow" />
          <span className="cnt">{rows.length} {rows.length === 1 ? "finding" : "findings"}</span>
        </div>
        {more && (
          <div className="dk-tools dk-tools2">
            <Select value={f.lang} onChange={(v) => setF("lang", v)} ariaLabel="Language" className="dk-sel"
              options={[{ value: "", label: "All languages and formats" }, ...opts.langs.map((l) => ({ value: l, label: lang(l) }))]} />
            <Select value={f.alg} onChange={(v) => setF("alg", v)} ariaLabel="Algorithm" className="dk-sel"
              options={[{ value: "", label: "All algorithms" }, ...opts.algs.map((a) => ({ value: a, label: a }))]} />
            <Select value={f.qv} onChange={(v) => setF("qv", v)} ariaLabel="Quantum-vulnerable" className="dk-sel"
              options={[{ value: "", label: "Quantum-vulnerable: any" }, { value: "yes", label: "Quantum-vulnerable: yes" }, { value: "no", label: "Quantum-vulnerable: no" }]} />
          </div>
        )}
        {shown.length ? (
          <div className="dk-tblwrap">
            <table className="dk-tbl">
              <thead><tr><th>Severity</th><th>Finding</th><th className="hide-sm">Algorithm</th><th className="hide-sm">Usage</th><th className="hide-sm">HNDL risk</th><th>Status</th><th className="chev" aria-label="Open" /></tr></thead>
              <tbody>
                {shown.map((x) => (
                  <tr key={x.id} className="click" tabIndex={0} onClick={() => nav(`/findings/${x.id}?${params}`)} onKeyDown={(e) => { if (e.key === "Enter") nav(`/findings/${x.id}?${params}`); }}>
                    <td><SevBadge s={x.data.severity} /></td>
                    <td className="fnd">
                      <span className="t1">{x.title}</span>
                      <span className="t2" title={`${x.data.file}:${x.data.line_start}`}>{x.data.file}:{x.data.line_start}{mixed && <span className={`revtag rt-${reviewOf(x)}`}>{reviewOf(x) === "model" ? "Model" : "Rules"}</span>}</span>
                    </td>
                    <td className="hide-sm alg"><span className="algn">{x.data.algorithm}</span>{x.data.key_size ? <span className="mono muted"> {x.data.key_size}</span> : null}{x.data.quantum_vulnerable ? <Badge tone="qv">QV</Badge> : null}</td>
                    <td className="hide-sm">{USAGE_LABEL[x.data.usage]}</td>
                    <td className="hide-sm"><span className="dk-hbar" aria-label={`HNDL risk ${x.data.hndl_risk}`}><b className="num">{x.data.hndl_risk}</b><span><i style={{ width: `${x.data.hndl_risk}%`, background: hndlColour(x.data.hndl_risk) }} /></span></span></td>
                    <td><Badge tone={STATUS_TONE[x.status]}>{STATUS_LABEL[x.status]}</Badge></td>
                    <td className="chev"><I.right /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : <div className="dk-empty"><b>Nothing matches these filters</b>Clear a filter or search for something else.</div>}
        <Pager page={pg} pages={pages} total={rows.length} per={PER} noun={rows.length === 1 ? "finding" : "findings"} onPage={(p) => setF("page", p ? String(p) : "")} />
      </Card>
    </div>
  );
}

function Detail({ fid }: { fid: string }) {
  const { bundle, setStatus, say } = useJade();
  const nav = useNavigate();
  const { rows, params } = useRows();
  const [reasonFor, setReasonFor] = useState<"dismissed" | "false_positive" | null>(null);
  const [reason, setReason] = useState("");
  const x = bundle!.findings.find((y) => y.id === fid);
  const list = x && rows.some((y) => y.id === fid) ? rows : bundle!.findings;
  const idx = list.findIndex((y) => y.id === fid);
  const qs = params.toString() ? `?${params}` : "";
  if (!x) return (
    <div className="page dk">
      <PageTitle back={<Link to={`/findings${qs}`}><I.back />Findings</Link>} title="Finding not found" sub={["It may belong to another scan."]} />
    </div>
  );
  const d = x.data;
  const cert = x.extra?.certificate;
  const src = bundle!.sources?.[d.file];
  const prev = idx > 0 ? list[idx - 1] : null, next = idx < list.length - 1 ? list[idx + 1] : null;
  const loc = `${d.file}:${d.line_start}${d.line_end !== d.line_start ? `-${d.line_end}` : ""}`;

  function accept() {
    if (!d.patch) return;
    const header = `# Jade by Fahrenheit Research: suggested fix for ${x!.id}\n# ${d.file}:${d.line_start} ${d.algorithm}\n# Apply with: git apply ${x!.id}.patch\n# Review before applying. Readiness guidance only.\n`;
    downloadText(header + d.patch, `${x!.id}.patch`, "text/x-diff");
    setStatus([x!.id], "accepted", "Fix accepted; patch exported");
    say(`Patch saved as ${x!.id}.patch. Jade does not change your repository.`);
  }

  return (
    <div className="page dk fdetail">
      <PageTitle back={<Link to={`/findings${qs}`}><I.back />Findings</Link>} title={x.title}
        sub={[<span className="fd-tags"><SevBadge s={d.severity} />{d.quantum_vulnerable ? <Badge tone="qv" icon={<I.lock />}>Quantum-vulnerable</Badge> : <Badge tone="ok">Not quantum-vulnerable</Badge>}<code>{loc}</code></span>]}
        actions={<div className="fd-nav">
          <span className="num">{idx + 1} of {list.length}</span>
          <button type="button" className="btn icon" aria-label="Previous finding" disabled={!prev} onClick={() => prev && nav(`/findings/${prev.id}${qs}`)}><I.left /></button>
          <button type="button" className="btn icon" aria-label="Next finding" disabled={!next} onClick={() => next && nav(`/findings/${next.id}${qs}`)}><I.right /></button>
        </div>} />

      <div className="dk-grid">
        <div className="dk-col">
          <Card icon={<I.code />} title="Source" sub={src ? `${d.line_end !== d.line_start ? `Lines ${d.line_start} to ${d.line_end}` : `Line ${d.line_start}`} highlighted` : cert ? "Certificate metadata" : "Not shown"}
            right={d.protocol || d.library ? <Badge tone="outline">{d.protocol || d.library}</Badge> : undefined}>
            {src ? <CodeView lines={src} start={d.line_start} end={d.line_end} /> : cert ? (
              <dl className="dk-kv">
                <div><dt>Subject</dt><dd>{cert.subject}</dd></div>
                <div><dt>Issuer</dt><dd>{cert.issuer}{cert.self_signed ? " (self-signed)" : ""}</dd></div>
                <div><dt>Key</dt><dd className="mono">{cert.key_algorithm} {cert.key_size}{cert.curve ? ` (${cert.curve})` : ""}</dd></div>
                <div><dt>Signature</dt><dd className="mono">{cert.signature_algorithm}</dd></div>
                <div><dt>Valid</dt><dd className="mono">{String(cert.not_before).slice(0, 10)} to {String(cert.not_after).slice(0, 10)}</dd></div>
                <div><dt>CA</dt><dd>{cert.is_ca ? "Yes" : "No"}</dd></div>
              </dl>
            ) : <p className="dk-prose">{x.extra?.private_key ? "Private key material. Jade does not open or display private keys." : `Source not shown for this ${d.category}.`} <code className="inline">{x.snippet}</code></p>}
          </Card>

          <Card icon={<I.shield />} title="Why it matters" sub="The risk this cryptography carries"
            right={<Badge title={reviewOf(x) === "rules" && x.extra?.review === "rules" ? "On a large scan the model reviews the most severe and most distinct findings first; this one keeps the rule engine's assessment." : undefined}>{REVIEW_LABEL[reviewOf(x)]}</Badge>}>
            <p className="dk-prose dark"><Prose text={d.rationale} /></p>
            {x.model_note && (x.status === "needs_review"
              ? <div className="notice warn small">{x.model_note}</div>
              : <p className="dk-prose muted">{x.source === "model" ? "Guard rails: " : ""}{x.model_note.replace(/[.\s]+$/, "")}.</p>)}
            {x.status_reason && x.status_reason !== x.model_note && <div className="notice ok small">Status note: {x.status_reason}</div>}
          </Card>

          <Card icon={<I.bulb />} title="Suggested fix" sub={d.patch ? "A patch you can review and apply yourself" : "This change needs design work"}
            right={d.patch ? <Badge tone="ok" icon={<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" strokeWidth="2"><path d="M5 12.5 10 17.5 19 7" /></svg>}>Patch available</Badge> : <Badge>No patch</Badge>}>
            <p className="dk-prose dark"><Prose text={d.suggested_fix} /></p>
            {d.patch && <Diff patch={d.patch} />}
          </Card>
        </div>

        <aside className="dk-col">
          <Card icon={<I.check />} title="Review" sub="Decide what happens to this finding" right={<Badge tone={STATUS_TONE[x.status]}>{STATUS_LABEL[x.status]}</Badge>}>
            {reasonFor ? (
              <div className="fd-reason">
                <label htmlFor="fd-r">{reasonFor === "dismissed" ? "Why dismiss this finding?" : "Why is this a false positive?"}</label>
                <textarea id="fd-r" rows={3} value={reason} onChange={(e) => setReason(e.target.value)} placeholder={reasonFor === "dismissed" ? "Accepted risk: internal only, retired next quarter" : "Test fixture, not used at runtime"} />
                <div className="fd-btns"><button className="btn" onClick={() => setReasonFor(null)}>Cancel</button><button className="btn dark" disabled={!reason.trim()} onClick={() => { setStatus([x.id], reasonFor, reason.trim()); setReasonFor(null); setReason(""); }}>Save</button></div>
              </div>
            ) : (
              <div className="fd-actions">
                <button className="btn dark wide" disabled={!d.patch} onClick={accept} title="Downloads a .patch file. Jade never edits your repository."><I.download />Accept fix and download patch</button>
                <div className="fd-btns">
                  <button className="btn" onClick={() => setReasonFor("dismissed")}><I.x />Dismiss</button>
                  <button className="btn" onClick={() => setReasonFor("false_positive")}><I.eye />False positive</button>
                </div>
                {x.status !== "open" && <button className="btn ghost wide" onClick={() => setStatus([x.id], "open", null)}>Reopen</button>}
              </div>
            )}
            <p className="dk-prose muted" style={{ marginTop: 14, marginBottom: 0 }}>Accepting downloads a patch; Jade never edits your repository. Changes stay in this browser and update risk, plan and reports.</p>
          </Card>

          <Card icon={<I.list />} title="Details">
            <dl className="dk-kv">
              <div><dt>Algorithm</dt><dd>{d.algorithm}{d.key_size ? <> · <code>{d.key_size} bits</code></> : ""}</dd></div>
              <div><dt>Usage</dt><dd>{USAGE_LABEL[d.usage]}</dd></div>
              <div><dt>Library</dt><dd>{d.library ?? "Not identified"}{d.protocol ? ` · ${d.protocol}` : ""}</dd></div>
              <div><dt>Language</dt><dd>{lang(d.language)} · {d.category}</dd></div>
              <div><dt>System</dt><dd><code>{x.system}</code></dd></div>
              <div><dt>Finding ID</dt><dd><code>{x.id}</code></dd></div>
            </dl>
            <div className="fd-meters">
              <div><span>HNDL risk</span><b className="num">{d.hndl_risk}<small> / 100</small></b><div className="dk-bar"><i style={{ width: `${d.hndl_risk}%`, background: hndlColour(d.hndl_risk) }} /></div></div>
              <div><span>Confidence</span><b className="num">{Math.round(d.confidence * 100)}%</b><div className="dk-bar"><i style={{ width: `${Math.round(d.confidence * 100)}%`, background: "#2C6C44" }} /></div></div>
            </div>
          </Card>
          <Link to={`/findings${qs}`} className="dk-link fd-backall"><I.back />Back to all findings</Link>
        </aside>
      </div>
    </div>
  );
}

