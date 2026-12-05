import { Fragment, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Badge, Card, I, PageTitle, Pager, SevBadge, Stat, Stats, Tabs } from "../components/kit";
import { Icon } from "../components/ui";
import { useJade } from "../store";
import { DeriveWait } from "../components/DeriveWait";

const PQ_TONE: Record<string, string> = { supported: "ok", upgrade: "warn", unknown: "neutral", none: "neutral", check: "outline" };
const PER = 25;
const capFirst = (s: string) => s.charAt(0).toUpperCase() + s.slice(1).replace(/[_-]/g, " ");

export default function InventoryPage() {
  const { bundle, derived, cbom, say } = useJade();
  const [open, setOpen] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [params, setParams] = useSearchParams();
  const [qvOnly, setQvOnly] = useState(false);
  const [type, setType] = useState("all");
  const [q, setQ] = useState("");
  const [page, setPage] = useState(0);
  const tab = (["assets", "certificates", "libraries"] as const).find((x) => x === params.get("tab")) || "assets";
  if (!derived) return <DeriveWait loading={<div className="page"><div className="empty">Building the inventory</div></div>} />;
  const inv = derived.inventory;
  const now = new Date();
  const name = bundle ? (bundle.site?.domain ?? bundle.repo?.name ?? bundle.project.name) : "";
  const nA = inv.totals.assets ?? 0, qvN = inv.totals.quantum_vulnerable ?? 0;
  const expired = inv.certificates.filter((c) => new Date(c.not_after) < now).length;
  const pqLibs = inv.libraries.filter((l) => l.pq?.status === "supported").length;
  const types = [...new Set(inv.assets.map((a) => a.asset_type))].sort();
  const needle = q.trim().toLowerCase();
  const assets = inv.assets.filter((a) => (!qvOnly || a.quantum_vulnerable) && (type === "all" || a.asset_type === type)
    && (!needle || [a.algorithm, a.name, a.library, a.protocol, a.asset_type, ...a.files].some((s) => s && String(s).toLowerCase().includes(needle))));
  const pages = Math.max(1, Math.ceil(assets.length / PER));
  const pg = Math.min(page, pages - 1);
  const certs = inv.certificates.filter((c) => !needle || [c.subject, c.key_algorithm, c.signature_algorithm, ...c.files].some((s) => s && String(s).toLowerCase().includes(needle)));
  const libs = inv.libraries.filter((l) => !needle || [l.name, ...l.versions, ...l.files].some((s) => s && String(s).toLowerCase().includes(needle)));
  const setTab = (k: string) => { setParams(k === "assets" ? {} : { tab: k }, { replace: true }); setPage(0); };

  return (
    <div className="page dk inv2">
      <PageTitle title="Inventory" sub={[name, "A cryptographic bill of materials (CBOM): every algorithm, key, certificate and library Jade found"]}
        actions={<button className="btn dark" disabled={busy} onClick={async () => { setBusy(true); try { say(`Saved ${await cbom()}`); } catch (e: any) { say(e.message); } finally { setBusy(false); } }}>
          <I.download />{busy ? "Preparing" : "Export CycloneDX 1.6 JSON"}
        </button>} />

      <Stats n={5}>
        <Stat icon={<I.box />} label="Assets" value={nA} note="Distinct algorithm, key size, library and protocol combinations" />
        <Stat icon={<I.checks />} label="Occurrences" value={inv.totals.occurrences ?? 0} note="Places they are used" />
        <Stat icon={<I.lock />} label="Quantum-vulnerable" value={qvN} of={`of ${nA}`} note="Assets broken by Shor's algorithm" bar={{ pct: nA ? (qvN / nA) * 100 : 0 }} />
        <Stat icon={<I.cert />} label="Certificates" value={inv.totals.certificates ?? 0} note={`${expired ? `${expired} expired · ` : ""}read as metadata only`} />
        <Stat icon={<I.box />} label="Libraries" value={inv.totals.libraries ?? 0} note={`${pqLibs} with ML-KEM / ML-DSA support`} />
      </Stats>

      <Card flush>
        <div className="dk-tools">
          <Tabs label="Inventory" value={tab} onChange={setTab} items={[
            ["assets", "Assets", inv.assets.length, <I.box />], ["certificates", "Certificates", inv.certificates.length, <I.cert />], ["libraries", "Libraries", inv.libraries.length, <I.box />],
          ]} />
          <span className="grow" />
          <label className="search dk-search"><Icon.search /><input aria-label="Search the inventory" placeholder="Search algorithm, library or file" value={q} onChange={(e) => { setQ(e.target.value); setPage(0); }} /></label>
        </div>

        {tab === "assets" && <>
          <div className="dk-tools dk-tools2">
            <div className="dk-chips" role="group" aria-label="Asset type">
              <button type="button" aria-pressed={type === "all"} className={type === "all" ? "on" : ""} onClick={() => { setType("all"); setPage(0); }}>All types <span>{inv.assets.length}</span></button>
              {types.map((t) => (
                <button key={t} type="button" aria-pressed={type === t} className={type === t ? "on" : ""} onClick={() => { setType(type === t ? "all" : t); setPage(0); }}>
                  {capFirst(t)} <span>{inv.assets.filter((a) => a.asset_type === t).length}</span>
                </button>
              ))}
            </div>
            <span className="grow" />
            <button type="button" className={`dk-toggle ${qvOnly ? "on" : ""}`} aria-pressed={qvOnly} onClick={() => { setQvOnly(!qvOnly); setPage(0); }}><I.lock />Quantum-vulnerable only</button>
          </div>
          {assets.length ? (
            <div className="dk-tblwrap">
              <table className="dk-tbl">
                <thead><tr><th>Asset</th><th>Quantum</th><th className="r">Key size</th><th className="hide-sm">Library</th><th className="hide-sm">Usage</th><th className="hide-sm">Where used</th><th className="r">Count</th><th>Worst</th><th className="chev" aria-label="Details" /></tr></thead>
                <tbody>
                  {assets.slice(pg * PER, pg * PER + PER).map((a) => {
                    const key = `${a.name}|${a.library}|${a.protocol}`;
                    const isOpen = open === key;
                    return (
                      <Fragment key={key}>
                        <tr className={`click ${isOpen ? "open" : ""}`} tabIndex={0} aria-expanded={isOpen} onClick={() => setOpen(isOpen ? null : key)} onKeyDown={(e) => { if (e.key === "Enter") setOpen(isOpen ? null : key); }}>
                          <td><span className="t1">{a.algorithm}</span><span className="t3">{capFirst(a.asset_type)}</span></td>
                          <td>{a.quantum_vulnerable ? <Badge tone="qv" icon={<I.lock />}>Vulnerable</Badge> : <Badge tone="outline">Not vulnerable</Badge>}</td>
                          <td className="r mono">{a.key_size ?? "–"}</td>
                          <td className="hide-sm"><span className="t1 n">{a.library ?? "–"}</span>{a.protocol && a.protocol !== a.library && <span className="t3">{a.protocol}</span>}</td>
                          <td className="hide-sm">{a.usages.map((u) => capFirst(u)).join(", ")}</td>
                          <td className="hide-sm"><span className="where"><code>{a.files[0]}</code>{a.files.length > 1 && <Badge>+{a.files.length - 1}</Badge>}</span></td>
                          <td className="r num">{a.count}</td>
                          <td><SevBadge s={a.max_severity} /></td>
                          <td className="chev"><span className={`rot ${isOpen ? "up" : ""}`}><I.chev /></span></td>
                        </tr>
                        {isOpen && (
                          <tr className="sub"><td colSpan={9}>
                            <div className="inv-locs">
                              <span>Where it is used</span>
                              {a.locations.map((l) => <Link key={l.finding_id} to={`/findings/${l.finding_id}?status=all`}><code>{l.file}:{l.line}</code><I.arrow /></Link>)}
                            </div>
                          </td></tr>
                        )}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : <div className="dk-empty">{inv.assets.length ? <><b>No assets match</b>Clear a filter or search for something else.</> : <b>No cryptographic assets found.</b>}</div>}
          <Pager page={pg} pages={pages} total={assets.length} per={PER} noun={assets.length === 1 ? "asset" : "assets"} onPage={setPage} />
        </>}

        {tab === "certificates" && (certs.length ? (
          <div className="dk-tblwrap">
            <table className="dk-tbl">
              <thead><tr><th>Subject</th><th>Key</th><th className="hide-sm">Signature</th><th>Expires</th></tr></thead>
              <tbody>
                {certs.map((c) => {
                  const ex = new Date(c.not_after) < now;
                  return (
                    <tr key={c.subject + c.not_after}>
                      <td><span className="t1">{c.subject}{c.is_ca ? <Badge>CA</Badge> : null}</span><span className="t2">{c.files.join(", ")}</span></td>
                      <td className="mono">{c.key_algorithm}-{c.key_size}</td>
                      <td className="mono hide-sm">{c.signature_algorithm}</td>
                      <td>{ex ? <Badge tone="fail" dot>Expired {c.not_after.slice(0, 10)}</Badge> : <span className="mono">{c.not_after.slice(0, 10)}</span>}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : <div className="dk-empty"><b>No certificates found</b>{needle ? "Nothing matches the search." : ""}</div>)}

        {tab === "libraries" && (libs.length ? (
          <div className="dk-tblwrap">
            <table className="dk-tbl">
              <thead><tr><th>Library</th><th>Version</th><th>ML-KEM / ML-DSA</th></tr></thead>
              <tbody>
                {libs.map((l) => (
                  <tr key={l.name}>
                    <td><span className="t1">{l.name}</span><span className="t2">{l.files.slice(0, 2).join(", ")}{l.files.length > 2 ? ` +${l.files.length - 2}` : ""}</span></td>
                    <td className="mono">{l.versions.join(", ") || "Unpinned"}</td>
                    <td>{l.pq ? <span className="libpq" title={l.pq.note}><Badge tone={PQ_TONE[l.pq.status] || "neutral"}>{l.pq.label}</Badge>{l.pq.source && <a href={l.pq.source} target="_blank" rel="noreferrer" className="dk-link">Source</a>}</span> : <span className="muted">From code only</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : <div className="dk-empty"><b>No cryptographic libraries</b>{bundle?.site ? "A website scan reads the TLS handshake and certificates, not code. Scan the codebase to list its libraries." : needle ? "Nothing matches the search." : "Jade found no cryptographic libraries in this scan."}</div>)}
      </Card>
    </div>
  );
}
