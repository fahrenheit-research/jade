import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Icon, Sev } from "../components/ui";
import { useJade } from "../store";
import { DeriveWait } from "../components/DeriveWait";

const PQ_CLASS: Record<string, string> = { supported: "ok", upgrade: "amber", unknown: "neutral", none: "neutral", check: "blue" };

export default function InventoryPage() {
  const { bundle, derived, cbom, say } = useJade();
  const [open, setOpen] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [params, setParams] = useSearchParams();
  const [qf, setQf] = useState<"all" | "qv" | "safe">("all");
  const [q, setQ] = useState("");
  const tab = (["assets", "certificates", "libraries"] as const).find((x) => x === params.get("tab")) || "assets";
  if (!derived) return <DeriveWait loading={<div className="page"><div className="empty">Building the inventory</div></div>} />;
  const inv = derived.inventory;
  const now = new Date();
  const stats: [string, number, string][] = [
    ["Assets", inv.totals.assets, "Distinct algorithm, key size, library and protocol combinations"],
    ["Occurrences", inv.totals.occurrences, "Places they are used"],
    ["Quantum-vulnerable", inv.totals.quantum_vulnerable, "Assets broken by Shor's algorithm"],
    ["Certificates", inv.totals.certificates, "Read as metadata only"],
    ["Libraries", inv.totals.libraries, "Cryptographic libraries in use"],
  ];
  const name = bundle ? (bundle.site?.domain ?? bundle.repo?.name ?? bundle.project.name.replace(/ \((sample|SBOM import|CBOM import)\)$/, "")) : "";
  const qvN = inv.totals.quantum_vulnerable ?? 0;
  const nA = inv.totals.assets ?? 0;
  const headline = !nA ? "No cryptographic assets found." : `${nA} cryptographic ${nA === 1 ? "asset" : "assets"}.`;
  const headline2 = !nA ? "" : qvN ? `${qvN} ${qvN === 1 ? "is" : "are"} quantum-vulnerable.` : "None are quantum-vulnerable.";
  const tabs: [string, string, number][] = [["assets", "Assets", inv.assets.length], ["certificates", "Certificates", inv.certificates.length], ["libraries", "Libraries", inv.libraries.length]];
  const needle = q.trim().toLowerCase();
  const assets = inv.assets.filter((a) => (qf === "all" || (qf === "qv") === !!a.quantum_vulnerable)
    && (!needle || [a.algorithm, a.name, a.library, a.protocol, a.asset_type, ...a.files].some((s) => s && String(s).toLowerCase().includes(needle))));
  return (
    <div className="page fr">
      <section className="inv-hero split" aria-label={name ? `${name} inventory` : "Inventory"}>
        <div className="inv-l">
          <h1>{headline}{headline2 && <span className="soft"> {headline2}</span>}</h1>
          <p className="inv-sub">Every cryptographic asset Jade found, grouped by algorithm, key size, library and protocol.</p>
          <div className="ov-stats">
            {stats.map(([k, v]) => <div key={k} className={k === "Quantum-vulnerable" && v ? "hl" : ""}><b>{v ?? 0}</b><span>{k}</span></div>)}
          </div>
        </div>
        <div className="inv-art" aria-hidden="true" />
      </section>

      <div className="inv-tabs" role="tablist" aria-label="Inventory">
        {tabs.map(([k, label, n]) => (
          <button key={k} role="tab" aria-selected={tab === k} className={tab === k ? "on" : ""} onClick={() => setParams(k === "assets" ? {} : { tab: k }, { replace: true })}>{label}<em>{n}</em></button>
        ))}
        <span className="grow" />
        <button className="btn sm" disabled={busy} onClick={async () => { setBusy(true); try { say(`Saved ${await cbom()}`); } catch (e: any) { say(e.message); } finally { setBusy(false); } }}>
          {busy ? "Preparing" : "Export CycloneDX 1.6 JSON"}
        </button>
      </div>

      {tab === "assets" && <>
      <div className="inv-tools">
        <div className="ov-seg" role="group" aria-label="Filter assets">
          {([["all", "All"], ["qv", "Quantum-vulnerable"], ["safe", "Safe"]] as const).map(([k, l]) => (
            <button key={k} aria-pressed={qf === k} className={qf === k ? "on" : ""} onClick={() => setQf(k)}>{l}</button>
          ))}
        </div>
        <label className="search inv-search"><Icon.search /><input aria-label="Search assets" placeholder="Search algorithm, library or file" value={q} onChange={(e) => setQ(e.target.value)} /></label>
      </div>
      {assets.length ? <div className="tablewrap">
        <table className="t">
          <thead><tr><th>Asset</th><th className="hide-sm">Type</th><th>Key size</th><th className="hide-sm">Library</th><th className="hide-sm">Protocol</th><th className="hide-sm">Usage</th><th>Where used</th><th className="r">Count</th><th>Worst</th></tr></thead>
          <tbody>
            {assets.map((a) => {
              const key = `${a.name}|${a.library}|${a.protocol}`;
              return (
                <tr key={key} className="click" onClick={() => setOpen(open === key ? null : key)}>
                  <td><span className="t1">{a.algorithm}</span>{a.quantum_vulnerable ? <span className="chip qv" style={{ marginLeft: 8, padding: "0 7px", fontSize: 10.5 }}>QV</span> : null}</td>
                  <td className="small muted hide-sm">{a.asset_type}</td>
                  <td className="num">{a.key_size ?? "None"}</td>
                  <td className="small hide-sm">{a.library ?? "None"}</td>
                  <td className="small hide-sm">{a.protocol ?? "None"}</td>
                  <td className="small hide-sm">{a.usages.map((u) => u.replace("_", " ")).join(", ")}</td>
                  <td className="small" style={{ maxWidth: 320 }}>
                    {open === key ? a.locations.map((l) => (
                      <div key={l.finding_id}><Link className="mono xs" to={`/findings/${l.finding_id}?status=all`} onClick={(e) => e.stopPropagation()}>{l.file}:{l.line}</Link></div>
                    )) : <span className="mono xs muted">{a.files.slice(0, 2).join(", ")}{a.files.length > 2 ? ` +${a.files.length - 2}` : ""}</span>}
                  </td>
                  <td className="r num">{a.count}</td>
                  <td><Sev s={a.max_severity} /></td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div> : <div className="empty">{inv.assets.length ? "No assets match this filter." : "No cryptographic assets found."}</div>}
      </>}

      {tab === "certificates" && (inv.certificates.length ? <>
          <div className="tablewrap">
            <table className="t">
              <thead><tr><th>Subject</th><th>Key</th><th className="hide-sm">Signature</th><th>Expires</th></tr></thead>
              <tbody>
                {inv.certificates.map((c) => {
                  const expired = new Date(c.not_after) < now;
                  return (
                    <tr key={c.subject + c.not_after}>
                      <td><div className="t1">{c.subject}{c.is_ca ? <span className="chip neutral" style={{ marginLeft: 6 }}>CA</span> : null}</div><div className="t2">{c.files.join(", ")}</div></td>
                      <td className="num small">{c.key_algorithm}-{c.key_size}</td>
                      <td className="mono xs hide-sm">{c.signature_algorithm}</td>
                      <td className="mono xs" style={{ color: expired ? "var(--sev-critical)" : undefined, whiteSpace: "nowrap" }}>{c.not_after.slice(0, 10)}{expired ? " (expired)" : ""}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
      </> : <div className="empty">No certificates found.</div>)}

      {tab === "libraries" && (inv.libraries.length ? <>
          <div className="tablewrap">
            <table className="t">
              <thead><tr><th>Library</th><th>Version</th><th>ML-KEM / ML-DSA</th></tr></thead>
              <tbody>
                {inv.libraries.map((l) => (
                  <tr key={l.name}>
                    <td><div className="t1">{l.name}</div><div className="t2 path">{l.files.slice(0, 2).join(", ")}{l.files.length > 2 ? ` +${l.files.length - 2}` : ""}</div></td>
                    <td className="num small">{l.versions.join(", ") || "Unpinned"}</td>
                    <td>{l.pq ? <span title={l.pq.note}><span className={`chip ${PQ_CLASS[l.pq.status]}`}>{l.pq.label}</span>{l.pq.source && <a className="xs srcl" href={l.pq.source} target="_blank" rel="noreferrer">Source</a>}</span> : <span className="xs muted">From code only</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
      </> : <div className="empty"><b>No cryptographic libraries</b>{bundle?.site ? "A website scan reads the TLS handshake and certificates, not code. Scan the codebase to list its libraries." : "Jade found no cryptographic libraries in this scan."}</div>)}
    </div>
  );
}
