import { useState } from "react";
import { Link } from "react-router-dom";
import { Sev } from "../components/ui";
import { useJade } from "../store";

const PQ_CLASS: Record<string, string> = { supported: "ok", upgrade: "amber", unknown: "neutral", none: "neutral", check: "blue" };

export default function InventoryPage() {
  const { bundle, derived, cbom, say } = useJade();
  const [open, setOpen] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  if (!derived) return <div className="page"><div className="empty">Building the inventory</div></div>;
  const inv = derived.inventory;
  const now = new Date();
  const stats: [string, number, string][] = [
    ["Assets", inv.totals.assets, "Distinct algorithm, key size, library and protocol combinations"],
    ["Occurrences", inv.totals.occurrences, "Places they are used"],
    ["Quantum-vulnerable", inv.totals.quantum_vulnerable, "Assets broken by Shor's algorithm"],
    ["Certificates", inv.totals.certificates, "Read as metadata only"],
    ["Libraries", inv.totals.libraries, "Cryptographic libraries in use"],
  ];
  return (
    <div className="page">
      <div className="page-head">
        <div className="lead">
          <span className="eyebrow">Inventory · cryptographic bill of materials</span>
          <h1>{bundle!.project.name}</h1>
          <p className="sub">Every cryptographic asset Jade found, grouped by algorithm, key size, library and protocol.</p>
        </div>
        <button className="btn dark" disabled={busy} onClick={async () => { setBusy(true); try { say(`Saved ${await cbom()}`); } catch (e: any) { say(e.message); } finally { setBusy(false); } }}>
          {busy ? "Preparing" : "Export CycloneDX 1.6 JSON"}
        </button>
      </div>

      <div className="stats5" style={{ marginBottom: 16 }}>
        {stats.map(([k, v, h], i) => (
          <div key={k} className={`card ${i === 2 ? "cream tex-seigaiha" : ""}`}>
            <div className="stat"><span className="v">{v ?? 0}</span><span className="k">{k}</span></div>
            <p className="xs muted" style={{ marginTop: 6 }}>{h}</p>
          </div>
        ))}
      </div>

      <div className="tablewrap" style={{ marginBottom: 18 }}>
        <table className="t">
          <thead><tr><th>Asset</th><th className="hide-sm">Type</th><th>Key size</th><th className="hide-sm">Library</th><th className="hide-sm">Protocol</th><th className="hide-sm">Usage</th><th>Where used</th><th className="r">Count</th><th>Worst</th></tr></thead>
          <tbody>
            {inv.assets.map((a) => {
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
      </div>

      <div className="bento">
        <div className="c7" style={{ minWidth: 0 }}>
          <h2 style={{ margin: "4px 0 12px" }}>Certificates</h2>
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
        </div>
        <div className="c5" style={{ minWidth: 0 }}>
          <h2 style={{ margin: "4px 0 12px" }}>Libraries</h2>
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
        </div>
      </div>
    </div>
  );
}
