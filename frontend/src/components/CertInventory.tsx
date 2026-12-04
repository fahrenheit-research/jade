import { CTInventory } from "../api";

const d10 = (s?: string | null) => (s ? new Date(s).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" }) : "None");

/** Certificate inventory from Certificate Transparency logs, shown on website results in the full view. */
export function CertInventory({ ct }: { ct?: CTInventory | null }) {
  if (!ct) return null;
  if (ct.status !== "ok") {
    return (
      <div className="card c12 ct-card">
        <div className="ttl"><h3>Certificate inventory</h3><span className="chip neutral"><span className="dot" />Not included</span></div>
        <p className="small" style={{ color: "var(--carbon)" }}>Certificate logs unavailable right now.</p>
        <p className="xs muted" style={{ marginTop: 6 }}>Jade asks public Certificate Transparency logs which certificates have been issued for the domain. They did not answer in time, so this scan graded the live connection only. Run the scan again later to add the inventory.</p>
      </div>
    );
  }
  const measured = ct.key_families_measured && Object.keys(ct.key_families_measured).length ? ct.key_families_measured : null;
  const families = measured || ct.key_families_inferred || {};
  const famTotal = Object.values(families).reduce((a, b) => a + b, 0) || 1;
  const famColour: Record<string, string> = { RSA: "#C8643B", ECDSA: "#2C6C44", Ed25519: "#6FAE86", unknown: "#CFC6B8" };
  const src = ct.source === "certspotter" ? "Cert Spotter" : "crt.sh";
  const lower = ct.partial ? "at least " : "";
  const stats: [string, string | number][] = [
    ["Certificates", `${ct.partial ? "≥ " : ""}${ct.total ?? 0}`], ["Names covered", ct.unique_names ?? 0], ["Wildcards", ct.wildcards ?? 0],
    ["Issuing CAs", ct.issuer_count ?? 0], ["Expire in 30 days", ct.expiring_30d ?? 0],
  ];
  return (
    <div className="card c12 ct-card">
      <div className="ttl">
        <h3>Certificate inventory</h3>
        <span className="row" style={{ gap: 8 }}>
          <span className="chip neutral" title={ct.fallback_from ? "crt.sh did not answer, so Jade used Cert Spotter" : undefined}>Source: {src}</span>
          <span className="xs muted">Unexpired certificates for {ct.domain} and its subdomains</span>
        </span>
      </div>
      <div className="ct-stats">
        {stats.map(([k, v]) => <div key={k} className="stat"><span className="v num">{v}</span><span className="k xs">{k}</span></div>)}
      </div>
      <div className="ct-grid">
        <div>
          <h4 className="ct-h">Key families {measured ? <span className="chip ok xs-chip">Measured</span> : <span className="chip amber xs-chip" title="Inferred from the issuing intermediate, for example Let's Encrypt R13 issues for RSA keys">Inferred</span>}</h4>
          <div className="famsbar" role="img" aria-label={Object.entries(families).map(([k, v]) => `${k} ${v}`).join(", ")}>
            {Object.entries(families).map(([k, v]) => <i key={k} style={{ width: `${(v / famTotal) * 100}%`, background: famColour[k] || "#9AA59C" }} title={`${k}: ${v}`} />)}
          </div>
          <div className="famlegend">
            {Object.entries(families).map(([k, v]) => <span key={k}><i style={{ background: famColour[k] || "#9AA59C" }} />{k === "unknown" ? "Not inferred" : k} <b className="num">{v}</b>{!measured && k !== "unknown" ? <em> inferred</em> : null}</span>)}
          </div>
          {ct.key_types && Object.keys(ct.key_types).length > 0 && (
            <p className="xs muted" style={{ marginTop: 10 }}>{measured ? "Key sizes: " : `Read from ${ct.sampled} sampled certificates: `}{Object.entries(ct.key_types).map(([k, v]) => `${k} (${v})`).join(", ")}</p>
          )}
        </div>
        <div>
          <h4 className="ct-h">Issuers</h4>
          <div className="issuers">
            {(ct.issuers || []).slice(0, 5).map((i) => (
              <div key={i.name} className="iss"><span className="clip" title={i.name}>{i.name}</span><b className="num">{i.count}</b></div>
            ))}
            {(ct.issuer_count || 0) > 5 && <div className="xs muted">and {(ct.issuer_count || 0) - 5} more</div>}
          </div>
        </div>
        <div>
          <h4 className="ct-h">Expiry</h4>
          <dl className="ct-dl">
            <div><dt>Next expiry</dt><dd>{d10(ct.next_expiry)}</dd></div>
            <div><dt>Expire in 90 days</dt><dd className="num">{ct.expiring_90d ?? 0}</dd></div>
            <div><dt>Typical lifetime</dt><dd>{ct.median_lifetime_days ? `${ct.median_lifetime_days} days` : "Not known"}</dd></div>
            <div><dt>Longest lifetime</dt><dd>{ct.max_lifetime_days ? `${ct.max_lifetime_days} days` : "Not known"}</dd></div>
          </dl>
          {(ct.wildcard_names?.length || 0) > 0 && <p className="xs muted" style={{ marginTop: 8 }}>Wildcards include <span className="mono">{ct.wildcard_names!.slice(0, 3).join(", ")}</span></p>}
        </div>
      </div>
      <p className="xs muted" style={{ marginTop: 14 }}>From public Certificate Transparency logs ({src}){ct.partial ? `; ${lower}this many, as only the first pages were read` : ""}. {measured ? "Key families come from every certificate." : "Key families are inferred from each issuing CA's name; the sample read directly is shown under them."} The grade is not changed by this inventory.</p>
    </div>
  );
}
