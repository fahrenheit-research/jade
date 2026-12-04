import { useState } from "react";
import { Link } from "react-router-dom";
import { Icon } from "../components/ui";

const LINES = [
  ["Check it runs (Python 3.9 or later, no dependencies)", "python3 jade-cli.pyz --version"],
  ["Scan a folder and write the CBOM", "python3 jade-cli.pyz scan ./my-service -o my-service.cbom.cdx.json"],
  ["Optional: send only the CBOM for a grade", "JADE_PIN=your-pin python3 jade-cli.pyz scan ./my-service --upload"],
];

/** Run Jade locally: download jade-cli, three lines of usage, and what leaves the machine. */
export default function Local() {
  const [copied, setCopied] = useState(-1);
  const copy = async (i: number, t: string) => {
    try { await navigator.clipboard.writeText(t); setCopied(i); window.setTimeout(() => setCopied(-1), 1600); } catch { /* clipboard blocked */ }
  };
  return (
    <div className="page local">
      <div className="page-head">
        <div className="lead">
          <span className="eyebrow">Run Jade locally</span>
          <h1>Scan code that cannot leave your network.</h1>
          <p className="sub">jade-cli runs Jade's rule engine on your own machine and writes a CycloneDX 1.6 cryptographic bill of materials (CBOM). Your source code is never uploaded.</p>
        </div>
      </div>
      <div className="bento">
        <div className="card c7">
          <div className="ttl"><h3>Three lines</h3><span className="chip neutral">jade-cli 0.5.0</span></div>
          <div className="cli">
            {LINES.map(([k, v], i) => (
              <div key={i} className="cli-line">
                <span className="xs muted">{i + 1}. {k}</span>
                <div className="cli-cmd"><code>{v}</code><button className="iconbtn" aria-label="Copy command" title="Copy" onClick={() => copy(i, v)}>{copied === i ? "Copied" : <Icon.doc />}</button></div>
              </div>
            ))}
          </div>
          <div className="row" style={{ marginTop: 20, gap: 10 }}>
            <a className="btn primary" href="/api/hosted/cli/jade-cli.pyz" download><Icon.download /> Download jade-cli.pyz</a>
            <a className="btn ghost" href="/api/hosted/cli/jade_cli-0.5.0-py3-none-any.whl" download>Python wheel</a>
            <a className="btn ghost" href="/api/hosted/cli/README.md" download>README</a>
          </div>
        </div>
        <div className="card c5 cream">
          <div className="ttl"><h3>What leaves your machine</h3></div>
          <div className="leaves">
            <div><span className="chip ok"><span className="dot" />Stays local</span><p className="small">Source code, configuration files, certificates and keys. Private keys are flagged by location and never read.</p></div>
            <div><span className="chip amber"><span className="dot" />Sent only with --upload</span><p className="small">The CBOM: algorithm names, key sizes, library names and versions, certificate subjects and dates, and file paths with line numbers. Add <span className="mono">--no-paths</span> to leave paths out.</p></div>
          </div>
          <p className="xs muted" style={{ marginTop: 14 }}>You can also drop the CBOM file on the <Link to="/">start screen</Link>. Jade grades it the same way and keeps the result in this browser.</p>
        </div>
      </div>
    </div>
  );
}
