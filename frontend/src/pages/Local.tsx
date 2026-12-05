import { ReactNode, useState } from "react";
import { Link } from "react-router-dom";
import { Badge, Card, I, PageTitle } from "../components/kit";

const CLI = "/api/hosted/cli/";
const VERSION = "0.5.0";

const STEPS: { title: string; sub: string; cmd?: string }[] = [
  { title: "Download jade-cli", sub: `One file, version ${VERSION}.` },
  { title: "Check it runs", sub: "Python 3.9 or later, no other dependencies.", cmd: "python3 jade-cli.pyz --version" },
  { title: "Scan a folder", sub: "Writes the CBOM next to your code.", cmd: "python3 jade-cli.pyz scan ./my-service -o my-service.cbom.cdx.json" },
  { title: "Get a grade (optional)", sub: "Sends only the CBOM, never the source.", cmd: "JADE_PIN=your-pin python3 jade-cli.pyz scan ./my-service --upload" },
];

const FILES: { name: string; note: string; href: string; icon: ReactNode }[] = [
  { name: "jade-cli.pyz", note: "Single file, runs with python3", href: `${CLI}jade-cli.pyz`, icon: <I.box /> },
  { name: "Python wheel", note: "For pip install into an environment", href: `${CLI}jade_cli-${VERSION}-py3-none-any.whl`, icon: <I.layers /> },
  { name: "README", note: "Options, flags and output format", href: `${CLI}README.md`, icon: <I.file /> },
];

/** Run Jade locally: four setup steps, what jade-cli needs, what leaves the machine, and the downloads. */
export default function Local() {
  const [copied, setCopied] = useState(-1);
  const copy = async (i: number, t: string) => {
    try { await navigator.clipboard.writeText(t); setCopied(i); window.setTimeout(() => setCopied(-1), 1600); } catch { /* clipboard blocked */ }
  };
  return (
    <div className="page dk local2">
      <PageTitle title="Run Jade locally" sub={["Scan code that cannot leave your network."]}
        actions={<a className="btn dark" href={`${CLI}jade-cli.pyz`} download><I.download />Download jade-cli.pyz</a>} />

      <div className="dk-grid">
        <Card icon={<I.terminal />} title="Set up in four steps" className="lc-steps"
          sub="jade-cli runs Jade's rule engine on your machine and writes a CycloneDX 1.6 CBOM, a list of the cryptography your code uses. Your source code is never uploaded."
          right={<Badge tone="outline">Version {VERSION}</Badge>}>
          <ol className="lc-list">
            {STEPS.map((s, i) => (
              <li key={s.title}>
                <span className={`lc-n ${i === 0 ? "on" : ""}`}>{i + 1}</span>
                <div className="lc-b">
                  <b>{s.title}</b>
                  <p>{s.sub}</p>
                  {i === 0 && (
                    <div className="lc-dl">
                      <a className="btn dark sm" href={`${CLI}jade-cli.pyz`} download><I.download />jade-cli.pyz</a>
                      <span>The Python wheel and README are under Downloads.</span>
                    </div>
                  )}
                  {s.cmd && (
                    <div className="lc-cmd">
                      <code><span aria-hidden>$ </span>{s.cmd}</code>
                      <button type="button" className="lc-copy" aria-label={`Copy: ${s.cmd}`} title="Copy" onClick={() => copy(i, s.cmd!)}>
                        {copied === i ? <I.check /> : <I.copy />}
                      </button>
                    </div>
                  )}
                </div>
              </li>
            ))}
          </ol>
          <div className="lc-foot">
            <span><I.info />You can also drop a CBOM file on the start screen. Jade grades it the same way and keeps the result in this browser.</span>
            <Link to="/" className="btn">Open start screen</Link>
          </div>
        </Card>

        <div className="dk-col">
          <Card icon={<I.list />} title="Requirements" sub="What jade-cli needs to run">
            <dl className="dk-kv">
              <div><dt>Python</dt><dd>3.9 or later</dd></div>
              <div><dt>Dependencies</dt><dd>None</dd></div>
              <div><dt>Version</dt><dd><code>{VERSION}</code></dd></div>
              <div><dt>Output</dt><dd><code>.cbom.cdx.json</code></dd></div>
              <div><dt>Network</dt><dd>Only with <code>--upload</code></dd></div>
            </dl>
          </Card>

          <Card icon={<I.lock />} title="What leaves your machine" sub="Nothing, unless you ask for a grade">
            <div className="lc-leave">
              <Badge tone="ok" dot>Stays local</Badge>
              <p>Source code, configuration files, certificates and keys. Private keys are flagged by location and never read.</p>
              <Badge tone="warn" dot>Sent only with <code>--upload</code></Badge>
              <p>The CBOM: algorithm names, key sizes, library names and versions, certificate subjects and dates, and file paths with line numbers. Add <code>--no-paths</code> to leave paths out.</p>
            </div>
          </Card>

          <Card icon={<I.download />} title="Downloads">
            <ul className="lc-files">
              {FILES.map((f) => (
                <li key={f.name}>
                  <a href={f.href} download>
                    <span className="ic">{f.icon}</span>
                    <span className="tx"><b>{f.name}</b><small>{f.note}</small></span>
                    <span className="dl" aria-hidden><I.download /></span>
                  </a>
                </li>
              ))}
            </ul>
          </Card>
        </div>
      </div>
    </div>
  );
}
