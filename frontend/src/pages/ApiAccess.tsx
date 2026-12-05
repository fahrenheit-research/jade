import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { Icon } from "../components/ui";
import { useJade } from "../store";

type Limits = { requests_per_minute: number; scans_per_hour: number; chats_per_hour: number };
type Current = { id: string; tier: "free" | "pro"; prefix: string; created_at: number; expires_at: number; status: "active" | "expired" | "revoked" } | null;
type Status = { enabled: boolean; tier: "free" | "pro"; current: Current; limits: { free: Limits; pro: Limits }; key_days: number; base_url: string };
type Issued = { key: string; id: string; tier: "free" | "pro"; created_at: number; expires_at: number; replaced: string | null; limits: Limits };

const BASE = "https://jade-fr-beta.vercel.app/api/v1";
const fmt = (t: number) => new Date(t * 1000).toLocaleString("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
const TIER_LABEL = { free: "Free beta", pro: "Jade Pro (test mode)" } as const;

const CURL_SCAN = `curl -X POST "${BASE}/scan" \\
  -H "Authorization: Bearer $JADE_API_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"target": "payments-service",
       "files": [{"path": "deploy/nginx.conf",
                  "content": "server {\\n  listen 443 ssl;\\n  ssl_protocols TLSv1.2;\\n}\\n"}]}'`;
const CURL_CHAT = `curl -X POST "${BASE}/chat/completions" \\
  -H "Authorization: Bearer $JADE_API_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"model": "jade-v1", "max_tokens": 300,
       "messages": [{"role": "user", "content": "Why is RSA-2048 key exchange a harvest-now-decrypt-later risk?"}]}'`;
const JS_FETCH = `// Server side only (for example a Next.js route handler). Never put the key in browser code.
const r = await fetch("${BASE}/scan", {
  method: "POST",
  headers: {
    Authorization: \`Bearer \${process.env.JADE_API_KEY}\`,
    "Content-Type": "application/json",
  },
  body: JSON.stringify({ files: [{ path: "app/keys.py", content: source }] }),
});
const data = await r.json();
// HTTP 503 with data.fallback: the model is busy or offline; show the rule-based result.
const scan = r.ok ? data : data.fallback;
console.log(scan.summary, scan.result.risk_register);`;

function Copy({ text, label = "Copy" }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button className="iconbtn" aria-label={label} title={label} onClick={async () => {
      try { await navigator.clipboard.writeText(text); setDone(true); window.setTimeout(() => setDone(false), 1600); } catch { /* clipboard blocked */ }
    }}>{done ? "Copied" : <Icon.doc />}</button>
  );
}

function Code({ text, title }: { text: string; title: string }) {
  return (
    <div className="apicode">
      <div className="apicode-h"><span className="xs">{title}</span><Copy text={text} label={`Copy ${title}`} /></div>
      <pre><code>{text}</code></pre>
    </div>
  );
}

/** API access: create, copy, regenerate and revoke a personal Jade API key, with the limits and a quick start. */
export default function ApiAccess() {
  const { say } = useJade();
  const [st, setSt] = useState<Status | null>(null);
  const [issued, setIssued] = useState<Issued | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState<"" | "regen" | "revoke">("");
  const load = () => api.get<Status>("/api/hosted/api-keys").then(setSt).catch((e) => say(e.message));
  useEffect(() => { load(); }, []);

  const create = async () => {
    setBusy(true); setConfirm("");
    try { const k = await api.post<Issued>("/api/hosted/api-keys"); setIssued(k); await load(); }
    catch (e: any) { say(e.message); } finally { setBusy(false); }
  };
  const revoke = async () => {
    setBusy(true); setConfirm("");
    try { await api.post("/api/hosted/api-keys/revoke"); setIssued(null); await load(); say("API key revoked"); }
    catch (e: any) { say(e.message); } finally { setBusy(false); }
  };

  const cur = st?.current && st.current.status === "active" ? st.current : null;
  const tier = st?.tier ?? "free";
  const lim = st ? st.limits[tier] : null;
  const keyTierBehind = cur && cur.tier !== tier;

  return (
    <div className="page apiaccess">
      <div className="page-head">
        <div className="lead">
          <span className="eyebrow">API access</span>
          <h1>Use Jade from your own code.</h1>
          <p className="sub">Create a personal API key to run Jade scans and ask Jade questions from your own servers and scripts. Every beta user can have one active key at a time.</p>
        </div>
      </div>
      <div className="bento">
        <div className="card c7">
          <div className="ttl"><h3>Your API key</h3><span className={`chip ${tier === "pro" ? "ok" : "neutral"}`}><span className="dot" />{TIER_LABEL[tier]}</span></div>
          {!st && <p className="small muted" aria-busy="true">Loading your key details.</p>}
          {st && !st.enabled && <p className="small">Self-serve keys are not switched on for this deployment yet.</p>}
          {issued && (
            <div className="keyreveal" role="status">
              <p className="small"><b>Copy your key now.</b> Jade does not store it and cannot show it again. If you lose it, regenerate it.</p>
              <div className="cli-cmd"><code className="mono" aria-label="Your new API key">{issued.key}</code><Copy text={issued.key} label="Copy API key" /></div>
              <div className="cli-cmd" style={{ marginTop: 8 }}><code>{`export JADE_API_KEY="${issued.key}"`}</code><Copy text={`export JADE_API_KEY="${issued.key}"`} label="Copy as shell export" /></div>
              {issued.replaced && <p className="xs muted" style={{ marginTop: 8 }}>Your previous key ({issued.replaced}) has been revoked.</p>}
            </div>
          )}
          {st?.enabled && cur && (
            <dl className="kv" style={{ marginTop: issued ? 16 : 0 }}>
              <dt>Key id</dt><dd className="mono">{cur.id}</dd>
              <dt>Starts with</dt><dd className="mono">{cur.prefix}1.</dd>
              <dt>Tier</dt><dd>{TIER_LABEL[cur.tier]}</dd>
              <dt>Created</dt><dd>{fmt(cur.created_at)}</dd>
              <dt>Expires</dt><dd>{fmt(cur.expires_at)}</dd>
            </dl>
          )}
          {st?.enabled && !cur && !issued && (
            <p className="small">{st.current?.status === "expired" ? "Your last key has expired. " : ""}You have no active key in this browser. A new key is valid for {st.key_days} days.</p>
          )}
          {keyTierBehind && <p className="xs muted" style={{ marginTop: 10 }}>This browser now has {TIER_LABEL[tier]}. Regenerate your key to move it to the {TIER_LABEL[tier]} limits.</p>}
          {st?.enabled && (
            <div className="row" style={{ marginTop: 18, gap: 10, flexWrap: "wrap" }}>
              {!cur && <button className="btn primary" disabled={busy} onClick={create}>{busy ? "Creating" : "Create API key"}</button>}
              {cur && confirm === "" && <>
                <button className="btn dark" disabled={busy} onClick={() => setConfirm("regen")}>Regenerate key</button>
                <button className="btn" disabled={busy} onClick={() => setConfirm("revoke")}>Revoke key</button>
              </>}
              {confirm === "regen" && <>
                <span className="small">The current key stops working straight away.</span>
                <button className="btn dark" disabled={busy} onClick={create}>{busy ? "Working" : "Yes, regenerate"}</button>
                <button className="btn ghost" onClick={() => setConfirm("")}>Cancel</button>
              </>}
              {confirm === "revoke" && <>
                <span className="small">Calls with this key will be refused.</span>
                <button className="btn dark" disabled={busy} onClick={revoke}>{busy ? "Working" : "Yes, revoke"}</button>
                <button className="btn ghost" onClick={() => setConfirm("")}>Cancel</button>
              </>}
            </div>
          )}
          <p className="xs muted" style={{ marginTop: 14 }}>Keep the key on your server. Never place it in browser code, a mobile app or a public repository. Only the key id is remembered in this browser.</p>
        </div>

        <div className="card c5 cream">
          <div className="ttl"><h3>Limits</h3></div>
          {st && (
            <table className="t apilim">
              <thead><tr><th>Per key</th><th>Free beta</th><th>Jade Pro</th></tr></thead>
              <tbody>
                <tr><td>Requests</td><td className="mono">{st.limits.free.requests_per_minute} per minute</td><td className="mono">{st.limits.pro.requests_per_minute} per minute</td></tr>
                <tr><td>Scans</td><td className="mono">{st.limits.free.scans_per_hour} per hour</td><td className="mono">{st.limits.pro.scans_per_hour} per hour</td></tr>
                <tr><td>Chats</td><td className="mono">{st.limits.free.chats_per_hour} per hour</td><td className="mono">{st.limits.pro.chats_per_hour} per hour</td></tr>
                <tr><td>Key life</td><td className="mono">{st.key_days} days</td><td className="mono">{st.key_days} days</td></tr>
              </tbody>
            </table>
          )}
          <p className="xs muted" style={{ marginTop: 12 }}>Request body up to 3 MB, 25 files or one zip per scan, chat context 12,288 tokens. When the Jade model is busy or offline, a scan returns HTTP 503 with the rule-based result in <span className="mono">fallback</span>.</p>
          {tier === "free" && <p className="xs" style={{ marginTop: 10 }}>Unlock Jade Pro (test mode, no payment taken) from any report, then regenerate your key for the Pro limits.</p>}
          {lim && <p className="xs muted" style={{ marginTop: 6 }}>Your tier now: {lim.scans_per_hour} scans per hour.</p>}
        </div>

        <div className="card c12">
          <div className="ttl"><h3>Quick start</h3><span className="chip neutral">API v1</span></div>
          <div className="cli-line" style={{ marginBottom: 16 }}>
            <span className="xs muted">Base URL</span>
            <div className="cli-cmd"><code>{BASE}</code><Copy text={BASE} label="Copy base URL" /></div>
          </div>
          <div className="apigrid">
            <Code title="Scan with curl" text={CURL_SCAN} />
            <Code title="Scan with JavaScript fetch" text={JS_FETCH} />
            <Code title="Ask Jade with curl" text={CURL_CHAT} />
            <Code title="Check your key" text={`curl "${BASE}/key" -H "Authorization: Bearer $JADE_API_KEY"`} />
          </div>
        </div>

        <div className="card c7">
          <div className="ttl"><h3>Endpoints</h3></div>
          <table className="t">
            <thead><tr><th>Method</th><th>Path</th><th>What it does</th></tr></thead>
            <tbody>
              <tr><td className="mono">GET</td><td className="mono">/health</td><td>Status and whether the Jade model is online. No key needed.</td></tr>
              <tr><td className="mono">GET</td><td className="mono">/key</td><td>Your key id, tier, expiry and limits.</td></tr>
              <tr><td className="mono">GET</td><td className="mono">/models</td><td>Model list (jade-v1).</td></tr>
              <tr><td className="mono">POST</td><td className="mono">/scan</td><td>Findings, risk register and a CycloneDX 1.6 CBOM for code, configuration or certificates.</td></tr>
              <tr><td className="mono">POST</td><td className="mono">/chat/completions</td><td>Chat with Jade in the OpenAI-compatible format (no streaming).</td></tr>
            </tbody>
          </table>
        </div>
        <div className="card c5">
          <div className="ttl"><h3>Good to know</h3></div>
          <ul className="small apinotes">
            <li>Errors share one JSON shape with a <span className="mono">code</span>, a message and a request id.</li>
            <li><span className="mono">401 revoked_api_key</span> or <span className="mono">expired_api_key</span>: create a new key here.</li>
            <li><span className="mono">429 rate_limited</span>: wait for the seconds in <span className="mono">Retry-After</span>.</li>
            <li>Allow at least 120 seconds per scan request. Jade gives readiness assessment and guidance only.</li>
          </ul>
          <div className="row" style={{ marginTop: 16, gap: 10 }}>
            <a className="btn" href="/docs/jade-api-guide.pdf" download><Icon.download /> Full integration guide (PDF)</a>
            <Link className="btn ghost" to="/local">Run Jade locally</Link>
          </div>
        </div>
      </div>
    </div>
  );
}
