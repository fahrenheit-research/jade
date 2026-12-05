import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { Badge, Card, I, PageTitle, Tabs } from "../components/kit";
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

function Copy({ text, label = "Copy", dark }: { text: string; label?: string; dark?: boolean }) {
  const [done, setDone] = useState(false);
  return (
    <button type="button" className={`lc-copy ${dark ? "on-dark" : ""}`} aria-label={label} title={done ? "Copied" : label} onClick={async () => {
      try { await navigator.clipboard.writeText(text); setDone(true); window.setTimeout(() => setDone(false), 1600); } catch { /* clipboard blocked */ }
    }}>{done ? <I.check /> : <I.copy />}</button>
  );
}

function Line({ text, label }: { text: string; label: string }) {
  return <div className="lc-cmd"><code>{text}</code><Copy text={text} label={label} /></div>;
}

const GUIDE = "/docs/jade-api-guide.pdf";
const SAMPLES = {
  curl: { label: "Scan with curl", text: CURL_SCAN },
  fetch: { label: "Scan with fetch", text: JS_FETCH },
  chat: { label: "Ask Jade", text: CURL_CHAT },
  key: { label: "Check your key", text: `curl "${BASE}/key" -H "Authorization: Bearer $JADE_API_KEY"` },
} as const;
type Sample = keyof typeof SAMPLES;
const ENDPOINTS: [string, string, string, boolean][] = [
  ["GET", "/health", "Status and whether the Jade model is online.", false],
  ["GET", "/key", "Your key id, tier, expiry and limits.", true],
  ["GET", "/models", "Model list (jade-v1).", true],
  ["POST", "/scan", "Findings, risk register and a CycloneDX 1.6 CBOM for code, configuration or certificates.", true],
  ["POST", "/chat/completions", "Chat with Jade in the OpenAI-compatible format (no streaming).", true],
];

/** API access: create, copy, regenerate and revoke a personal Jade API key, with the limits, endpoints and a quick start. */
export default function ApiAccess() {
  const { say } = useJade();
  const [st, setSt] = useState<Status | null>(null);
  const [issued, setIssued] = useState<Issued | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState<"" | "regen" | "revoke">("");
  const [sample, setSample] = useState<Sample>("curl");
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
  const keyTierBehind = cur && cur.tier !== tier;
  const state = !st ? null : !st.enabled ? <Badge>Not available</Badge> : cur ? <Badge tone="ok" dot>Active</Badge> : <Badge tone="outline">No key</Badge>;
  const LIM: [string, (l: Limits) => number][] = [
    ["Requests per minute", (l) => l.requests_per_minute], ["Scans per hour", (l) => l.scans_per_hour], ["Chats per hour", (l) => l.chats_per_hour],
  ];
  const ex = SAMPLES[sample];

  return (
    <div className="page dk api2">
      <PageTitle title="API access" sub={["Use Jade from your own code. One personal key per beta user, for scans and questions from your servers and scripts."]}
        actions={<a className="btn" href={GUIDE} download><I.file />Integration guide (PDF)</a>} />

      <div className="api-top">
        <Card icon={<I.key />} title="Your API key" sub={TIER_LABEL[tier]} right={state} className="api-key">
          <div className="api-key-b">
            {!st && <p className="dk-prose" aria-busy="true">Loading your key details.</p>}
            {st && !st.enabled && <p className="dk-prose">Self-serve keys are not switched on for this deployment yet.</p>}
            {issued && (
              <div className="api-reveal" role="status">
                <p><b>Copy your key now.</b> Jade does not store it and cannot show it again. If you lose it, regenerate it.</p>
                <Line text={issued.key} label="Copy API key" />
                <Line text={`export JADE_API_KEY="${issued.key}"`} label="Copy as shell export" />
                {issued.replaced && <p className="muted">Your previous key ({issued.replaced}) has been revoked.</p>}
              </div>
            )}
            {st && (
              <dl className="dk-kv">
                {st.enabled && cur ? <>
                  <div><dt>Key id</dt><dd><code>{cur.id}</code></dd></div>
                  <div><dt>Starts with</dt><dd><code>{cur.prefix}1.</code></dd></div>
                  <div><dt>Tier</dt><dd>{TIER_LABEL[cur.tier]}</dd></div>
                  <div><dt>Created</dt><dd>{fmt(cur.created_at)}</dd></div>
                  <div><dt>Expires</dt><dd>{fmt(cur.expires_at)}</dd></div>
                </> : <>
                  <div><dt>Tier</dt><dd>{TIER_LABEL[tier]}</dd></div>
                  <div><dt>Key life</dt><dd>{st.key_days} days</dd></div>
                  <div><dt>Keys per user</dt><dd>One at a time</dd></div>
                </>}
              </dl>
            )}
            {st?.enabled && !cur && !issued && (
              <p className="dk-prose muted">{st.current?.status === "expired" ? "Your last key has expired. " : ""}You have no active key in this browser. A new key is valid for {st.key_days} days.</p>
            )}
            {keyTierBehind && <p className="dk-prose muted">This browser now has {TIER_LABEL[tier]}. Regenerate your key to move it to the {TIER_LABEL[tier]} limits.</p>}
            {st?.enabled && (
              <div className="api-acts">
                {!cur && <button className="btn dark" disabled={busy} onClick={create}><I.key />{busy ? "Creating" : "Create API key"}</button>}
                {cur && confirm === "" && <>
                  <button className="btn dark" disabled={busy} onClick={() => setConfirm("regen")}><I.refresh />Regenerate key</button>
                  <button className="btn" disabled={busy} onClick={() => setConfirm("revoke")}>Revoke key</button>
                </>}
                {confirm === "regen" && <>
                  <span>The current key stops working straight away.</span>
                  <button className="btn dark" disabled={busy} onClick={create}>{busy ? "Working" : "Yes, regenerate"}</button>
                  <button className="btn" onClick={() => setConfirm("")}>Cancel</button>
                </>}
                {confirm === "revoke" && <>
                  <span>Calls with this key will be refused.</span>
                  <button className="btn dark" disabled={busy} onClick={revoke}>{busy ? "Working" : "Yes, revoke"}</button>
                  <button className="btn" onClick={() => setConfirm("")}>Cancel</button>
                </>}
              </div>
            )}
            <div className="api-base">
              <span>Base URL</span>
              <Line text={BASE} label="Copy base URL" />
            </div>
          </div>
          <div className="dk-cfoot"><I.shield />Keep the key on your server. Never place it in browser code, a mobile app or a public repository. Only the key id is remembered in this browser.</div>
        </Card>

        <Card icon={<I.gauge />} title="Limits per key" sub="Your current tier is highlighted" flush className="api-lim">
          {st ? (
            <table className="dk-tbl api-limt">
              <thead><tr><th>Limit</th><th className={`r ${tier === "free" ? "hl" : ""}`}>Free beta</th><th className={`r ${tier === "pro" ? "hl" : ""}`}>Jade Pro</th></tr></thead>
              <tbody>
                {LIM.map(([k, f]) => (
                  <tr key={k}><td>{k}</td><td className={`r num ${tier === "free" ? "hl" : ""}`}>{f(st.limits.free)}</td><td className={`r num ${tier === "pro" ? "hl" : ""}`}>{f(st.limits.pro)}</td></tr>
                ))}
                <tr><td>Key life in days</td><td className={`r num ${tier === "free" ? "hl" : ""}`}>{st.key_days}</td><td className={`r num ${tier === "pro" ? "hl" : ""}`}>{st.key_days}</td></tr>
              </tbody>
            </table>
          ) : <div className="dk-empty">Loading the limits.</div>}
          <div className="dk-cfoot"><span>Request body up to 3 MB, 25 files or one zip per scan, chat context 12,288 tokens. When the Jade model is busy or offline, a scan returns HTTP 503 with the rule-based result in <code>fallback</code>.</span></div>
        </Card>
      </div>

      <Card icon={<I.plug />} title="Endpoints" sub="Relative to the base URL. Every call except health needs your key." flush className="api-ep"
        right={<a className="dk-link strong hide-sm" href={GUIDE} download>Integration guide (PDF)<I.download /></a>}>
        <div className="dk-tblwrap">
          <table className="dk-tbl">
            <thead><tr><th>Method</th><th>Path</th><th className="hide-sm">Returns</th><th className="r">Key</th></tr></thead>
            <tbody>
              {ENDPOINTS.map(([m, path, what, key]) => (
                <tr key={path}>
                  <td><span className={`api-m ${m === "GET" ? "get" : "post"}`}>{m}</span></td>
                  <td><code className="api-path">{path}</code></td>
                  <td className="hide-sm">{what}</td>
                  <td className="r">{key ? <Badge tone="outline" icon={<I.key />}>Required</Badge> : <Badge>Not needed</Badge>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      <Card icon={<I.code />} title="Quick start" sub="Copy a request, set JADE_API_KEY and run it" className="api-qs"
        right={<Tabs label="Example" value={sample} onChange={(k) => setSample(k as Sample)} items={(Object.keys(SAMPLES) as Sample[]).map((k) => [k, SAMPLES[k].label])} />}>
        <div className="api-code">
          <div className="api-code-h"><span>{ex.label}</span><Copy text={ex.text} label={`Copy ${ex.label}`} dark /></div>
          <pre><code>{ex.text}</code></pre>
        </div>
        <div className="dk-cfoot api-qs-f">
          <span>Errors share one JSON shape with a <code>code</code>, a message and a request id. <code>401 revoked_api_key</code> or <code>expired_api_key</code>: create a new key here. <code>429 rate_limited</code>: wait for the seconds in <code>Retry-After</code>. Allow at least 120 seconds per scan request. Jade gives readiness assessment and guidance only.</span>
          <Link to="/local" className="dk-link strong">Run Jade locally<I.arrow /></Link>
        </div>
      </Card>
    </div>
  );
}
