import { useState } from "react";
import { api, shortModel } from "../api";
import { useJade } from "../store";

export default function Settings() {
  const { info, setLocked, forget, say, refreshInfo } = useJade();
  const [test, setTest] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const m = info?.model;
  return (
    <div className="page">
      <div className="page-head">
        <div className="lead">
          <span className="eyebrow">Access and model</span>
          <h1>Settings</h1>
          <p className="sub">This test deployment reads its model settings from the server environment. Changing the model is a matter of changing three environment variables.</p>
        </div>
      </div>
      <div className="bento">
        <div className="card c7 tex-asanoha">
          <div className="ttl"><h3>Model endpoint</h3><span className={`chip ${m?.key_configured ? "ok" : "amber"}`}><span className="dot" />{m?.key_configured ? "Connected" : "Not connected"}</span></div>
          <dl className="kv">
            <dt>Host</dt><dd className="mono">{m?.endpoint_host ?? "Unknown"}</dd>
            <dt>Model</dt><dd className="mono" style={{ wordBreak: "break-all" }}>{m?.name ?? "Unknown"}</dd>
            <dt>API key</dt><dd>{m?.key_configured ? "Set on the server (never sent to the browser)" : "Not set. Scans use the rule engine only."}</dd>
            <dt>Concurrency</dt><dd className="mono">{m?.concurrency}</dd>
            <dt>Tokens</dt><dd className="mono">{m?.max_tokens} per finding</dd>
          </dl>
          <div className="row" style={{ marginTop: 16 }}>
            <button className="btn dark" disabled={busy || !m?.key_configured} onClick={async () => { setBusy(true); try { setTest(await api.post("/api/hosted/test-model")); refreshInfo(); } catch (e: any) { say(e.message); } finally { setBusy(false); } }}>{busy ? "Testing" : "Test the connection"}</button>
            {test && (test.ok ? <span className="chip ok">Replied in {test.latency_ms} ms</span> : <span className="chip blush" style={{ whiteSpace: "normal" }}>{test.error}</span>)}
          </div>
          <p className="xs muted" style={{ marginTop: 14 }}>Set <span className="mono">JADE_MODEL_URL</span>, <span className="mono">JADE_MODEL_NAME</span> and <span className="mono">JADE_MODEL_API_KEY</span> (or <span className="mono">FIREWORKS_API_KEY</span>) to point Jade at another OpenAI-compatible endpoint, such as Jade's own model.</p>
        </div>
        <div className="card c5 cream">
          <div className="ttl"><h3>Network guard</h3><span className={`chip ${info?.network.offline_mode ? "ok" : "neutral"}`}>{info?.network.offline_mode ? "On" : "Off"}</span></div>
          <p className="small">Outbound connections from the scanning process are refused unless they go to the model host{m ? <> (<span className="mono">{m.endpoint_host}</span>)</> : null}.</p>
          <dl className="kv" style={{ marginTop: 12 }}>
            <dt>Blocked</dt><dd className="mono">{info?.network.blocked_attempts ?? 0} on this instance</dd>
            <dt>Model calls</dt><dd className="mono">{info?.network.model_requests ?? 0} on this instance</dd>
          </dl>
        </div>
        <div className="card c6">
          <div className="ttl"><h3>Limits</h3></div>
          <dl className="kv">
            <dt>Upload</dt><dd>.zip up to {info?.limits.upload_mb} MB, trimmed in the browser to under 4.3 MB</dd>
            <dt>Scans</dt><dd>{info?.limits.scans_per_hour} per hour per address</dd>
            <dt>Time</dt><dd>{Math.round((info?.limits.time_budget_s ?? 285) / 60)} minutes per scan. Findings the model has not reached by then keep the rule engine's assessment.</dd>
          </dl>
        </div>
        <div className="card c6">
          <div className="ttl"><h3>This browser</h3></div>
          <p className="small">Scan results are stored in this browser only, never on the server. Up to five recent scans are kept.</p>
          <div className="row" style={{ marginTop: 14 }}>
            <button className="btn" onClick={async () => { await forget(); say("Stored scans removed from this browser"); }}>Remove stored scans</button>
            <button className="btn" onClick={async () => { await api.post("/api/auth/logout"); setLocked(true); }}>Lock</button>
          </div>
          <p className="xs muted" style={{ marginTop: 12 }}>Model: {shortModel(m?.name)} · Jade {info?.version}</p>
        </div>
      </div>
    </div>
  );
}
