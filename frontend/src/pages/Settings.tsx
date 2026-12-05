import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { useJade } from "../store";

export default function Settings() {
  const { info, setLocked, forget, say, refreshInfo } = useJade();
  const [test, setTest] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  return (
    <div className="page">
      <div className="page-head">
        <div className="lead">
          <span className="eyebrow">Access and model</span>
          <h1>Settings</h1>
          <p className="sub">Beta console. Jade v1 does the model analysis beside the rule checks, which stay the ground truth for every grade.</p>
        </div>
      </div>
      <div className="bento">
        <div className="card c7 tex-asanoha">
          <div className="ttl"><h3>Jade model</h3><span className={`chip ${info?.jade?.online ? "ok" : "amber"}`}><span className="dot" />{info?.jade?.online ? "Online" : "Offline"}</span></div>
          <dl className="kv">
            <dt>Model</dt><dd className="mono">Jade v1 (Fahrenheit Research)</dd>
            <dt>Connection</dt><dd>Private gateway, called from the server only. Nothing about it is sent to the browser.</dd>
            <dt>Decoding</dt><dd className="mono">context 12,288 · up to 8,192 new tokens · greedy</dd>
            <dt>When offline</dt><dd>Scans run with the rule checks only and say so clearly.</dd>
          </dl>
          <div className="row" style={{ marginTop: 16 }}>
            <button className="btn dark" disabled={busy} onClick={async () => { setBusy(true); try { setTest(await api.post("/api/hosted/test-model")); refreshInfo(); } catch (e: any) { say(e.message); } finally { setBusy(false); } }}>{busy ? "Checking" : "Check the model"}</button>
            {test && (test.ok ? <span className="chip ok">{test.detail}</span> : <span className="chip blush" style={{ whiteSpace: "normal" }}>{test.detail}</span>)}
          </div>
        </div>
        <div className="card c5 cream">
          <div className="ttl"><h3>Network guard</h3><span className={`chip ${info?.network.offline_mode ? "ok" : "neutral"}`}>{info?.network.offline_mode ? "On" : "Off"}</span></div>
          <p className="small">Outbound connections from the scanning process are refused unless they go to Jade's private model gateway, a validated scan target on port 443 or a validated repository archive host.</p>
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
          <p className="xs muted" style={{ marginTop: 12 }}>Need programmatic access? <Link to="/api-access">Create your API key</Link>.</p>
          <p className="xs muted" style={{ marginTop: 6 }}>Model: Jade v1 · Console {info?.version} (beta)</p>
        </div>
      </div>
    </div>
  );
}
