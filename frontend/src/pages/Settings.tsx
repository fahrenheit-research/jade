import { ReactNode, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { Badge, Card, I, PageTitle } from "../components/kit";
import { useJade } from "../store";

/** One settings row: a label with a short explanation on the left, the value or control on the right. */
function Row({ k, note, children }: { k: string; note: string; children: ReactNode }) {
  return <div><dt><b>{k}</b><small>{note}</small></dt><dd>{children}</dd></div>;
}

export default function Settings() {
  const { info, setLocked, forget, say, refreshInfo } = useJade();
  const [test, setTest] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const online = !!info?.jade?.online;
  const guard = !!info?.network.offline_mode;
  const check = async () => {
    setBusy(true);
    try { setTest(await api.post("/api/hosted/test-model")); refreshInfo(); } catch (e: any) { say(e.message); } finally { setBusy(false); }
  };

  return (
    <div className="page dk set2">
      <PageTitle title="Settings" sub={["Access and model. Jade v1 works beside the rule checks, which stay the ground truth for every grade."]} />

      <div className="set-grid">
        <Card icon={<I.chip />} title="Jade model" sub="The model that reviews findings beside the rules" className="set-card"
          right={online ? <Badge tone="ok" dot>Online</Badge> : <Badge tone="warn" dot>Offline</Badge>}>
          <dl className="dk-kv lg">
            <Row k="Model" note="Fahrenheit Research">Jade v1</Row>
            <Row k="Connection" note="Calls never come from the browser">Private gateway, server side only</Row>
            <Row k="Decoding" note="Context, new tokens and sampling"><code>12,288 context · 8,192 new · greedy</code></Row>
            <Row k="When offline" note="Grades still come from the rule engine">Rule checks only, clearly marked</Row>
          </dl>
          {test && <div className={`set-test ${test.ok ? "ok" : "bad"}`} role="status">{test.ok ? <I.check /> : <I.alert />}<span>{test.detail}</span></div>}
          <div className="dk-cfoot set-foot">
            <span>Sends one short test request to the gateway</span>
            <button className="btn" disabled={busy} onClick={check}><I.broadcast />{busy ? "Checking" : "Check the model"}</button>
          </div>
        </Card>

        <Card icon={<I.shield />} title="Network guard" sub="Outbound traffic this server allows" className="set-card"
          right={guard ? <Badge tone="ok" dot>On</Badge> : <Badge>Off</Badge>}>
          <dl className="dk-kv lg">
            <Row k="Allowed out" note="Every other destination is refused">Model gateway, validated targets on 443, repository hosts</Row>
            <Row k="Blocked attempts" note="Outbound calls the guard refused"><span className="num">{info?.network.blocked_attempts ?? 0}</span></Row>
            <Row k="Model calls" note="Requests sent to the model gateway"><span className="num">{info?.network.model_requests ?? 0}</span></Row>
          </dl>
          <div className="dk-cfoot set-foot"><span>Counts are for this server instance.</span></div>
        </Card>

        <Card icon={<I.gaugeL />} title="Limits" sub="Applied to every scan on this deployment" className="set-card">
          <dl className="dk-kv lg">
            <Row k="Upload" note="Trimmed to under 4.3 MB in the browser">.zip up to {info?.limits.upload_mb ?? "–"} MB</Row>
            <Row k="Scans" note="Per hour, per address">{info?.limits.scans_per_hour ?? "–"} per hour</Row>
            <Row k="Time per scan" note="Model review budget">{Math.round((info?.limits.time_budget_s ?? 285) / 60)} minutes</Row>
          </dl>
          <div className="dk-cfoot set-foot"><span>Findings the model has not reached in time keep the rule engine's assessment.</span></div>
        </Card>

        <Card icon={<I.server />} title="This browser" sub="What the console keeps on this device" className="set-card">
          <dl className="dk-kv lg">
            <Row k="Stored scans" note="Kept in this browser only, never on the server">Up to 30</Row>
            <Row k="API key" note="Create, regenerate or revoke"><Link to="/api-access" className="dk-link">Manage API access<I.arrow /></Link></Row>
            <Row k="Console" note="Version of this beta"><code>{info?.version ?? "–"} beta</code></Row>
            <Row k="Lock the console" note="Signs this browser out until the PIN is entered again">
              <button className="btn" onClick={async () => { await api.post("/api/auth/logout"); setLocked(true); }}><I.lock />Lock</button>
            </Row>
          </dl>
        </Card>
      </div>

      <Card icon={<I.warn />} title="Danger zone" sub="This action takes effect at once" className="set-danger">
        <div className="set-dz">
          <div><b>Remove stored scans</b><p>Deletes every scan saved in this browser. Scans cannot be recovered afterwards.</p></div>
          <button className="btn danger" onClick={async () => { await forget(); say("Stored scans removed from this browser"); }}>Remove stored scans</button>
        </div>
      </Card>
    </div>
  );
}
