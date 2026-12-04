import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Sys } from "../api";
import { Seal } from "../components/brand";
import { heat, Sev } from "../components/ui";
import { useJade } from "../store";

const EXPOSURE = [[25, "Internal"], [60, "Partner-facing"], [100, "Internet-facing"]] as const;

export default function Risk() {
  const { bundle, derived, deriving, setSystem, setYears } = useJade();
  const [years, setY] = useState(String(bundle!.years_to_crqc || 10));
  if (!derived) return <div className="page"><div className="empty">Working out the risk</div></div>;
  const data = derived.risk;
  const r = data.readiness;
  const cols = "minmax(170px,1.6fr) repeat(4, minmax(92px,1fr)) minmax(80px,.8fr) 96px";
  return (
    <div className="page">
      <div className="page-head">
        <div className="lead">
          <span className="eyebrow">Risk</span>
          <h1>{bundle!.project.name}</h1>
          <p className="sub">Harvest-now-decrypt-later exposure, data lifetime, internet exposure and effort to change, per system.</p>
        </div>
        {deriving && <span className="chip amber"><span className="dot" />Updating</span>}
      </div>

      <div className="bento" style={{ marginBottom: 18 }}>
        <div className="card c4 cream tex-seigaiha">
          <div className="grade-card">
            <Seal grade={r.grade} size={96} />
            <div className="stat"><span className="v">{r.score}<sup>/100</sup></span><span className="k">Readiness score</span></div>
          </div>
          <p className="xs muted" style={{ marginTop: 14 }}>Readiness assessment and guidance only. The score falls with each open finding, weighted by severity; post-quantum assets add credit.</p>
        </div>
        <div className="card c8">
          <div className="ttl"><h3>Mosca's inequality</h3>
            <span className="row" style={{ gap: 6 }}><span className="chip blush">{data.systems.filter((s) => s.mosca_at_risk).length} systems at risk</span><span className="chip qv">{r.quantum_vulnerable} quantum-vulnerable</span></span>
          </div>
          <p className="small">A system is at risk now if the years its data must stay secret, plus the years needed to migrate, exceed the years until a cryptographically relevant quantum computer exists. Edit data lifetime and exposure per system below; the scores update straight away.</p>
          <div className="row" style={{ marginTop: 14 }}>
            <label className="small" style={{ fontWeight: 700, color: "var(--carbon)" }} htmlFor="crqc">Years to a cryptographically relevant quantum computer</label>
            <input id="crqc" type="number" min={1} max={40} value={years} style={{ width: 84 }} className="mono"
              onChange={(e) => setY(e.target.value)} onBlur={() => { const n = Number(years); if (n >= 1 && n <= 40 && n !== bundle!.years_to_crqc) setYears(n); }} />
          </div>
        </div>
      </div>

      <h2 style={{ margin: "6px 0 12px" }}>Heat map by system</h2>
      <div className="card" style={{ marginBottom: 22, overflowX: "auto" }}>
        <div className="heat" style={{ gridTemplateColumns: cols }}>
          <div className="h">System</div><div className="h">HNDL</div><div className="h">Data lifetime</div><div className="h">Exposure</div><div className="h">Effort</div>
          <div className="h">Overall</div><div className="h">Mosca</div>
          {data.systems.map((s) => <Row key={s.name} s={s} onSave={setSystem} />)}
        </div>
        <div className="row xs muted" style={{ marginTop: 14, gap: 6 }}>
          <span>Lower</span>{[10, 35, 50, 65, 80, 95].map((v) => <span key={v} style={{ width: 26, height: 10, borderRadius: 3, background: heat(v) }} />)}<span>Higher risk</span>
        </div>
      </div>

      <h2 style={{ margin: "6px 0 12px" }}>Ranked findings</h2>
      <div className="tablewrap">
        <table className="t">
          <thead><tr><th className="r">#</th><th className="r">Score</th><th>Finding</th><th className="hide-sm">System</th><th className="hide-sm">Algorithm</th><th className="r hide-sm">HNDL</th><th>Severity</th></tr></thead>
          <tbody>
            {data.ranked.slice(0, 40).map((x, i) => (
              <tr key={x.id}>
                <td className="r num muted">{i + 1}</td>
                <td className="r"><span className="num" style={{ background: heat(x.score), padding: "2px 8px", borderRadius: 8, color: "var(--carbon)" }}>{x.score}</span></td>
                <td><Link to={`/findings/${x.id}`} className="t1" style={{ textDecoration: "none" }}>{x.title}</Link><div className="t2">{x.file}:{x.line}</div></td>
                <td className="mono xs hide-sm">{x.system}</td>
                <td className="small hide-sm">{x.algorithm}</td>
                <td className="r num hide-sm">{x.hndl_risk}</td>
                <td><Sev s={x.severity} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function Row({ s, onSave }: { s: Sys; onSave: (name: string, patch: Record<string, number>) => void }) {
  const [life, setLife] = useState(String(s.lifetime_years));
  useEffect(() => setLife(String(s.lifetime_years)), [s.lifetime_years]);
  const exp = EXPOSURE.reduce((best, e) => (Math.abs(e[0] - s.exposure) < Math.abs(best[0] - s.exposure) ? e : best), EXPOSURE[0]);
  return (
    <>
      <div className="name" title={`${s.open_findings} open findings`}>{s.name}{s.edited && <span className="chip neutral" style={{ padding: "0 6px", fontSize: 10 }}>edited</span>}</div>
      <div className="cell" style={{ background: heat(s.hndl) }}>{s.hndl}</div>
      <div className="cell" style={{ background: heat(s.lifetime_score) }}>
        <input className="mono" type="number" min={0} max={100} step={1} value={life} aria-label={`Data lifetime in years for ${s.name}`}
          onChange={(e) => setLife(e.target.value)} onBlur={() => Number(life) !== s.lifetime_years && onSave(s.name, { data_lifetime_years: Number(life) })} />
      </div>
      <div className="cell" style={{ background: heat(s.exposure) }}>
        <select value={exp[0]} aria-label={`Exposure for ${s.name}`} onChange={(e) => onSave(s.name, { internet_exposure: Number(e.target.value) })}>
          {EXPOSURE.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
      </div>
      <div className="cell" style={{ background: heat(s.effort) }}>{s.effort}<span className="xs muted" style={{ fontWeight: 400 }}>{s.migration_years} years</span></div>
      <div className="cell" style={{ background: heat(s.overall), fontWeight: 600 }}>{s.overall}</div>
      <div className="cell" style={{ background: s.mosca_at_risk ? "#FBE7E4" : "#E6F0E5", color: s.mosca_at_risk ? "#B5402F" : "#2C6C44", fontFamily: "var(--sans)", fontSize: 12, fontWeight: 700 }}>
        {s.mosca_at_risk ? "At risk" : "Clear"}
      </div>
    </>
  );
}
