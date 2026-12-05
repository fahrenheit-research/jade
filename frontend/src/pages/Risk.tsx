import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Sys } from "../api";
import { Seal } from "../components/brand";
import { heat, Sev } from "../components/ui";
import { useJade } from "../store";
import { DeriveWait } from "../components/DeriveWait";
import { Select } from "../components/Select";

const PER_PAGE = 10;

// first, last and the pages around the current one; -1 marks a gap
function pageList(cur: number, n: number): number[] {
  if (n <= 7) return Array.from({ length: n }, (_, i) => i);
  const keep = new Set([0, n - 1, cur - 1, cur, cur + 1].filter((x) => x >= 0 && x < n));
  if (cur <= 2) [1, 2, 3].forEach((x) => keep.add(x));
  if (cur >= n - 3) [n - 4, n - 3, n - 2].forEach((x) => keep.add(x));
  const out: number[] = [];
  [...keep].sort((a, b) => a - b).forEach((x, i, a) => { if (i && x - a[i - 1] > 1) out.push(-1); out.push(x); });
  return out;
}

const EXPOSURE = [[25, "Internal"], [60, "Partner-facing"], [100, "Internet-facing"]] as const;

export default function Risk() {
  const { bundle, derived, deriving, setSystem, setYears } = useJade();
  const [years, setY] = useState(String(bundle!.years_to_crqc || 10));
  const [rp, setRp] = useState(0);
  useEffect(() => setY(String(bundle!.years_to_crqc || 10)), [bundle!.years_to_crqc]);
  if (!derived) return <DeriveWait loading={<div className="page fr"><div className="empty">Working out the risk</div></div>} />;
  const data = derived.risk;
  const r = data.readiness;
  const total = data.ranked.length;
  const pages = Math.max(1, Math.ceil(total / PER_PAGE));
  const pg = Math.min(rp, pages - 1);
  const shown = data.ranked.slice(pg * PER_PAGE, pg * PER_PAGE + PER_PAGE);
  const cols = "minmax(170px,1.6fr) repeat(4, minmax(92px,1fr)) minmax(80px,.8fr) 96px";
  const crqc = bundle!.years_to_crqc || 10;
  const atRisk = data.systems.filter((s) => s.mosca_at_risk).length;
  const longest = Math.max(crqc, ...data.systems.map((s) => s.lifetime_years + s.migration_years));
  const scale = Math.max(20, Math.ceil((longest * 1.15) / 5) * 5);
  const step = scale <= 20 ? 5 : scale <= 50 ? 10 : 20;
  const ticks = Array.from({ length: Math.floor(scale / step) + 1 }, (_, i) => i * step);
  // the sum label sits after the bar, or after the dashed line when the bar stops short of it, so the two never collide
  const crqcPct = (crqc / scale) * 100;
  const labelAt = (end: number) => {
    const at = end < crqcPct ? crqcPct : end;
    return at > 70 && end > crqcPct ? { right: `calc(${100 - Math.min(end, 100)}% + 10px)` } : { left: `calc(${at}% + 10px)` };
  };
  const commit = (n: number) => { if (n >= 1 && n <= 40) { setY(String(n)); if (n !== bundle!.years_to_crqc) setYears(n); } else setY(String(crqc)); };
  return (
    <div className="page fr risk2">
      <div className="rk-head">
        <div>
          <h1>Risk</h1>
          <p>Harvest-now-decrypt-later exposure, data lifetime, internet exposure and effort to change, per system.</p>
          {deriving && <span className="chip amber" style={{ marginTop: 12 }}><span className="dot" />Updating</span>}
        </div>
        <div className="rk-score">
          <Seal grade={r.grade} size={64} />
          <div>
            <b>{r.score}<sup>/100</sup></b><span>Readiness score</span>
            <p>Readiness assessment and guidance only. The score falls with each open finding, weighted by severity; post-quantum assets add credit.</p>
          </div>
        </div>
      </div>

      <section className="rk-mosca">
        <div className="rk-ml">
          <h2>Mosca's inequality</h2>
          <span className="row" style={{ gap: 6, flexWrap: "wrap" }}><span className={`chip ${atRisk ? "qv" : "ok"}`}>{atRisk} {atRisk === 1 ? "system" : "systems"} at risk</span><span className="chip qv">{r.quantum_vulnerable} quantum-vulnerable</span></span>
          <p>A system is at risk now if the years its data must stay secret, plus the years needed to migrate, exceed the years until a cryptographically relevant quantum computer exists. Edit data lifetime and exposure per system below; the scores update straight away.</p>
          <div className="rk-yrs">
            <label htmlFor="crqc">Years to a cryptographically relevant quantum computer</label>
            <span className="rk-step">
              <button type="button" aria-label="One year fewer" disabled={crqc <= 1} onClick={() => commit(crqc - 1)}>−</button>
              <input id="crqc" type="number" min={1} max={40} value={years} className="mono"
                onChange={(e) => setY(e.target.value)} onBlur={() => commit(Number(years))} onKeyDown={(e) => e.key === "Enter" && (e.target as HTMLInputElement).blur()} />
              <button type="button" aria-label="One year more" disabled={crqc >= 40} onClick={() => commit(crqc + 1)}>+</button>
            </span>
          </div>
        </div>
        <div className="rk-tl-wrap">
          <div className="rk-tl" style={{ ["--crqc" as any]: crqc / scale }}>
            <div /><div className="rk-ax">{ticks.map((y) => <span key={y} style={{ left: `${(y / scale) * 100}%` }}>{y}</span>)}</div><div />
            {data.systems.map((s) => {
              const a = (Math.max(0, s.lifetime_years) / scale) * 100, b = (Math.max(0, s.migration_years) / scale) * 100;
              const total = +(s.lifetime_years + s.migration_years).toFixed(1);
              return (
                <div className="rk-row" key={s.name}>
                  <div className="rk-n">{s.name}</div>
                  <div className="rk-bar" role="img" aria-label={`${s.name}: ${s.lifetime_years} years secret plus ${s.migration_years} years to migrate is ${total} years`}>
                    <i className="lf" style={{ width: `${Math.min(a, 100)}%` }} />
                    <i className="mg" style={{ left: `${Math.min(a, 100)}%`, width: `${Math.min(b, 100 - Math.min(a, 100))}%` }} />
                    <span className="tt" style={labelAt(a + b)}>{+s.lifetime_years.toFixed(1)} + {+s.migration_years.toFixed(1)} = {total} years</span>
                  </div>
                  <div>{s.mosca_at_risk ? <span className="chip qv">At risk</span> : <span className="chip ok">Clear</span>}</div>
                </div>
              );
            })}
            <div className="rk-crq"><span>Quantum computer in {crqc} {crqc === 1 ? "year" : "years"}</span></div>
          </div>
          <div className="rk-key"><span><i className="lf" />Data must stay secret</span><span><i className="mg" />Years to migrate</span><span><i className="dash" />Years to a cryptographically relevant quantum computer</span></div>
        </div>
      </section>

      <h2 className="rk-h2">Heat map by system</h2>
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

      <h2 className="rk-h2">Ranked findings</h2>
      <div className="tablewrap">
        <table className="t">
          <thead><tr><th className="r">#</th><th className="r">Score</th><th>Finding</th><th className="hide-sm">System</th><th className="hide-sm">Algorithm</th><th className="hide-sm">HNDL</th><th>Severity</th></tr></thead>
          <tbody>
            {shown.map((x, i) => (
              <tr key={x.id}>
                <td className="r num muted">{pg * PER_PAGE + i + 1}</td>
                <td className="r"><span className="rk-sc" style={{ background: heat(x.score) }}>{x.score}</span></td>
                <td><Link to={`/findings/${x.id}`} className="t1" style={{ textDecoration: "none" }}>{x.title}</Link><div className="t2">{x.file}:{x.line}</div></td>
                <td className="mono xs hide-sm">{x.system}</td>
                <td className="small hide-sm">{x.algorithm}</td>
                <td className="hide-sm"><span className="rk-hb">{x.hndl_risk}<i style={{ ["--w" as any]: `${Math.min(100, Math.max(0, x.hndl_risk))}%` }} /></span></td>
                <td><Sev s={x.severity} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {total > 0 && (
        <div className="rk-pager">
          <span>Showing {pg * PER_PAGE + 1}–{Math.min(total, (pg + 1) * PER_PAGE)} of {total} open {total === 1 ? "finding" : "findings"}, highest risk first</span>
          {pages > 1 && (
            <nav className="pg" aria-label="Ranked findings pages">
              <button aria-label="Previous page" disabled={pg === 0} onClick={() => setRp(pg - 1)}>‹</button>
              {pageList(pg, pages).map((n, i) => n < 0
                ? <span key={`gap${i}`} className="gap">…</span>
                : <button key={n} className={n === pg ? "on" : ""} aria-current={n === pg ? "page" : undefined} onClick={() => setRp(n)}>{n + 1}</button>)}
              <button aria-label="Next page" disabled={pg >= pages - 1} onClick={() => setRp(pg + 1)}>›</button>
            </nav>
          )}
        </div>
      )}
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
        <Select size="sm" value={String(exp[0])} ariaLabel={`Exposure for ${s.name}`} onChange={(v) => onSave(s.name, { internet_exposure: Number(v) })}
          options={EXPOSURE.map(([v, l]) => ({ value: String(v), label: l }))} />
      </div>
      <div className="cell" style={{ background: heat(s.effort) }}>{s.effort}<span className="xs muted" style={{ fontWeight: 400 }}>{s.migration_years} years</span></div>
      <div className="cell" style={{ background: heat(s.overall), fontWeight: 600 }}>{s.overall}</div>
      <div className="cell" style={{ background: s.mosca_at_risk ? "#F7ECE6" : "#EDF3EC", color: s.mosca_at_risk ? "#A3441D" : "#2C6C44", fontFamily: "var(--sans)", fontSize: 12, fontWeight: 700 }}>
        {s.mosca_at_risk ? "At risk" : "Clear"}
      </div>
    </>
  );
}
