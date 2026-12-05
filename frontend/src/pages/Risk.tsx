import { Fragment, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Sys } from "../api";
import { Badge, Card, I, Note, PageTitle, Pager, SevBadge, Stat, Stats, Tabs } from "../components/kit";
import { useJade } from "../store";
import { DeriveWait } from "../components/DeriveWait";
import { Select } from "../components/Select";

const EXPOSURE = [[25, "Internal"], [60, "Partner-facing"], [100, "Internet-facing"]] as const;
const GRADE_BADGE: Record<string, string> = { A: "ok", B: "ok", C: "warn", D: "warn", E: "sev-high", F: "fail" };
const PER = 10;
/** Risk shade for small squares and bars: deeper red as the score rises. */
const shade = (v: number) => (v >= 80 ? "#B23A26" : v >= 65 ? "#C8643B" : v >= 50 ? "#D99A80" : v >= 35 ? "#E6C2B3" : "#D9D7D2");

type SortKey = "name" | "open_findings" | "hndl" | "lifetime_years" | "exposure" | "effort" | "overall" | "mosca_at_risk";

export default function Risk() {
  const { bundle, derived, deriving, setSystem, setYears } = useJade();
  const [years, setY] = useState(String(bundle!.years_to_crqc || 10));
  const [tab, setTab] = useState<"systems" | "findings">("systems");
  const [sort, setSort] = useState<[SortKey, 1 | -1]>(["overall", -1]);
  const [all, setAll] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const [fp, setFp] = useState(0);
  useEffect(() => setY(String(bundle!.years_to_crqc || 10)), [bundle!.years_to_crqc]);
  if (!derived) return <DeriveWait loading={<div className="page"><div className="empty">Working out the risk</div></div>} />;
  const data = derived.risk;
  const r = bundle!.site ? { ...data.readiness, grade: bundle!.site.grade, score: bundle!.site.score } : data.readiness;
  const crqc = bundle!.years_to_crqc || 10;
  const sys = data.systems;
  const atRisk = sys.filter((s) => s.mosca_at_risk).length;
  const harvest = sys.filter((s) => s.hndl >= 70).length;
  const top = data.ranked[0];
  const name = bundle!.site?.domain ?? bundle!.repo?.name ?? bundle!.project.name;
  const openN = data.ranked.length;
  const commit = (n: number) => { if (n >= 1 && n <= 40) { setY(String(n)); if (n !== bundle!.years_to_crqc) setYears(n); } else setY(String(crqc)); };
  const sorted = [...sys].sort((a, b) => {
    const [k, d] = sort;
    const va = a[k] as number | string | boolean, vb = b[k] as number | string | boolean;
    const c = typeof va === "string" ? va.localeCompare(vb as string) : Number(va) - Number(vb);
    return c * d || b.overall - a.overall;
  });
  const rows = all ? sorted : sorted.slice(0, PER);
  const fpages = Math.max(1, Math.ceil(openN / PER));
  const fpg = Math.min(fp, fpages - 1);
  const th = (k: SortKey, label: string, cls = "") => (
    <th className={cls} aria-sort={sort[0] === k ? (sort[1] === 1 ? "ascending" : "descending") : "none"}>
      <button type="button" className={`srt ${sort[0] === k ? "on" : ""}`} onClick={() => setSort([k, sort[0] === k ? (-sort[1] as 1 | -1) : k === "name" ? 1 : -1])}>
        {label}<span aria-hidden>{sort[0] === k ? (sort[1] === 1 ? "↑" : "↓") : "↕"}</span>
      </button>
    </th>
  );

  return (
    <div className="page dk risk3">
      <PageTitle grade={r.grade} title="Risk" sub={[name, `${sys.length} ${sys.length === 1 ? "system" : "systems"}`, `${openN} open ${openN === 1 ? "finding" : "findings"}`, deriving ? <Badge tone="warn" dot>Updating</Badge> : null]}
        actions={<Link to="/plan" className="btn"><I.plan />Migration plan</Link>} />

      <Stats>
        <Stat icon={<I.gauge />} label="Readiness" value={r.score} of="/ 100" badge={<Badge tone={GRADE_BADGE[r.grade] || "fail"}>Grade {r.grade}</Badge>}
          note={`${r.quantum_vulnerable} quantum-vulnerable ${r.quantum_vulnerable === 1 ? "finding" : "findings"}`} bar={{ pct: r.score, colour: "#141311" }} />
        <Stat icon={<I.target />} label="Systems at risk" value={atRisk} of={`of ${sys.length}`} note={`With quantum in ${crqc} ${crqc === 1 ? "year" : "years"}`}
          bar={{ pct: sys.length ? (atRisk / sys.length) * 100 : 0, colour: "#B23A26" }} />
        <Stat icon={<I.flag />} label="Highest risk score" value={top ? top.score : 0} of="/ 100" note={top ? top.system : "No open findings"} mono
          bar={{ pct: top ? top.score : 0, colour: "#C8643B" }} />
        <Stat icon={<I.broadcast />} label="Harvest exposure" value={harvest} of={`of ${sys.length}`} note="Systems scoring 70 or more on HNDL"
          bar={{ pct: sys.length ? (harvest / sys.length) * 100 : 0, colour: "#C8643B" }} />
      </Stats>

      <Card icon={<I.timer />} title="Quantum timeline" sub="The assumption every score on this page depends on"
        right={<label className="rk-years"><span>Years to quantum</span><span className="rk-yin">
          <input type="number" min={1} max={40} value={years} aria-label="Years to a cryptographically relevant quantum computer"
            onChange={(e) => setY(e.target.value)} onBlur={() => commit(Number(years))} onKeyDown={(e) => e.key === "Enter" && (e.target as HTMLInputElement).blur()} />
          <em>years</em></span></label>}>
        <div className="rk-tiles">
          <div><b>The assumption</b><p>A quantum computer able to break today's public-key cryptography arrives in this many years. Change it and every score updates.</p></div>
          <div><b>Harvest now, decrypt later</b><p>Attackers can record encrypted traffic today and decrypt it once that computer exists. HNDL scores how exposed a system's traffic is, out of 100.</p></div>
          <div><b>When a system is at risk</b><p>It has open findings, its HNDL score is 50 or more, and its data lifetime plus migration time is longer than the years to quantum.</p></div>
        </div>
      </Card>

      <Card flush className="rk-card" icon={<I.layers />} title="Risk by system" sub="Edit data lifetime and exposure to update the scores. Open a row to see how it is scored."
        right={<Tabs label="Risk view" value={tab} onChange={setTab} items={[["systems", "Systems", sys.length], ["findings", "Findings", openN]]} />}>
        {tab === "systems" ? <>
          <div className="dk-tblwrap">
            <table className="dk-tbl rk-tbl">
              <thead><tr>
                {th("name", "System")}{th("open_findings", "Findings", "r hide-sm")}{th("hndl", "HNDL")}{th("lifetime_years", "Data lifetime")}{th("exposure", "Exposure")}
                {th("effort", "Effort", "hide-sm")}{th("overall", "Overall risk")}{th("mosca_at_risk", "Status")}<th className="chev" aria-label="Details" />
              </tr></thead>
              <tbody>
                {rows.map((s) => <SysRow key={s.name} s={s} crqc={crqc} open={open === s.name} onToggle={() => setOpen(open === s.name ? null : s.name)} onSave={setSystem} />)}
              </tbody>
            </table>
          </div>
          <div className="rk-foot">
            <span className="rk-legend">Lower{[30, 45, 60, 75, 90].map((v) => <i key={v} style={{ background: shade(v) }} />)}Higher</span>
            {sys.length > PER && <button type="button" className="dk-link" onClick={() => setAll(!all)}>{all ? "Show the top 10" : `Show all ${sys.length} systems`}<span className={`rot ${all ? "up" : ""}`}><I.chev /></span></button>}
          </div>
        </> : <>
          {openN ? (
            <div className="dk-tblwrap">
              <table className="dk-tbl">
                <thead><tr><th className="r">#</th><th className="r">Score</th><th>Finding</th><th className="hide-sm">System</th><th className="hide-sm">Algorithm</th><th className="hide-sm">HNDL</th><th>Severity</th></tr></thead>
                <tbody>
                  {data.ranked.slice(fpg * PER, fpg * PER + PER).map((x, i) => (
                    <tr key={x.id}>
                      <td className="r muted num">{fpg * PER + i + 1}</td>
                      <td className="r"><span className="rk-sq" style={{ background: shade(x.score) }} />{" "}<b className="num">{x.score}</b></td>
                      <td><Link to={`/findings/${x.id}`} className="t1 rk-fl">{x.title}</Link><span className="t2">{x.file}:{x.line}</span></td>
                      <td className="hide-sm mono">{x.system}</td>
                      <td className="hide-sm">{x.algorithm}</td>
                      <td className="hide-sm num">{x.hndl_risk}</td>
                      <td><SevBadge s={x.severity} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : <div className="dk-empty"><b>No open findings</b>Nothing to rank.</div>}
          <Pager page={fpg} pages={fpages} total={openN} per={PER} noun={`open ${openN === 1 ? "finding" : "findings"}, highest risk first`} onPage={setFp} />
        </>}
      </Card>
      <Note>Jade gives readiness assessment and guidance only. Scores update as you edit data lifetime and exposure.</Note>
    </div>
  );
}

function SysRow({ s, crqc, open, onToggle, onSave }: { s: Sys; crqc: number; open: boolean; onToggle: () => void; onSave: (name: string, patch: Record<string, number>) => void }) {
  const [life, setLife] = useState(String(s.lifetime_years));
  useEffect(() => setLife(String(s.lifetime_years)), [s.lifetime_years]);
  const exp = EXPOSURE.reduce((best, e) => (Math.abs(e[0] - s.exposure) < Math.abs(best[0] - s.exposure) ? e : best), EXPOSURE[0]);
  const total = +(s.lifetime_years + s.migration_years).toFixed(1);
  const scale = Math.max(crqc, total) * 1.15;
  const stop = (e: React.SyntheticEvent) => e.stopPropagation();
  return (
    <Fragment>
      <tr className={`click ${open ? "open" : ""}`} onClick={onToggle} aria-expanded={open}>
        <td><span className="mono rk-name">{s.name}</span>{s.edited && <Badge>edited</Badge>}</td>
        <td className="r hide-sm num">{s.open_findings}</td>
        <td><span className="rk-v"><i style={{ background: shade(s.hndl) }} /><b className="num">{s.hndl}</b></span></td>
        <td onClick={stop}><span className="rk-life">
          <input type="number" min={0} max={100} step={1} value={life} aria-label={`Data lifetime in years for ${s.name}`}
            onChange={(e) => setLife(e.target.value)} onBlur={() => Number(life) !== s.lifetime_years && onSave(s.name, { data_lifetime_years: Number(life) })}
            onKeyDown={(e) => e.key === "Enter" && (e.target as HTMLInputElement).blur()} /><em>yrs</em></span></td>
        <td onClick={stop}><Select value={String(exp[0])} ariaLabel={`Exposure for ${s.name}`} onChange={(v) => onSave(s.name, { internet_exposure: Number(v) })}
          options={EXPOSURE.map(([v, l]) => ({ value: String(v), label: l }))} className="rk-exp" /></td>
        <td className="hide-sm"><span className="rk-v"><i style={{ background: shade(s.effort) }} /><b className="num">{s.effort}</b></span><span className="t3">{s.migration_years} yrs</span></td>
        <td><span className="rk-ov"><span><i style={{ width: `${s.overall}%`, background: shade(s.overall) }} /></span><b className="num">{s.overall}</b></span></td>
        <td>{s.mosca_at_risk ? <Badge tone="fail" dot>At risk</Badge> : <Badge tone="ok" dot>Clear</Badge>}</td>
        <td className="chev"><span className={`rot ${open ? "up" : ""}`}><I.chev /></span></td>
      </tr>
      {open && (
        <tr className="sub"><td colSpan={9}>
          <div className="rk-how">
            <div className="rk-mb" role="img" aria-label={`${s.lifetime_years} years secret plus ${s.migration_years} years to migrate is ${total} years, against quantum in ${crqc} years`}>
              <i className="lf" style={{ width: `${(s.lifetime_years / scale) * 100}%` }} />
              <i className="mg" style={{ left: `${(s.lifetime_years / scale) * 100}%`, width: `${(s.migration_years / scale) * 100}%` }} />
              <span className="q" style={{ left: `${(crqc / scale) * 100}%` }}><em>Quantum in {crqc} {crqc === 1 ? "year" : "years"}</em></span>
            </div>
            <p><b>{+s.lifetime_years.toFixed(1)} years</b> the data must stay secret, plus <b>{+s.migration_years.toFixed(1)} years</b> to migrate, is <b>{total} years</b>.{" "}
              {s.mosca_at_risk ? `That is longer than the ${crqc} years to quantum, with HNDL at ${s.hndl}, so this system is at risk.` : total > crqc ? (s.hndl < 50 ? `That is longer than the ${crqc} years to quantum, but HNDL is ${s.hndl}, under 50, so it is not counted as at risk.` : `That is longer than the ${crqc} years to quantum, but the system has no open findings, so it is not counted as at risk.`) : `That fits inside the ${crqc} years to quantum.`}</p>
            <p className="muted">Overall {s.overall} combines HNDL {s.hndl}, data lifetime {s.lifetime_score}, exposure {s.exposure} and effort {s.effort}. {s.open_findings} open {s.open_findings === 1 ? "finding" : "findings"}, {s.quantum_vulnerable} quantum-vulnerable.</p>
          </div>
        </td></tr>
      )}
    </Fragment>
  );
}
