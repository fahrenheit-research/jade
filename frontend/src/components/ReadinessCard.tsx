import { useState } from "react";
import { Link } from "react-router-dom";
import { saveBlob } from "../api";
import { FACET, Seal, tone } from "./brand";
import { CountUp, Icon } from "./ui";

export const GRADES = ["A", "B", "C", "D", "E", "F"];

export const VERDICT: Record<string, string> = {
  A: "Well prepared for the post-quantum shift, with little left to change.",
  B: "In good shape, with work left to plan.",
  C: "Partly ready. The quick wins are worth doing now.",
  D: "Exposed in places. Start with the quick wins.",
  E: "Largely exposed. Plan the migration as a programme.",
  F: "Broadly exposed. Treat this as a programme, not a ticket.",
};

export interface CardData {
  grade: string;
  score: number;
  kind: string; // Website, Repository, Archive, Sample
  name: string;
  meta: [string, string][]; // label, value
  date: Date;
  basis: string;
  badges?: { label: string; title?: string; tone?: "amber" | "neutral" | "blue" }[];
}

const fmtDate = (d: Date) => d.toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric" });

/** The readiness card: the hero of every result. */
export function ReadinessCard({ data, stamp = true }: { data: CardData; stamp?: boolean }) {
  const t = tone(data.grade);
  const [busy, setBusy] = useState(false);
  const idx = Math.max(0, GRADES.indexOf(data.grade));
  async function download() {
    setBusy(true);
    try {
      const blob = await renderCardPng(data);
      saveBlob(blob, `jade-readiness-${slug(data.name)}.png`);
    } finally { setBusy(false); }
  }
  return (
    <section className="rcard" style={{ ["--g-ink" as any]: t.ink, ["--g-tint" as any]: t.tint, ["--g-accent" as any]: t.accent }} aria-label={`Readiness grade ${data.grade}, score ${data.score} out of 100`}>
      <div className="rc-tex" aria-hidden />
      <div className="rc-body">
        <div className="rc-head">
          <span className="eyebrow plain">Readiness grade</span>
          <span className="rc-kind">{data.kind}</span>
          {data.badges?.map((b) => <span key={b.label} className={`chip ${b.tone || "amber"} rc-badge`} title={b.title}>{b.label}</span>)}
        </div>
        <h1 className="rc-name" title={data.name}>{data.name}</h1>
        <p className="rc-verdict">{VERDICT[data.grade] || VERDICT.F}</p>
        <dl className="rc-meta">
          {data.meta.map(([k, v]) => (
            <div key={k}><dt>{k}</dt><dd title={v}>{v}</dd></div>
          ))}
          <div><dt>Date</dt><dd>{fmtDate(data.date)}</dd></div>
        </dl>
        <div className="rc-actions">
          <button className="btn primary" onClick={download} disabled={busy}><Icon.download />{busy ? "Preparing" : "Download card"}</button>
          <Link to="/reports" className="btn ghost">Reports <Icon.arrow /></Link>
        </div>
      </div>
      <div className="rc-side">
        <Seal grade={data.grade} size={176} stamp={stamp} />
        <div className="rc-sc">
          <div className="rc-score"><b><CountUp value={data.score} /></b><span>/100</span></div>
          <span className="rc-tone">{t.label}</span>
        </div>
      </div>
      <div className="rc-foot">
        <div className="rc-scale" role="img" aria-label={`Grade ${data.grade} on a scale from A to F`}>
          {GRADES.map((g, i) => (
            <span key={g} className={`s ${i === idx ? "on" : ""}`} style={i === idx ? undefined : { color: tone(g).ink }}>
              <i style={{ background: i === idx ? t.ink : tone(g).ink }} />{g}
            </span>
          ))}
        </div>
        <p className="rc-note">{data.basis} Jade gives readiness assessment and guidance only.</p>
      </div>
    </section>
  );
}

/** Skeleton the same size and shape as the card, so nothing jumps when the grade arrives. */
export function ReadinessCardSkeleton() {
  return (
    <section className="rcard skel-host" aria-busy="true">
      <div className="rc-body">
        <div className="skel" style={{ width: 140, height: 14 }} />
        <div className="skel" style={{ width: "70%", height: 40, marginTop: 8 }} />
        <div className="skel" style={{ width: "55%", height: 20 }} />
        <div className="skel" style={{ width: "85%", height: 44, marginTop: 8 }} />
        <div className="skel" style={{ width: 260, height: 44, marginTop: 8 }} />
      </div>
      <div className="rc-side"><div className="skel" style={{ width: 176, height: 176, borderRadius: 18 }} /><div className="skel" style={{ width: 120, height: 36 }} /></div>
      <div className="rc-foot"><div className="skel" style={{ width: "100%", height: 28 }} /></div>
    </section>
  );
}

const slug = (s: string) => s.toLowerCase().replace(/^https?:\/\//, "").replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 48) || "scan";

/* ------------------------------------------------------------------ PNG rendering (canvas, no libraries) */

function roundRect(c: CanvasRenderingContext2D, x: number, y: number, w: number, h: number, r: number) {
  c.beginPath(); c.moveTo(x + r, y); c.arcTo(x + w, y, x + w, y + h, r); c.arcTo(x + w, y + h, x, y + h, r);
  c.arcTo(x, y + h, x, y, r); c.arcTo(x, y, x + w, y, r); c.closePath();
}

function fit(c: CanvasRenderingContext2D, text: string, max: number) {
  if (c.measureText(text).width <= max) return text;
  let s = text;
  while (s.length > 1 && c.measureText(s + "…").width > max) s = s.slice(0, -1);
  return s + "…";
}

function wrap(c: CanvasRenderingContext2D, text: string, max: number, lines = 2) {
  const words = text.split(" "); const out: string[] = []; let cur = "";
  for (const w of words) {
    const t = cur ? `${cur} ${w}` : w;
    if (c.measureText(t).width > max && cur) { out.push(cur); cur = w; } else cur = t;
  }
  if (cur) out.push(cur);
  if (out.length > lines) { out.length = lines; out[lines - 1] = fit(c, out[lines - 1] + " …", max); }
  return out;
}

export async function renderCardPng(d: CardData): Promise<Blob> {
  const t = tone(d.grade);
  await Promise.all(["800 64px Manrope", "700 32px Manrope", "600 24px Manrope", "500 18px Manrope", "500 16px 'IBM Plex Mono'", "600 16px 'IBM Plex Mono'"]
    .map((f) => (document as any).fonts?.load(f).catch(() => null)));
  const W = 1200, H = 675, S = 2;
  const cv = document.createElement("canvas"); cv.width = W * S; cv.height = H * S;
  const c = cv.getContext("2d")!; c.scale(S, S);
  const SANS = "Manrope, system-ui, sans-serif", MONO = "'IBM Plex Mono', monospace";

  // paper ground and the card
  c.fillStyle = "#F3E9DC"; c.fillRect(0, 0, W, H);
  roundRect(c, 24, 24, W - 48, H - 48, 28); c.fillStyle = "#FBF8F3"; c.fill();
  c.save(); roundRect(c, 24, 24, W - 48, H - 48, 28); c.clip();
  // grade wash on the right
  const g = c.createLinearGradient(560, 0, W, 0); g.addColorStop(0, "rgba(251,248,243,0)"); g.addColorStop(1, t.tint);
  c.fillStyle = g; c.fillRect(24, 24, W - 48, H - 48);
  // halftone: dots grow towards the right edge
  c.fillStyle = t.ink;
  for (let y = 36; y < H - 24; y += 14) for (let x = 640; x < W - 24; x += 14) {
    const k = (x - 640) / (W - 664); const r = 0.4 + k * 1.6;
    c.globalAlpha = 0.07 + k * 0.08; c.beginPath(); c.arc(x + ((y / 14) % 2 ? 7 : 0), y, r, 0, Math.PI * 2); c.fill();
  }
  // seigaiha band along the bottom right
  c.globalAlpha = 0.14; c.strokeStyle = t.ink; c.lineWidth = 1.2;
  for (let row = 0; row < 3; row++) for (let x = 620; x < W + 40; x += 56) {
    const cx = x + (row % 2 ? 28 : 0), cy = H - 24 - row * 14 + 14;
    for (const r of [26, 20, 14, 8]) { c.beginPath(); c.arc(cx, cy, r, Math.PI, 0); c.stroke(); }
  }
  c.globalAlpha = 1; c.restore();

  // brand
  c.save(); c.translate(64, 60); c.scale(40 / 48, 40 / 48);
  for (const [p, col] of FACET) { c.fillStyle = col; c.fill(new Path2D(p)); }
  c.restore();
  c.fillStyle = "#141311"; c.font = `700 28px ${SANS}`; c.textBaseline = "middle"; c.fillText("Jade", 114, 81);
  c.font = `600 14px ${MONO}`; c.fillStyle = "#8C877C"; c.textAlign = "right"; c.fillText("POST-QUANTUM READINESS GRADE", W - 64, 81); c.textAlign = "left";

  // left column text
  c.textBaseline = "alphabetic";
  c.font = `600 15px ${MONO}`; c.fillStyle = t.ink; c.fillText(d.kind.toUpperCase(), 64, 172);
  c.font = `700 50px ${SANS}`; c.fillStyle = "#141311"; c.fillText(fit(c, d.name, 600), 64, 232);
  c.font = `600 25px ${SANS}`; c.fillStyle = "#4A4740";
  wrap(c, VERDICT[d.grade] || VERDICT.F, 600).forEach((l, i) => c.fillText(l, 64, 282 + i * 35));
  c.font = `500 16px ${MONO}`;
  const meta = [...d.meta.slice(0, 3), ["Date", fmtDate(d.date)] as [string, string]];
  meta.forEach(([k, v], i) => {
    const y = 388 + i * 30; c.fillStyle = "#8C877C"; c.fillText(k.toUpperCase(), 64, y);
    c.fillStyle = "#141311"; c.fillText(fit(c, v, 440), 200, y);
  });

  // seal
  const sx = 930, sy = 270, ss = 250;
  c.save(); c.translate(sx, sy); c.rotate(-3 * Math.PI / 180); c.translate(-ss / 2, -ss / 2); c.scale(ss / 120, ss / 120);
  c.fillStyle = "#FFFDF9"; c.strokeStyle = t.ink; c.lineJoin = "round";
  const outer = new Path2D("M14 4 H106 L116 14 V106 L106 116 H14 L4 106 V14 Z");
  c.lineWidth = 5; c.fill(outer); c.stroke(outer);
  c.save(); c.clip(new Path2D("M18 12 H102 L108 18 V102 L102 108 H18 L12 102 V18 Z")); c.fillStyle = t.ink; c.globalAlpha = 0.16;
  for (let y = 3; y < 120; y += 6) for (let x = 3; x < 120; x += 6) { c.beginPath(); c.arc(x, y, 1.05, 0, Math.PI * 2); c.fill(); }
  c.restore(); c.lineWidth = 1.4; c.stroke(new Path2D("M18 12 H102 L108 18 V102 L102 108 H18 L12 102 V18 Z"));
  c.fillStyle = t.ink; c.textAlign = "center"; c.font = `800 62px ${SANS}`; c.fillText(d.grade, 60, 78);
  c.font = `600 8.5px ${MONO}`; (c as any).letterSpacing = "3px"; c.fillText("JADE", 61.5, 99); (c as any).letterSpacing = "0px";
  c.restore();
  c.textAlign = "center"; c.fillStyle = "#141311"; c.font = `500 52px ${MONO}`;
  const sc = String(d.score); const sw = c.measureText(sc).width; c.font = `500 22px ${MONO}`; const tw = c.measureText("/100").width;
  c.textAlign = "left"; const x0 = sx - (sw + tw + 4) / 2;
  c.font = `500 52px ${MONO}`; c.fillText(sc, x0, 470); c.font = `500 22px ${MONO}`; c.fillStyle = "#8C877C"; c.fillText("/100", x0 + sw + 4, 470);

  // scale
  const bx = 64, by = 548, bw = 600, seg = bw / 6;
  GRADES.forEach((gr, i) => {
    const on = gr === d.grade, col = tone(gr).ink;
    c.globalAlpha = on ? 1 : 0.28; c.fillStyle = col; roundRect(c, bx + i * seg + 2, by, seg - 4, 8, 4); c.fill();
    c.globalAlpha = 1; c.font = `${on ? 800 : 600} 15px ${SANS}`; c.fillStyle = on ? col : "#8C877C"; c.textAlign = "center";
    c.fillText(gr, bx + i * seg + seg / 2, by + 34);
    if (on) { c.beginPath(); c.moveTo(bx + i * seg + seg / 2 - 7, by - 6); c.lineTo(bx + i * seg + seg / 2 + 7, by - 6); c.lineTo(bx + i * seg + seg / 2, by + 2); c.closePath(); c.fill(); }
  });
  c.textAlign = "left"; c.font = `500 14px ${SANS}`; c.fillStyle = "#8C877C";
  c.fillText("Jade gives readiness assessment and guidance only.", 64, H - 50);
  c.textAlign = "right"; c.fillText("Fahrenheit Research", W - 64, H - 50);

  return await new Promise<Blob>((res, rej) => cv.toBlob((b) => (b ? res(b) : rej(new Error("Could not draw the card."))), "image/png"));
}

/** Saves the readiness card as a PNG, for places that show the grade without the full card. */
export function DownloadCardButton({ data, className = "btn sm", label = "Download grade card" }: { data: CardData; className?: string; label?: string }) {
  const [busy, setBusy] = useState(false);
  return (
    <button className={className} disabled={busy} onClick={async () => {
      setBusy(true);
      try { saveBlob(await renderCardPng(data), `jade-readiness-${slug(data.name)}.png`); } finally { setBusy(false); }
    }}><Icon.download />{busy ? "Preparing" : label}</button>
  );
}
