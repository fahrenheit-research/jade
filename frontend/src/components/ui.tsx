import { useEffect, useRef, useState } from "react";

const reduced = () => typeof window !== "undefined" && window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

/** Counts up to a number once, in about 700 ms, with an ease-out. Shows the final value at once under reduced motion. */
export function CountUp({ value, duration = 700 }: { value: number; duration?: number }) {
  const [n, setN] = useState(() => (reduced() ? value : 0));
  const from = useRef(0);
  useEffect(() => {
    if (reduced() || !Number.isFinite(value)) { setN(value); return; }
    const start = performance.now(), a = from.current;
    let raf = 0;
    const tick = (t: number) => {
      const k = Math.min(1, (t - start) / duration), e = 1 - Math.pow(1 - k, 3);
      setN(Math.round(a + (value - a) * e));
      if (k < 1) raf = requestAnimationFrame(tick); else from.current = value;
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [value]);
  return <>{n}</>;
}

/** Scan progress as an ink-brush stroke on a faint seigaiha band. The stroke creeps forward between server events
 *  (towards, never past, the next milestone), so it reads as one continuous motion instead of jumps. */
export function InkProgress({ value, busy }: { value: number; busy?: boolean }) {
  const target = Math.max(0, Math.min(100, value));
  const [shown, setShown] = useState(target);
  const ref = useRef(target);
  useEffect(() => {
    if (reduced()) { ref.current = target; setShown(target); return; }
    let raf = 0, last = performance.now();
    const step = (t: number) => {
      const dt = Math.min(64, t - last); last = t;
      const ceil = busy ? Math.min(96, target + 12) : target;
      let v = ref.current;
      if (v < target) v += (target - v) * Math.min(1, dt / 260);           // catch up quickly to real progress
      else if (busy && v < ceil) v += (ceil - v) * (dt / 9000);            // creep slowly while waiting
      else if (!busy) v = target;
      ref.current = v; setShown(v);
      raf = requestAnimationFrame(step);
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [target, busy]);
  return (
    <div className="inkprog" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(target)}>
      <i className="ink-bar" style={{ width: `calc((100% - 12px) * ${shown / 100})` }} />
    </div>
  );
}

/** A tick that draws itself. */
export const Tick = ({ size = 14 }: { size?: number }) => (
  <svg className="tick" width={size} height={size} viewBox="0 0 16 16" fill="none" aria-hidden><path d="M3 8.5 6.5 12 13 4.5" pathLength={1} /></svg>
);
import { cap, Severity, Status, STATUS_LABEL } from "../api";

export const Sev = ({ s }: { s: Severity }) => <span className={`chip sev-${s}`}><span className="dot" />{cap(s)}</span>;
export const QV = ({ v }: { v: boolean }) => (v ? <span className="chip qv">Quantum-vulnerable</span> : <span className="chip safe">Not quantum-vulnerable</span>);

const STATUS_CLASS: Record<Status, string> = { open: "neutral", needs_review: "amber", accepted: "ok", dismissed: "neutral", false_positive: "blue", rejected: "neutral" };
export const StatusChip = ({ s }: { s: Status }) => <span className={`chip ${STATUS_CLASS[s] ?? "neutral"}`}>{STATUS_LABEL[s] ?? s}</span>;

export function Diff({ patch }: { patch: string }) {
  return (
    <div className="diff">
      {patch.split("\n").map((l, i) => {
        const c = l.startsWith("+++") || l.startsWith("---") ? "meta" : l.startsWith("@@") ? "hunk" : l.startsWith("+") ? "add" : l.startsWith("-") ? "del" : "";
        return <div key={i} className={c}>{l || " "}</div>;
      })}
    </div>
  );
}

export function CodeView({ lines, start, end }: { lines: string[]; start: number; end: number }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const el = ref.current?.querySelector(".hi") as HTMLElement | null;
    if (el && ref.current) ref.current.scrollTop = Math.max(0, el.offsetTop - 96);
  }, [lines, start]);
  return (
    <div className="code" ref={ref}>
      {lines.map((l, i) => (
        <div key={i} className={`ln ${i + 1 >= start && i + 1 <= end ? "hi" : ""}`}><span className="n">{i + 1}</span><span>{l || " "}</span></div>
      ))}
    </div>
  );
}

/** Plain text with `backtick` spans shown as inline code. */
export function Prose({ text }: { text: string }) {
  const parts = (text ?? "").split(/(`[^`]+`)/g);
  return <>{parts.map((p, i) => (p.length > 2 && p.startsWith("`") && p.endsWith("`") ? <code key={i} className="inline">{p.slice(1, -1)}</code> : p))}</>;
}

/** Risk heat: jade mist (lower) through butter to terra (higher). */
export function heat(v: number): string {
  if (v < 25) return "#E6F0E5";
  if (v < 45) return "#F1EFD9";
  if (v < 60) return "#FBEFC6";
  if (v < 75) return "#F9DCC4";
  if (v < 90) return "#F4C7B3";
  return "#EBA98F";
}

export function Ring({ value, label, size = 132 }: { value: number; label: string; size?: number }) {
  const r = size / 2 - 9, c = 2 * Math.PI * r;
  const col = value >= 70 ? "#C8643B" : value >= 45 ? "#D9A52B" : "#2C6C44";
  return (
    <div className="ring" style={{ width: size, height: size }}>
      <svg width={size} height={size}>
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="#EFE9DF" strokeWidth="10" />
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke={col} strokeWidth="10" strokeLinecap="round"
          strokeDasharray={`${(c * Math.min(100, value)) / 100} ${c}`} style={{ transition: "stroke-dasharray .9s cubic-bezier(.2,.8,.2,1)" }} />
        <circle cx={size / 2} cy={size / 2} r={r - 14} fill="none" stroke="#E8E0D3" strokeDasharray="1.5 4" strokeWidth="1.5" />
      </svg>
      <div className="c"><div><b>{value}</b><span>{label}</span></div></div>
    </div>
  );
}

export const Icon = {
  wave: () => (
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round"><path d="M2 16a5 5 0 0 1 10 0M7 16a5 5 0 0 1 10 0M12 16a5 5 0 0 1 10 0" /><path d="M5 16a2 2 0 0 1 4 0M15 16a2 2 0 0 1 4 0" /></svg>
  ),
  upload: () => (
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round"><path d="M12 15V4M7.5 8.5 12 4l4.5 4.5" /><path d="M4 14v4.5A1.5 1.5 0 0 0 5.5 20h13a1.5 1.5 0 0 0 1.5-1.5V14" /></svg>
  ),
  arrow: () => <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round"><path d="M3 8h10M9 4l4 4-4 4" /></svg>,
  lock: () => <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5"><rect x="3" y="7" width="10" height="7" rx="2" /><path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2" /></svg>,
  doc: () => <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round"><path d="M6 3h8l4 4v14H6z" /><path d="M14 3v4h4M9 12h6M9 16h6" /></svg>,
  cube: () => <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round"><path d="M12 3 20 7.5v9L12 21l-8-4.5v-9z" /><path d="M4 7.5 12 12l8-4.5M12 12v9" /></svg>,
  globe: () => <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round"><circle cx="12" cy="12" r="9" /><path d="M3 12h18M12 3c2.6 2.6 3.8 5.6 3.8 9s-1.2 6.4-3.8 9c-2.6-2.6-3.8-5.6-3.8-9S9.4 5.6 12 3z" /></svg>,
  branch: () => <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round"><circle cx="6" cy="5" r="2.2" /><circle cx="6" cy="19" r="2.2" /><circle cx="18" cy="8" r="2.2" /><path d="M6 7.2v9.6M18 10.2c0 4-4.5 4.2-10.6 6.4" /></svg>,
  download: () => <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M12 4v11M7.5 10.5 12 15l4.5-4.5" /><path d="M5 19h14" /></svg>,
  zip: () => <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round"><path d="M6 3h8l4 4v14H6z" /><path d="M14 3v4h4M10 6h1M10 9h1M10 12h1M9.5 15h2v2.5h-2z" /></svg>,
  close: () => <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round"><path d="M4 4l8 8M12 4l-8 8" /></svg>,
  search: () => <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round"><circle cx="11" cy="11" r="6.5" /><path d="m16 16 4 4" /></svg>,
  spark: () => <svg width="16" height="16" viewBox="0 0 16 16" fill="currentColor"><path d="M8 0c.4 3.9 2.1 6.6 8 8-5.9 1.4-7.6 4.1-8 8-.4-3.9-2.1-6.6-8-8 5.9-1.4 7.6-4.1 8-8z" /></svg>,
};
