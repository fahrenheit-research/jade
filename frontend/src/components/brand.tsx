/** Jade brand: the Facet mark (a hexagonal cut stone from seven planes) and the Manrope wordmark. */

/** The seven planes of the Facet mark in a 48 by 48 box, lit from the top left. Shared with the PNG card drawer. */
export const FACET: [string, string][] = [
  ["M24,2 L43.05,13 L32.23,19.25 L24,14.5 Z", "#6FAE86"],
  ["M43.05,13 L43.05,35 L32.23,28.75 L32.23,19.25 Z", "#3E8A5E"],
  ["M43.05,35 L24,46 L24,33.5 L32.23,28.75 Z", "#2C6C44"],
  ["M24,46 L4.95,35 L15.77,28.75 L24,33.5 Z", "#1F5233"],
  ["M4.95,35 L4.95,13 L15.77,19.25 L15.77,28.75 Z", "#2C6C44"],
  ["M4.95,13 L24,2 L24,14.5 L15.77,19.25 Z", "#3E8A5E"],
  ["M24,14.5 L32.23,19.25 L32.23,28.75 L24,33.5 L15.77,28.75 L15.77,19.25 Z", "#CFE3D3"],
];

export function JadeMark({ size = 32 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 48 48" aria-hidden className="jmark">
      {FACET.map(([d, c], i) => <path key={i} d={d} fill={c} />)}
    </svg>
  );
}

export function Lockup({ size = 30 }: { size?: number }) {
  return (
    <span className="lockup" aria-label="Jade">
      <JadeMark size={size} />
      <b className="wm">Jade</b>
    </span>
  );
}

/** Grade colours: ink for the seal and letter, tint for the card wash, accent for a fine detail. */
export const GRADE_TONE: Record<string, { ink: string; tint: string; accent: string; label: string }> = {
  A: { ink: "#2C6C44", tint: "#E3F0E4", accent: "#1FCB62", label: "Strong" },
  B: { ink: "#2C6C44", tint: "#E8F0E4", accent: "#6FAE86", label: "Good" },
  C: { ink: "#9A6A12", tint: "#FBF0C9", accent: "#FFD21F", label: "Mixed" },
  D: { ink: "#C2501A", tint: "#FCE6D6", accent: "#FF6A1A", label: "Exposed" },
  E: { ink: "#B4552F", tint: "#F8E1D5", accent: "#C8643B", label: "Weak" },
  F: { ink: "#A8452A", tint: "#F6DDD3", accent: "#C8643B", label: "Failing" },
};
export const tone = (g: string) => GRADE_TONE[g] || GRADE_TONE.F;

/** Hanko-style seal carrying the readiness grade: a square stamp with an inner rule, cut corners and the letter. */
export function Seal({ grade, size = 112, stamp = false }: { grade: string; size?: number; stamp?: boolean }) {
  const t = tone(grade);
  const small = size < 64;
  return (
    <span className={`seal ${stamp ? "stamp" : ""}`} style={{ width: size, height: size, color: t.ink }} role="img" aria-label={`Readiness grade ${grade}`}>
      <svg viewBox="0 0 120 120" width={size} height={size} aria-hidden>
        <defs>
          <pattern id={`sw-${grade}`} width="6" height="6" patternUnits="userSpaceOnUse">
            <circle cx="3" cy="3" r="1.05" fill="currentColor" opacity=".16" />
          </pattern>
        </defs>
        <path d="M14 4 H106 L116 14 V106 L106 116 H14 L4 106 V14 Z" fill="#FFFDF9" stroke="currentColor" strokeWidth={small ? 7 : 5} strokeLinejoin="round" />
        {!small && <path d="M18 12 H102 L108 18 V102 L102 108 H18 L12 102 V18 Z" fill={`url(#sw-${grade})`} stroke="currentColor" strokeWidth="1.4" opacity=".9" />}
        <text x="60" y={small ? 82 : 78} textAnchor="middle" fontFamily="Manrope, sans-serif" fontWeight="800" fontSize={small ? 64 : 62} fill="currentColor" letterSpacing="-2">{grade}</text>
        {!small && <text x="60" y="99" textAnchor="middle" fontFamily="IBM Plex Mono, monospace" fontWeight="600" fontSize="8.5" letterSpacing="3.2" fill="currentColor">JADE</text>}
      </svg>
    </span>
  );
}
