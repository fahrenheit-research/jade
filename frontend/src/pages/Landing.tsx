import { useEffect, useRef, useState } from "react";
import "@fontsource/manrope/300.css";
import "./landing.css";
import { JadeMark, Lockup } from "../components/brand";
import { api, CheckoutPrice, Entitlement } from "../api";

/** Every "Request early access" link opens the request form in a dialog. */
const ACCESS = "#early-access";
const NOTICE = "Jade is an AI system for post-quantum readiness assessment and guidance. It can miss issues or report false findings. Its output is not a security certification, audit or compliance attestation, and all findings should be reviewed by qualified security professionals before action is taken.";
const ART = "/art/landing/";

/** Fade sections in as they scroll into view. Everything is visible at once under reduced motion or without IO. */
function useReveal() {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const root = ref.current;
    if (!root) return;
    const els = Array.from(root.querySelectorAll<HTMLElement>(".ld-rv"));
    const reduce = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    if (reduce || !("IntersectionObserver" in window)) { els.forEach((e) => e.classList.add("in")); return; }
    const io = new IntersectionObserver((ents) => ents.forEach((en) => { if (en.isIntersecting) { en.target.classList.add("in"); io.unobserve(en.target); } }), { rootMargin: "0px 0px -6% 0px", threshold: 0.06 });
    els.forEach((e) => io.observe(e));
    return () => io.disconnect();
  }, []);
  return ref;
}

const LOCKS: [JSX.Element, string, string][] = [
  [<IconBank />, "Banking", "Card payments, transfers and the apps that move money."],
  [<IconHeart />, "Health records", "Patient files that must stay private for a lifetime."],
  [<IconKey />, "Logins", "Passwords, sessions and the certificates that prove a site is real."],
  [<IconChat />, "Private messages", "Email, chat and the documents shared between people."],
];

const DATES: [string, string, string, string][] = [
  ["cta-waves.jpg", "2 December 2026", "NSA advisory", "The NSA advised owners of national security systems to accelerate their move to post-quantum cryptography now. A joint US government statement the same day said there is no immediate, widespread threat."],
  ["date-2027.jpg", "1 January 2027", "US national security systems", "New acquisitions are expected to support quantum-safe algorithms under NSA CNSA 2.0."],
  ["date-2030.jpg", "After 2030", "Deprecated", "NIST deprecates RSA and elliptic curve public key algorithms at every key size (NIST IR 8547, October 2026). They may still be used only after a risk review."],
  ["date-2035.jpg", "After 2035", "Disallowed", "The same algorithms are disallowed under NIST standards. Some US federal systems face earlier deadlines."],
];

const STEPS: [string, JSX.Element][] = [
  ["Scan", <>Point Jade at a Git repository, a .zip of your code, a software bill of materials, or a website address. A website scan checks its TLS and certificate set-up only.</>],
  ["Find", <>Jade identifies the keys, certificates, protocols and libraries it can detect in code, configuration and live connections.</>],
  ["Grade", <>A readiness grade from A to F with a score out of 100. <a href="#method">How we grade</a></>],
  ["Plan", <>A phased migration plan with suggested changes for your engineers to review, most urgent first.</>],
];

const Lock = ({ broken }: { broken?: boolean }) => (
  <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
    <rect x="4.5" y="10.5" width="15" height="10" rx="2" />
    {broken ? <path d="M8 10.5V7.5a4 4 0 0 1 7.5-2" /> : <path d="M8 10.5V7.5a4 4 0 0 1 8 0v3" />}
  </svg>
);

/** Small diagrams for the maths section. Labels only restate the sentence beside them. */
const MATH_ART: JSX.Element[] = [
  <div className="ma-locks">
    {[["RSA", "Encryption, signatures"], ["ECDH", "Key exchange"], ["ECDSA", "Signatures"]].map(([k, d]) => (
      <div key={k} className="ma-lock"><span className="ic"><Lock broken /></span><b>{k}</b><small>{d}</small><em>At risk</em></div>
    ))}
  </div>,
  <div className="ma-bars">
    <div className="ma-bar"><span className="k">AES-128</span><div className="t"><i className="weak" style={{ width: "50%" }} /></div><em className="bad">Weaker</em></div>
    <div className="ma-bar"><span className="k">AES-256</span><div className="t"><i className="ok" style={{ width: "100%" }} /></div><em className="good">Safer</em></div>
    <div className="ma-bar"><span className="k">SHA-384</span><div className="t"><i className="ok" style={{ width: "100%" }} /></div><em className="good">Safer</em></div>
  </div>,
  <div className="ma-mosca">
    <div className="ma-row"><div className="seg x" style={{ flex: 5 }}>How long data must stay secret</div><div className="seg y" style={{ flex: 4 }}>Migration time</div></div>
    <div className="ma-row"><div className="seg z" style={{ flex: 7 }}>Expected quantum timeline</div><div className="gap" style={{ flex: 2 }} /></div>
    <p className="ma-eq"><span>secrecy</span> + <span>migration</span> &gt; <span>timeline</span><b>act now</b></p>
  </div>,
];

const MATHS: [string, string, string][] = [
  ["Shor's algorithm", "Public key", "Shor's algorithm threatens RSA and elliptic curve keys."],
  ["Grover's algorithm", "Symmetric keys and hashes", "Grover's algorithm weakens symmetric keys and hashes, which is why AES-256 and SHA-384 are the safer choices."],
  ["Mosca's inequality", "Urgency", "Urgency is estimated by comparing how long your data must stay secret and how long migration will take against expected quantum timelines, an approach known as Mosca's inequality."],
];

/** Hardware results read from the chart in the design review v2 (4 December 2026). Percentages; range is across runs. */
const HW: { label: string; sub: string; perfect: number; real: number; lo: number; hi: number; chance: number }[] = [
  { label: "Grover", sub: "2 qubits", perfect: 100, real: 94.5, lo: 93, hi: 96, chance: 25 },
  { label: "Grover", sub: "3 qubits", perfect: 93.5, real: 74, lo: 69.5, hi: 78.5, chance: 12.5 },
  { label: "Grover", sub: "4 qubits", perfect: 96, real: 48, lo: 44, hi: 53, chance: 6.25 },
  { label: "Shor, 15", sub: "a = 7", perfect: 51, real: 25, lo: 24.5, hi: 25.5, chance: 25 },
  { label: "Shor, 15", sub: "a = 11", perfect: 49, real: 18, lo: 15, hi: 21.5, chance: 12.5 },
];

/** Column path: 4px rounded data-end, square at the baseline. */
const colPath = (x: number, y: number, w: number, base: number, r = 4) =>
  `M${x},${base}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${base}Z`;
const pct = (v: number) => `${Math.round(v)}%`;
const HW_NOTE = ["Search 4 items", "Search 8 items", "Search 16 items", "Factor 15, base 7", "Factor 15, base 11"];
type Show = { perfect: boolean; real: boolean };

function HardwareChart({ narrow = false, show }: { narrow?: boolean; show: Show }) {
  const [hot, setHot] = useState<number | null>(null);
  const id = narrow ? "hwn" : "hww";
  const W = narrow ? 360 : 760, H = narrow ? 300 : 340, L = narrow ? 28 : 36, R = narrow ? 2 : 6, T = 26, B = 50;
  const iw = W - L - R, ih = H - T - B, gw = iw / HW.length, bw = narrow ? 20 : 30, gap = 3;
  const y = (v: number) => T + ih - (v / 100) * ih;
  const base = y(0);
  const d = hot === null ? null : HW[hot];
  const geo = HW.map((r, i) => {
    const cx = L + gw * i + gw / 2;
    return { cx, px: cx - bw - gap / 2, rx: cx + gap / 2 };
  });
  return (
    <div className={`ld-hw-plot ${narrow ? "narrow" : "wide"}`} onMouseLeave={() => setHot(null)}>
      <svg viewBox={`0 0 ${W} ${H}`} className="ld-hw-chart" role="img" aria-label="Success rates on real IBM quantum hardware compared with a perfect machine. Every value, including random guessing, is in the table below.">
        <defs>
          <pattern id={`${id}-wave`} width="56" height="28" patternUnits="userSpaceOnUse" patternTransform={`scale(${narrow ? 0.5 : 0.62})`}>
            <rect width="56" height="28" className="pat-bg" />
            <g className="pat-ln">
              {[[0, 0], [56, 0], [28, 14], [0, 28], [56, 28]].map(([cx, cy], k) => (
                <g key={k}><circle cx={cx} cy={cy} r={27} className="pat-fill" />{[23, 17, 11, 5].map((r) => <circle key={r} cx={cx} cy={cy} r={r} />)}</g>
              ))}
            </g>
          </pattern>
          <clipPath id={`${id}-real`}>
            {HW.map((r, i) => <path key={i} className="bar" style={{ transitionDelay: `${i * 70 + 40}ms` }} d={colPath(geo[i].rx, y(r.real), bw, base)} />)}
          </clipPath>
        </defs>
        {[25, 50, 75, 100].map((v) => (
          <g key={v}><line x1={L} x2={W - R} y1={y(v)} y2={y(v)} className="grid" /><text x={L - 8} y={y(v) + 4} className="tick" textAnchor="end">{v}</text></g>
        ))}
        <text x={L - 8} y={base + 4} className="tick" textAnchor="end">0</text>
        {hot !== null && <rect x={geo[hot].cx - gw / 2 + 3} y={T - 18} width={gw - 6} height={base - T + 18} rx="10" className="hover" />}
        {show.perfect && HW.map((r, i) => (
          <path key={i} d={colPath(geo[i].px, y(r.perfect), bw, base)} className={`bar perfect ${hot !== null && hot !== i ? "dim" : ""}`} style={{ transitionDelay: `${i * 70}ms` }} />
        ))}
        {show.real && (
          <g>
            <rect x={L} y={T} width={iw} height={base - T} fill={`url(#${id}-wave)`} clipPath={`url(#${id}-real)`} />
            {HW.map((r, i) => (
              <g key={i} className={`grp ${hot !== null && hot !== i ? "dim" : ""}`}>
                {hot !== null && hot !== i && <path d={colPath(geo[i].rx, y(r.real), bw, base)} className="veil" />}
                <line x1={geo[i].rx + bw / 2} x2={geo[i].rx + bw / 2} y1={y(r.hi)} y2={y(r.lo)} className="err" />
                <line x1={geo[i].rx + bw / 2 - 5} x2={geo[i].rx + bw / 2 + 5} y1={y(r.hi)} y2={y(r.hi)} className="err" />
                <line x1={geo[i].rx + bw / 2 - 5} x2={geo[i].rx + bw / 2 + 5} y1={y(r.lo)} y2={y(r.lo)} className="err" />
                <text x={geo[i].rx + bw / 2} y={y(r.hi) - 9} className="val" textAnchor="middle">{pct(r.real)}</text>
              </g>
            ))}
          </g>
        )}
        {HW.map((r, i) => (
          <g key={i} className={hot === i ? "on" : ""}>
            <text x={geo[i].cx} y={base + 21} className="lab" textAnchor="middle">{narrow ? r.label.replace(",", "") : r.label}</text>
            <text x={geo[i].cx} y={base + 38} className="sub" textAnchor="middle">{narrow ? r.sub.replace(" qubits", "q").replace("a = ", "a=") : r.sub}</text>
          </g>
        ))}
        <line x1={L} x2={W - R} y1={base} y2={base} className="axis" />
        {HW.map((r, i) => (
          <rect key={i} x={geo[i].cx - gw / 2} y={T - 18} width={gw} height={H - T + 18} className="hit" tabIndex={0}
            aria-label={`${r.label} ${r.sub}: real hardware ${pct(r.real)} (${pct(r.lo)} to ${pct(r.hi)}), perfect machine ${pct(r.perfect)}`}
            onMouseEnter={() => setHot(i)} onFocus={() => setHot(i)} onBlur={() => setHot(null)} />
        ))}
      </svg>
      {d && hot !== null && (
        <div className={`ld-hw-tip ${!narrow && hot >= HW.length - 1 ? "left" : ""} ${narrow ? "pin" : ""}`} role="status"
          style={narrow ? (hot <= 2 ? { right: 0, top: 0 } : { left: `${(L / W) * 100}%`, top: 0 }) : { left: `${((geo[hot].cx + (hot >= HW.length - 1 ? -gw / 2 : gw / 2)) / W) * 100}%`, top: `${(T / H) * 100}%` }}>
          <div className="t">{d.label} · {d.sub}</div>
          <div className="row"><i className="real" /><b>{pct(d.real)}</b><span>Real hardware</span></div>
          <div className="row sub"><i /><span>Range {pct(d.lo)} to {pct(d.hi)}</span></div>
          <div className="row"><i className="perfect" /><b>{pct(d.perfect)}</b><span>Perfect machine</span></div>
        </div>
      )}
    </div>
  );
}

const HW_KEYS: [keyof Show, string][] = [["perfect", "Perfect machine"], ["real", "Real hardware"]];

function HardwareFigure() {
  const [show, setShow] = useState<Show>({ perfect: true, real: true });
  return (
    <figure className="ld-hw-fig">
      <figcaption>
        <div className="ld-hw-title"><b>Success rate by test</b><small>Higher is better · %</small></div>
        <div className="ld-hw-legend" role="group" aria-label="Show series">
          {HW_KEYS.map(([k, label]) => (
            <button key={k} type="button" aria-pressed={show[k]} onClick={() => setShow({ ...show, [k]: !show[k] })}><i className={k} />{label}</button>
          ))}
        </div>
      </figcaption>
      <HardwareChart show={show} />
      <HardwareChart narrow show={show} />
    </figure>
  );
}

function HardwareTable() {
  return (
    <div className="ld-hw-board">
      <div className="ld-hw-title"><b>Every test, in detail</b><small>{HW.length} tests · 2,000 shots each</small></div>
      <div className="ld-hw-tablew">
        <table className="ld-hw-table">
          <thead><tr><th>Test</th><th>Perfect machine</th><th className="hi">Real hardware</th><th className="opt">Range of runs</th><th>Random guess</th><th className="opt">Real against perfect</th></tr></thead>
          <tbody>
            {HW.map((r, i) => (
              <tr key={i}>
                <td>{r.label}, {r.sub}<small>{HW_NOTE[i]}</small></td>
                <td>{pct(r.perfect)}</td>
                <td className="hi">{pct(r.real)}</td>
                <td className="opt">{pct(r.lo)} to {pct(r.hi)}</td>
                <td>{r.chance}%</td>
                <td className="opt">{(r.real - r.perfect).toFixed(1).replace("-", "−")} pts</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

const FAQ: [string, string][] = [
  ["What does Jade check?", "Jade looks for public key algorithms, key sizes, certificates, protocols and cryptographic libraries in code, configuration files, infrastructure as code and live endpoints, and flags those at risk from quantum computing or already weak today."],
  ["Do I have to share my source code?", "No. A website scan needs only an address. For a code review you choose what to share, and Jade is being built to process code once and then delete it."],
  ["Does a good grade mean my systems are approved?", "No. The grade is a readiness indicator to help you plan. It is not a certification, audit or compliance attestation."],
  ["When will quantum computers break today's encryption?", "Nobody knows for certain. Today's quantum computers are far too small: in our own tests on real quantum hardware in December 2026, Shor's algorithm could not reliably factor the number 15. Published research in 2025 estimated that RSA-2048 could be broken with fewer than one million error-prone qubits in under a week, and standards bodies have set 2030 and 2035 as planning dates. Data that must stay secret for years should be protected now."],
  ["How long does an audit take?", "A website check takes a few minutes. A code review depends on the size of the repository."],
];

const pad = (i: number) => String(i + 1).padStart(2, "0");

const FREE_MAIL = new Set("gmail.com googlemail.com yahoo.com yahoo.co.uk yahoo.co.in ymail.com outlook.com hotmail.com hotmail.co.uk live.com msn.com icloud.com me.com mac.com aol.com proton.me protonmail.com pm.me tutanota.com zoho.com yandex.com mail.com gmx.com gmx.de web.de mail.ru qq.com 163.com rediffmail.com fastmail.com hey.com mailinator.com yopmail.com siol.net".split(" "));
const FREE_PREFIX = /^(gmail|yahoo|hotmail|outlook|live|aol|proton|protonmail|icloud|yandex|gmx|zoho)\./;

function emailProblem(email: string): string | null {
  const m = /^[^\s@]+@([A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+)$/.exec(email.trim());
  if (!m) return "Enter a valid email address.";
  const d = m[1].toLowerCase();
  if (FREE_MAIL.has(d) || FREE_PREFIX.test(d)) return "Use your work email address. Personal email providers are not accepted.";
  return null;
}

/** Early access request form, shown as a modal dialog. Sends name and work email to /api/early-access. */
function AccessDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [hp, setHp] = useState("");
  const [touched, setTouched] = useState(false);
  const [state, setState] = useState<"idle" | "sending" | "done">("idle");
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) { d.showModal(); document.documentElement.style.overflow = "hidden"; }
    if (!open && d.open) d.close();
    if (!open) document.documentElement.style.overflow = "";
  }, [open]);

  const fieldError = touched ? (!name.trim() ? "Enter your name." : emailProblem(email)) : null;

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setTouched(true);
    const problem = !name.trim() ? "Enter your name." : emailProblem(email);
    if (problem) return;
    setState("sending"); setError(null);
    try {
      const r = await fetch("/api/early-access", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: name.trim(), email: email.trim(), website: hp }) });
      if (!r.ok) {
        const j = await r.json().catch(() => ({}));
        throw new Error(typeof j.detail === "string" ? j.detail : "We could not send your request just now. Try again, or email research@fahrenheitresearch.si.");
      }
      setState("done");
    } catch (err: any) {
      setError(err?.message || "We could not send your request just now.");
      setState("idle");
    }
  }

  function close() {
    onClose();
    if (state === "done") { setName(""); setEmail(""); setTouched(false); setState("idle"); }
    setError(null);
  }

  return (
    <dialog ref={ref} className="ld-dialog" aria-labelledby="ld-access-title" onClose={close} onClick={(e) => { if (e.target === ref.current) close(); }}>
      <div className="ld-dialog-card">
        <div className="ld-dialog-art" aria-hidden="true" />
        <button type="button" className="ld-dialog-x" aria-label="Close" onClick={close}>
          <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><path d="M3.5 3.5l9 9M12.5 3.5l-9 9" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" /></svg>
        </button>
        {state === "done" ? (
          <div className="ld-dialog-body done" role="status">
            <span className="ld-dialog-tick" aria-hidden="true"><svg width="22" height="22" viewBox="0 0 22 22"><path d="M5.5 11.5l3.5 3.5 7.5-8" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" /></svg></span>
            <h2 id="ld-access-title">Thank you, {name.trim().split(" ")[0]}.</h2>
            <p>Your request is with the Fahrenheit Research team. We will write to <b>{email.trim()}</b> when a place in the pilot opens.</p>
            <button type="button" className="ld-btn outline" onClick={close}>Close</button>
          </div>
        ) : (
          <form className="ld-dialog-body" onSubmit={submit} noValidate>
            <h2 id="ld-access-title">Request early access to Jade</h2>
            <p className="ld-dialog-lead">Jade is in testing with a small group of organisations. Leave your details and we will be in touch.</p>
            <label className="ld-field">
              <span>Full name</span>
              <input type="text" name="name" autoComplete="name" required maxLength={120} value={name} onChange={(e) => setName(e.target.value)} aria-invalid={touched && !name.trim()} />
            </label>
            <label className="ld-field">
              <span>Work email</span>
              <input type="email" name="email" autoComplete="email" inputMode="email" required maxLength={254} placeholder="you@company.com" value={email} onChange={(e) => setEmail(e.target.value)} onBlur={() => email && setTouched(true)} aria-invalid={touched && !!emailProblem(email)} aria-describedby="ld-access-err" />
            </label>
            <label className="ld-hp" aria-hidden="true">Website<input tabIndex={-1} autoComplete="off" value={hp} onChange={(e) => setHp(e.target.value)} /></label>
            <p id="ld-access-err" className="ld-dialog-err" role="alert">{fieldError || error || ""}</p>
            <button type="submit" className="ld-btn primary lg" disabled={state === "sending"}>{state === "sending" ? "Sending" : "Request early access"}</button>
            <p className="ld-dialog-fine">Work email addresses only. We use your details only to contact you about Jade.</p>
          </form>
        )}
      </div>
    </dialog>
  );
}

/** The price of one full report, or null while online payment is not switched on for this deployment. */
function usePrice() {
  const [price, setPrice] = useState<CheckoutPrice | null>(null);
  useEffect(() => {
    api.get<Entitlement>("/api/hosted/entitlement")
      .then((e) => (e.payments ? api.get<CheckoutPrice>("/api/hosted/checkout/price").then(setPrice) : undefined))
      .catch(() => {});
  }, []);
  return price;
}

export default function Landing() {
  const ref = useReveal();
  const price = usePrice();
  const [access, setAccess] = useState(false);
  useEffect(() => { document.title = "Jade · Post-quantum readiness"; }, []);
  useEffect(() => {
    const fromHash = () => { if (window.location.hash === ACCESS) setAccess(true); };
    fromHash();
    window.addEventListener("hashchange", fromHash);
    return () => window.removeEventListener("hashchange", fromHash);
  }, []);
  const openAccess = (e: React.MouseEvent) => {
    const a = (e.target as HTMLElement).closest("a");
    if (a && a.getAttribute("href") === ACCESS) { e.preventDefault(); setAccess(true); }
  };
  const closeAccess = () => {
    setAccess(false);
    if (window.location.hash === ACCESS) history.replaceState(null, "", window.location.pathname + window.location.search);
  };
  return (
    <div className="ld" ref={ref} onClick={openAccess}>
      <AccessDialog open={access} onClose={closeAccess} />
      <header className="ld-top">
        <div className="ld-in">
          <a href="/" className="ld-brand" aria-label="Jade home"><Lockup size={30} /></a>
          <nav className="ld-nav" aria-label="Sections">
            <a href="#how">How it works</a><a href="#reports">Reports</a><a href="#faq">Questions</a>
          </nav>
          <a href={ACCESS} className="ld-btn primary">Request early access</a>
        </div>
      </header>

      <main>
        {/* 1. Hero */}
        <section className="ld-hero">
          <div className="ld-in">
            <div className="ld-hero-art" style={{ backgroundImage: `url(${ART}hero-waves.jpg)` }}>
              <div className="ld-hero-card">
                <span className="ld-eyebrow">Post-quantum readiness</span>
                <h1 className="ld-display">Find the encryption a quantum computer could break, <span className="soft">and fix it first.</span></h1>
                <p className="ld-lead">Jade is designed to review your code, configurations, certificates and live endpoints for the cryptography a future quantum computer could open. It will grade your readiness from A to F and set out what to change first.</p>
                <div className="ld-cta">
                  <a href={ACCESS} className="ld-btn primary lg">Request early access</a>
                  <a href="#how" className="ld-btn outline lg">See how it works</a>
                </div>
                <p className="ld-fine"><b>Jade is in testing.</b> Grades and findings support planning and should be reviewed by qualified security professionals.</p>
                <p className="ld-hero-notice"><b>Readiness notice.</b> {NOTICE}</p>
              </div>
            </div>
          </div>
        </section>

        {/* 2. The problem */}
        <section className="ld-sec">
          <div className="ld-in">
            <div className="ld-head wide ld-rv">
              <div>
                <span className="ld-eyebrow">The problem</span>
                <h2 className="ld-display">The locks that protect <span className="soft">the internet were not built for a quantum world.</span></h2>
              </div>
              <p>Almost everything private online is protected by two families of mathematical locks: RSA and elliptic curve cryptography. Today they are very hard to break. A large enough quantum computer is expected to open them.</p>
            </div>

            <div className="ld-pair ld-rv" aria-label="Sample scan">
              <div className="ld-art" style={{ backgroundImage: `url(${ART}problem-marble.jpg)` }}>
                <div className="ld-panel">
                  <div className="ld-panel-head">
                    <span className="ld-panel-title"><span className="ld-svc">API</span>payments-api</span>
                    <span className="ld-chip">3 findings</span>
                  </div>
                  <ul className="ld-finds">
                    <li><span className="ld-sev hi">High</span><div><b>RSA‑2048 key exchange on the payments API</b><code>gateway/tls.go · line 42</code></div></li>
                    <li><span className="ld-sev mid">Medium</span><div><b>Certificate signed with ECDSA P‑256</b><code>certs/payments.pem</code></div></li>
                    <li><span className="ld-sev ok">Ready</span><div><b>TLS 1.3 already enabled</b><code>deploy/nginx.conf</code></div></li>
                  </ul>
                </div>
              </div>
              <span className="ld-join" aria-hidden><JadeMark size={34} /></span>
              <div className="ld-art" style={{ backgroundImage: `url(${ART}problem-cells.jpg)` }}>
                <div className="ld-panel">
                  <div className="ld-panel-head">
                    <span className="ld-panel-title"><JadeMark size={18} />Readiness grade</span>
                    <span className="ld-chip">Sample report</span>
                  </div>
                  <div className="ld-grade">
                    <div className="ld-grade-box"><b>C</b></div>
                    <div className="ld-grade-text">
                      <div className="ld-score"><b>62</b><span>/ 100</span></div>
                      <p>Partly ready. The quick wins are worth doing now.</p>
                      <div className="ld-meter" role="img" aria-label="Score 62 out of 100. Grade B starts at 70.">
                        <div className="ld-meter-track"><i style={{ width: "62%" }} /><em style={{ left: "70%" }} /></div>
                        <div className="ld-meter-legend"><span>Grade C</span><span>8 points to B</span></div>
                      </div>
                    </div>
                  </div>
                  <dl className="ld-stats">
                    <div><dt>Findings</dt><dd>14</dd></div>
                    <div><dt>Quantum-vulnerable</dt><dd>6</dd></div>
                    <div><dt>Systems</dt><dd>4</dd></div>
                  </dl>
                </div>
              </div>
            </div>
            <p className="ld-caption">Sample values. Sample scan of a fictional system.</p>

            <div className="ld-cols four">
              {LOCKS.map(([ic, t, d], i) => (
                <div key={t} className="ld-col ld-rv">
                  <div className="ld-col-top"><span className="n">{pad(i)}</span><span className="ld-ic">{ic}</span></div>
                  <h3>{t}</h3><p>{d}</p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* 3. Why act now */}
        <section className="ld-sec">
          <div className="ld-in">
            <div className="ld-head ld-rv">
              <div>
                <span className="ld-eyebrow">Why act now</span>
                <h2 className="ld-display">Harvest now, <span className="soft">decrypt later.</span></h2>
              </div>
              <div className="ld-head-copy">
                <p>Attackers do not need a quantum computer today. They can copy encrypted data now, store it, and read it once the locks can be opened. Records that must stay private for ten years or more may already be exposed.</p>
              </div>
            </div>
            <div className="ld-dates">
              {DATES.map(([img, d, k, t]) => (
                <div key={d} className="ld-date ld-rv">
                  <img src={ART + img} alt="" loading="lazy" className={img === "cta-waves.jpg" ? "right" : undefined} />
                  <span className="when">{d}</span>
                  <h3>{k}</h3>
                  <p>{t}</p>
                </div>
              ))}
            </div>
            <p className="ld-note ld-rv">Published guidance, shown to help plan the work. <a href="https://csrc.nist.gov/pubs/ir/8547/final" target="_blank" rel="noreferrer">Read NIST IR 8547</a></p>
          </div>
        </section>

        {/* 4. How it works */}
        <section className="ld-sec" id="how">
          <div className="ld-in">
            <div className="ld-head single ld-rv">
              <div>
                <span className="ld-eyebrow">How Jade works</span>
                <h2 className="ld-display">Scan. Find. <span className="soft">Grade. Plan.</span></h2>
              </div>
            </div>
            <ol className="ld-steps ld-rv" style={{ backgroundImage: `url(${ART}steps-band.jpg)` }}>
              {STEPS.map(([t, d], i) => (
                <li key={t}><span className="n">{pad(i)}</span><h3>{t}</h3><p>{d}</p></li>
              ))}
            </ol>
            <div className="ld-model ld-rv">
              <JadeMark size={24} />
              <p>The analysis is carried out by a purpose-built Fahrenheit Research model, working alongside <b>a fixed rule engine that records measured facts, such as algorithm and key size, exactly as found.</b></p>
            </div>
            <div className="ld-method ld-rv" id="method">
              <h3>How we grade</h3>
              <p>The score starts at 100 and falls with each open finding, weighted by severity: a critical finding counts most and an informational one not at all. Post-quantum algorithms already in use earn a small credit. The score sets the grade: A from 85, B from 70, C from 55, D from 40, E from 25 and F below 25. The grade covers only what Jade can detect, and it is a readiness indicator, not a certification.</p>
            </div>
          </div>
        </section>

        {/* 5. The mathematics of the threat */}
        <section className="ld-sec">
          <div className="ld-in">
            <div className="ld-head ld-rv">
              <div>
                <span className="ld-eyebrow">Built on the mathematics of the threat</span>
                <h2 className="ld-display">Every finding explains <span className="soft">why it matters.</span></h2>
              </div>
              <p>Jade is trained to explain how a quantum computer would attack each finding.</p>
            </div>
            <div className="ld-maths ld-rv">
              {MATHS.map(([title, k, d], i) => (
                <div key={title} className="ld-math">
                  <div className="ld-math-copy">
                    <div className="ld-math-top"><span className="n">{pad(i)}</span><span className="ld-k">{k}</span></div>
                    <h3>{title}</h3>
                    <p>{d}</p>
                  </div>
                  <div className="ld-math-art" aria-hidden>{MATH_ART[i]}</div>
                </div>
              ))}
              <p className="ld-maths-foot">The numbers Jade learns from are checked by deterministic tools, not taken on trust. Jade is also being trained on a library of openly licensed standards and research on quantum security, and on measured results from real quantum hardware.</p>
            </div>
          </div>
        </section>

        {/* 6. Real quantum hardware */}
        <section className="ld-sec">
          <div className="ld-in">
            <div className="ld-head ld-rv">
              <div>
                <span className="ld-eyebrow">We tested the threat on real quantum hardware</span>
                <h2 className="ld-display">We ran the attacks on real quantum computers. <span className="soft">This is what happened.</span></h2>
              </div>
              <p>In December 2026 we ran small versions of Grover's and Shor's algorithms on two 156-qubit IBM quantum processors, using IBM's free Open Plan. A two-qubit Grover search found its target about 93% to 96% of the time. At four qubits, success fell to about 44% to 53%, against about 96% for a perfect machine. Shor's algorithm, asked to factor the number 15, did no better than chance on either processor.</p>
            </div>
            <div className="ld-hw ld-rv">
              <HardwareFigure />
              <div className="ld-hw-means">
                <div className="ld-hw-art" aria-hidden="true" />
                <div className="ld-hw-means-body">
                <span className="ld-k">What it means</span>
                <p>Today's quantum computers cannot break real encryption. That is not a reason to wait. Data copied today can be read once larger, error-corrected machines exist, and migration takes years. These measured results are part of what Jade learns from, so its explanations rest on evidence rather than headlines.</p>
                </div>
              </div>
            </div>
            <div className="ld-rv"><HardwareTable /></div>
            <p className="ld-hw-small ld-rv">Measured on 4 December 2026 on ibm_marrakesh and ibm_fez, 2,000 shots per circuit, single runs with and without error mitigation; results vary between runs. IBM and IBM Quantum are trademarks of IBM Corporation. Fahrenheit Research is not affiliated with or endorsed by IBM.</p>
          </div>
        </section>

        {/* 7. Free vs full */}
        <section className="ld-sec" id="reports">
          <div className="ld-in">
            <div className="ld-head single ld-rv">
              <div>
                <span className="ld-eyebrow">Reports</span>
                <h2 className="ld-display">Start free. Go deeper <span className="soft">when you are ready.</span></h2>
              </div>
            </div>
            <div className="ld-plans">
              <div className="ld-plan ld-rv" style={{ backgroundImage: `url(${ART}plan-free.jpg)` }}>
                <span className="ld-tag">Free audit</span>
                <div className="ld-plan-name"><b>Free audit</b><span>Free · no card</span></div>
                <div className="ld-plan-body">
                  <h3>Know where you stand</h3>
                  <ul>
                    <li><Check /><span>Readiness grade from A to F<small>Weighted by the severity of open findings. <a href="#method">How we grade</a></small></span></li>
                    <li><Check />Readiness score out of 100</li>
                    <li><Check />Your top three risks, in plain language</li>
                  </ul>
                  <a href={ACCESS} className="ld-btn primary lg">Request early access</a>
                </div>
              </div>
              <div className="ld-plan ld-rv" style={{ backgroundImage: `url(${ART}plan-full.jpg)` }}>
                <span className="ld-tag">Full report</span>
                <div className="ld-plan-name"><b>Full report</b><span>{price ? `${price.display} per scan` : "Paid · coming soon"}</span></div>
                <div className="ld-plan-body">
                  <h3>Everything your teams need to act</h3>
                  <ul>
                    <li><Check />Every finding with its location and explanation</li>
                    <li><Check />Cryptographic Bill of Materials (CBOM) in CycloneDX 1.6</li>
                    <li><Check />Library upgrade paths to quantum-safe versions</li>
                    <li><Check />Phased migration plan with suggested changes</li>
                    <li><Check />Board and engineering reports as PDF</li>
                  </ul>
                  {price
                    ? <a href="/app/" className="ld-btn outline lg">Get the full report<span aria-hidden> →</span></a>
                    : <span className="ld-btn outline lg soon" aria-disabled="true">Online payment coming soon</span>}
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* 8. FAQ */}
        <section className="ld-sec" id="faq">
          <div className="ld-in ld-faq-grid">
            <h2 className="ld-display ld-rv">Questions</h2>
            <div className="ld-faq ld-rv">
              {FAQ.map(([q, a]) => (
                <details key={q}><summary>{q}<span className="pm" aria-hidden /></summary><p>{a}</p></details>
              ))}
            </div>
          </div>
        </section>

        {/* 9. Final call to action */}
        <section className="ld-sec ld-last">
          <div className="ld-in">
            <div className="ld-final ld-rv">
              <Lockup size={28} />
              <span className="ld-eyebrow">New from FR <i>·</i> Post-quantum readiness audit</span>
              <h2 className="ld-display">See how ready you <span className="soft">are in a few minutes.</span></h2>
              <p>Jade gives readiness assessment and guidance only.</p>
              <div className="ld-cta">
                <a href={ACCESS} className="ld-btn cream lg">Request early access</a>
                <a href="#how" className="ld-btn ghost-light lg">See how it works</a>
              </div>
            </div>
          </div>
        </section>
      </main>

      <footer className="ld-foot">
        <div className="ld-in">
          <div className="ld-foot-top">
            <div className="ld-foot-brand">
              <h4>About</h4>
              <p>Jade is designed to find the cryptography a quantum computer could break in websites and code, so your teams can fix it first.</p>
              <span className="ld-foot-by">A product of <b>Fahrenheit Research</b></span>
            </div>
            <nav className="ld-foot-col" aria-label="Jade">
              <h4>Jade</h4>
              <a href="#how">How it works</a>
              <a href="#reports">Reports</a>
              <a href="#faq">Questions</a>
              <a href={ACCESS}>Request early access</a>
            </nav>
          </div>
          <div className="ld-foot-art" aria-hidden>
            <div className="ld-foot-mark"><JadeMark size={64} /><span>Jade</span></div>
          </div>
          <p className="ld-notice"><b>Readiness notice.</b> {NOTICE}</p>
          <div className="ld-foot-bottom">
            <span>© {new Date().getFullYear()} Fahrenheit Research</span>
            <span>Jade gives readiness assessment and guidance only.</span>
          </div>
        </div>
      </footer>
    </div>
  );
}

const Check = () => <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden><path d="M3 8.5 6.5 12 13 4.5" /></svg>;
const sv = { width: 22, height: 22, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", strokeWidth: 1.6, strokeLinecap: "round" as const, strokeLinejoin: "round" as const, "aria-hidden": true, className: "ic" };
function IconBank() { return <svg {...sv}><path d="M3 9.5 12 4l9 5.5M5 10v8M9.5 10v8M14.5 10v8M19 10v8M3 20h18" /></svg>; }
function IconHeart() { return <svg {...sv}><path d="M12 20s-7.5-4.6-7.5-10A4.2 4.2 0 0 1 12 7.6 4.2 4.2 0 0 1 19.5 10c0 5.4-7.5 10-7.5 10z" /><path d="M8.5 12.5h2l1-2 1.5 4 1-2h1.5" /></svg>; }
function IconKey() { return <svg {...sv}><circle cx="8" cy="15" r="4" /><path d="M11 12l8-8M16 7l2 2M14 9l2 2" /></svg>; }
function IconChat() { return <svg {...sv}><path d="M4 5h16v11H9l-5 4z" /><path d="M8 9.5h8M8 12.5h5" /></svg>; }
