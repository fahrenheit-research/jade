import { useEffect, useRef } from "react";
import { JadeMark, Lockup, Seal } from "../components/brand";
import { Icon } from "../components/ui";

const APP = "/app/";

/** Reveal sections as they scroll into view. Everything is visible at once under reduced motion or without IO. */
function useReveal() {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const root = ref.current;
    if (!root) return;
    const els = Array.from(root.querySelectorAll<HTMLElement>(".rv"));
    const reduce = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    if (reduce || !("IntersectionObserver" in window)) { els.forEach((e) => e.classList.add("in")); return; }
    const io = new IntersectionObserver((ents) => ents.forEach((en) => { if (en.isIntersecting) { en.target.classList.add("in"); io.unobserve(en.target); } }), { rootMargin: "0px 0px -8% 0px", threshold: 0.08 });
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

const DATES: [string, string, string][] = [
  ["1 January 2027", "US national security systems", "New purchases expected to support the new quantum-safe algorithms (NSA CNSA 2.0)."],
  ["After 2030", "Deprecated", "RSA and elliptic curve public-key algorithms deprecated under NIST guidance (NIST IR 8547)."],
  ["After 2035", "Disallowed", "The same algorithms disallowed under NIST guidance. 2035 is the overall US federal migration goal."],
];

const FAQ: [string, string][] = [
  ["What does Jade actually check?", "Jade looks for every place cryptography is used: in source code, configuration files, certificates and the libraries a project depends on. For a website it connects the way a browser does, checks which protocols, key exchanges and certificates it offers, and lists the certificates logged for the domain in public Certificate Transparency logs. Each finding is marked as quantum-vulnerable or not, ranked by risk, and given a suggested fix."],
  ["Do I have to share my source code?", "No. You can audit a public website or a public Git repository without sharing anything private. A private repository needs only a read-only access token, which is used once and never stored. If you upload a zip, it is read in a temporary space for that one request and deleted straight after. Teams that cannot share code at all can run Jade's command-line tool inside their own network: it writes a cryptographic bill of materials, and only that file is sent to Jade, and only if they choose."],
  ["Does a good grade mean my systems are approved?", "No. Jade gives readiness assessment and guidance only. A grade shows how prepared a system looks against published guidance, so your team can plan the work. It is not an approval, an audit opinion or a formal status of any kind."],
  ["When will quantum computers break today's encryption?", "Nobody can name the year. Published guidance plans for the transition to be well under way by 2030 and finished by 2035, because data stolen today can be stored and read later. That is why the work starts now rather than on the day a large quantum computer appears."],
  ["How long does an audit take?", "A website takes about twenty to thirty seconds and a software bill of materials a few seconds. A small repository or zip takes one to three minutes, and a very large repository several minutes, depending on its size and whether the model review is switched on. You see the grade as soon as the scan finishes."],
];

export default function Landing() {
  const ref = useReveal();
  useEffect(() => { document.title = "Jade · Post-quantum readiness"; }, []);
  return (
    <div className="lp" ref={ref}>
      <header className="lp-top">
        <div className="lp-in">
          <a href="/" className="lp-brand" aria-label="Jade home"><Lockup size={30} /></a>
          <nav className="lp-nav" aria-label="Sections">
            <a href="#how">How it works</a><a href="#reports">Reports</a><a href="#privacy">Privacy</a><a href="#faq">Questions</a>
          </nav>
          <a href={APP} className="btn primary">Start a free audit</a>
        </div>
      </header>

      <main>
        {/* 1. Hero */}
        <section className="lp-hero">
          <div className="lp-in lp-hero-grid">
            <div className="lp-hero-copy">
              <span className="eyebrow">Post-quantum readiness</span>
              <h1 className="rv">Find the encryption a quantum computer could break, and fix it first.</h1>
              <p className="lp-lead rv">Jade checks your website or code for the locks that future quantum computers will be able to open, gives you a clear readiness grade and shows you what to change first.</p>
              <div className="lp-cta rv">
                <a href={APP} className="btn primary lg">Start a free audit <Icon.arrow /></a>
                <a href="#how" className="btn ghost lg">See how it works</a>
              </div>
              <p className="lp-fine rv">Free readiness grade. Access is by PIN while Jade is in testing.</p>
            </div>
            <div className="lp-hero-art rv" aria-hidden>
              <div className="lp-sample">
                <div className="lp-sample-head"><JadeMark size={22} /><span className="eyebrow plain">Readiness grade</span></div>
                <div className="lp-sample-body">
                  <Seal grade="C" size={128} stamp />
                  <div>
                    <div className="lp-sample-score"><b>62</b><span>/100</span></div>
                    <p>Partly ready. The quick wins are worth doing now.</p>
                  </div>
                </div>
                <div className="lp-sample-scale">{["A", "B", "C", "D", "E", "F"].map((g) => <span key={g} className={g === "C" ? "on" : ""}>{g}</span>)}</div>
                <div className="lp-sample-rows">
                  <div><span className="dot hi" />RSA 2048 key exchange on the payments API</div>
                  <div><span className="dot mid" />Certificate signed with ECDSA P-256</div>
                  <div><span className="dot lo" />TLS 1.3 already enabled</div>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* 2. The problem */}
        <section className="lp-sec">
          <div className="lp-in">
            <div className="lp-head rv">
              <span className="eyebrow">The problem</span>
              <h2>The locks that protect the internet will not hold for ever.</h2>
              <p>Almost everything private online is protected by two families of mathematical locks, called RSA and elliptic curve cryptography. Today they are very hard to break. A large enough quantum computer will be able to open them.</p>
            </div>
            <div className="lp-tiles">
              {LOCKS.map(([ic, t, d], i) => (
                <div key={t} className="lp-tile rv" style={{ transitionDelay: `${i * 60}ms` }}>
                  <span className="lp-ic">{ic}</span><h3>{t}</h3><p>{d}</p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* 3. Why act now */}
        <section className="lp-sec lp-cream">
          <div className="lp-in lp-two">
            <div className="lp-head rv">
              <span className="eyebrow">Why act now</span>
              <h2>Harvest now, decrypt later.</h2>
              <p>Attackers do not need a quantum computer today. They can copy encrypted data now, store it, and read it later once the locks can be opened. Records that must stay private for ten years or more are already exposed.</p>
              <p>Changing the cryptography in a real organisation takes years, which is why governments have published dates to plan against.</p>
            </div>
            <div className="lp-dates rv">
              {DATES.map(([d, k, t]) => (
                <div key={d} className="lp-date"><span className="d num">{d}</span><div><b>{k}</b><p>{t}</p></div></div>
              ))}
              <p className="lp-fine">Published guidance, shown to help plan the work. <a href="https://csrc.nist.gov/pubs/ir/8547/final" target="_blank" rel="noreferrer">Read NIST IR 8547</a>.</p>
            </div>
          </div>
        </section>

        {/* 4. How it works */}
        <section className="lp-sec" id="how">
          <div className="lp-in">
            <div className="lp-head rv">
              <span className="eyebrow">How Jade works</span>
              <h2>Three steps from unknown to a plan.</h2>
            </div>
            <ol className="lp-steps">
              {([
                ["Point it at your system", "A website address, a Git repository (public, or private with a read-only token), a zip of your code or a software bill of materials (SBOM)."],
                ["Jade finds every use of cryptography", "Keys, certificates, protocols, algorithms and the libraries behind them, in code, configuration and live connections."],
                ["Get a grade and a migration plan", "A readiness grade from A to F, the risks ranked by impact, and a phased plan with suggested fixes."],
              ] as [string, string][]).map(([t, d], i) => (
                <li key={t} className="lp-step rv" style={{ transitionDelay: `${i * 80}ms` }}>
                  <span className="n num">{String(i + 1).padStart(2, "0")}</span><h3>{t}</h3><p>{d}</p>
                </li>
              ))}
            </ol>
            <div className="lp-model rv">
              <JadeMark size={28} />
              <p>The analysis is done by <b>Fahrenheit Research's homegrown security model</b>, working alongside a fast rule engine that keeps the measured facts, such as algorithm and key size, exactly as found.</p>
            </div>
          </div>
        </section>

        {/* 5. Free vs full */}
        <section className="lp-sec lp-cream" id="reports">
          <div className="lp-in">
            <div className="lp-head rv">
              <span className="eyebrow">Reports</span>
              <h2>Start free. Go deeper when you are ready.</h2>
            </div>
            <div className="lp-plans">
              <div className="lp-plan rv">
                <span className="lp-tag">Free audit</span>
                <h3>Know where you stand</h3>
                <ul>
                  <li><Check />Readiness grade from A to F</li>
                  <li><Check />Readiness score out of 100</li>
                  <li><Check />Your top three risks, in plain language</li>
                </ul>
                <a href={APP} className="btn primary">Start a free audit <Icon.arrow /></a>
              </div>
              <div className="lp-plan full rv">
                <span className="lp-tag">Full report</span>
                <h3>Everything your teams need to act</h3>
                <ul>
                  <li><Check />Every finding, with location and explanation</li>
                  <li><Check />Jade model analysis: its own findings, CBOM and risk ranking</li>
                  <li><Check />Cryptographic bill of materials (CBOM)</li>
                  <li><Check />Library upgrade path to quantum-safe versions</li>
                  <li><Check />Phased migration plan with suggested fixes</li>
                  <li><Check />Board and engineering reports as PDF</li>
                </ul>
                <span className="btn soon" aria-disabled="true">Jade Pro: test-mode checkout in the beta</span>
              </div>
            </div>
          </div>
        </section>

        {/* 6. Privacy */}
        <section className="lp-sec" id="privacy">
          <div className="lp-in">
            <div className="lp-head rv">
              <span className="eyebrow">Privacy</span>
              <h2>Your code stays yours.</h2>
            </div>
            <div className="lp-tiles three">
              {([
                [<IconTimer />, "Read, then deleted", "Code is read in a temporary space for one request and deleted as soon as the scan ends. Results are kept in your browser, not on our servers."],
                [<IconShield />, "Private keys never read", "Jade notes that a key file exists and how it is protected, but never opens or stores the secret inside it."],
                [<IconServer />, "A local option", "Teams that cannot share code can run Jade's command-line tool inside their own network. Only the cryptographic bill of materials it writes is sent for a grade, and only if they choose."],
              ] as [JSX.Element, string, string][]).map(([ic, t, d], i) => (
                <div key={t} className="lp-tile rv" style={{ transitionDelay: `${i * 60}ms` }}><span className="lp-ic">{ic}</span><h3>{t}</h3><p>{d}</p></div>
              ))}
            </div>
          </div>
        </section>

        {/* 7. FAQ */}
        <section className="lp-sec lp-cream" id="faq">
          <div className="lp-in lp-two">
            <div className="lp-head rv">
              <span className="eyebrow">Questions</span>
              <h2>Common questions.</h2>
            </div>
            <div className="lp-faq rv">
              {FAQ.map(([q, a]) => (
                <details key={q}><summary>{q}<span className="pm" aria-hidden /></summary><p>{a}</p></details>
              ))}
            </div>
          </div>
        </section>

        <section className="lp-final">
          <div className="lp-in lp-final-in rv">
            <h2>See how ready you are in a few minutes.</h2>
            <a href={APP} className="btn primary lg">Start a free audit <Icon.arrow /></a>
            <p>Jade gives readiness assessment and guidance only.</p>
          </div>
        </section>
      </main>

      <footer className="lp-foot"><div className="lp-in"><Lockup size={22} /><span>Fahrenheit Research</span></div></footer>
    </div>
  );
}

const Check = () => <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden><path d="M3 8.5 6.5 12 13 4.5" /></svg>;
const sv = { width: 22, height: 22, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", strokeWidth: 1.6, strokeLinecap: "round" as const, strokeLinejoin: "round" as const, "aria-hidden": true };
function IconBank() { return <svg {...sv}><path d="M3 9.5 12 4l9 5.5M5 10v8M9.5 10v8M14.5 10v8M19 10v8M3 20h18" /></svg>; }
function IconHeart() { return <svg {...sv}><path d="M12 20s-7.5-4.6-7.5-10A4.2 4.2 0 0 1 12 7.6 4.2 4.2 0 0 1 19.5 10c0 5.4-7.5 10-7.5 10z" /><path d="M8.5 12.5h2l1-2 1.5 4 1-2h1.5" /></svg>; }
function IconKey() { return <svg {...sv}><circle cx="8" cy="15" r="4" /><path d="M11 12l8-8M16 7l2 2M14 9l2 2" /></svg>; }
function IconChat() { return <svg {...sv}><path d="M4 5h16v11H9l-5 4z" /><path d="M8 9.5h8M8 12.5h5" /></svg>; }
function IconTimer() { return <svg {...sv}><circle cx="12" cy="13" r="7.5" /><path d="M12 9v4l2.5 2M9.5 3h5" /></svg>; }
function IconShield() { return <svg {...sv}><path d="M12 3 19 6v5.5c0 4.4-3 7.8-7 9.5-4-1.7-7-5.1-7-9.5V6z" /><path d="M9 12l2 2 4-4" /></svg>; }
function IconServer() { return <svg {...sv}><rect x="4" y="4" width="16" height="7" rx="1.5" /><rect x="4" y="13" width="16" height="7" rx="1.5" /><path d="M8 7.5h.01M8 16.5h.01" /></svg>; }
