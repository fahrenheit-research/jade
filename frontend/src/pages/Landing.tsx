import { useEffect, useRef } from "react";
import "@fontsource/manrope/300.css";
import "./landing.css";
import { JadeMark, Lockup } from "../components/brand";

const APP = "/app/";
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
  ["date-2027.jpg", "1 January 2027", "US national security systems", "New purchases expected to support the new quantum-safe algorithms (NSA CNSA 2.0)."],
  ["date-2030.jpg", "After 2030", "Deprecated", "RSA and elliptic curve public-key algorithms deprecated under NIST guidance (NIST IR 8547)."],
  ["date-2035.jpg", "After 2035", "Disallowed", "The same algorithms disallowed under NIST guidance. 2035 is the overall US federal migration goal."],
];

const STEPS: [string, string][] = [
  ["Point it at your system", "A website address, a Git repository (public, or private with a read-only token), a zip of your code or a software bill of materials (SBOM)."],
  ["Jade finds every use of cryptography", "Keys, certificates, protocols, algorithms and the libraries behind them, in code, configuration and live connections."],
  ["Get a grade and a migration plan", "A readiness grade from A to F, the risks ranked by impact, and a phased plan with suggested fixes."],
];

const FAQ: [string, string][] = [
  ["What does Jade actually check?", "Jade looks for every place cryptography is used: in source code, configuration files, certificates and the libraries a project depends on. For a website it connects the way a browser does, checks which protocols, key exchanges and certificates it offers, and lists the certificates logged for the domain in public Certificate Transparency logs. Each finding is marked as quantum-vulnerable or not, ranked by risk, and given a suggested fix."],
  ["Do I have to share my source code?", "No. You can audit a public website or a public Git repository without sharing anything private. A private repository needs only a read-only access token, which is used once and never stored. If you upload a zip, it is read in a temporary space for that one request and deleted straight after. Teams that cannot share code at all can run Jade's command-line tool inside their own network: it writes a cryptographic bill of materials, and only that file is sent to Jade, and only if they choose."],
  ["Does a good grade mean my systems are approved?", "No. Jade gives readiness assessment and guidance only. A grade shows how prepared a system looks against published guidance, so your team can plan the work. It is not an approval, an audit opinion or a formal status of any kind."],
  ["When will quantum computers break today's encryption?", "Nobody can name the year. Published guidance plans for the transition to be well under way by 2030 and finished by 2035, because data stolen today can be stored and read later. That is why the work starts now rather than on the day a large quantum computer appears."],
  ["How long does an audit take?", "A website takes about twenty to thirty seconds and a software bill of materials a few seconds. A small repository or zip takes one to three minutes, and a very large repository several minutes, depending on its size and whether the model review is switched on. You see the grade as soon as the scan finishes."],
];

const pad = (i: number) => String(i + 1).padStart(2, "0");

export default function Landing() {
  const ref = useReveal();
  useEffect(() => { document.title = "Jade · Post-quantum readiness"; }, []);
  return (
    <div className="ld" ref={ref}>
      <header className="ld-top">
        <div className="ld-in">
          <a href="/" className="ld-brand" aria-label="Jade home"><Lockup size={30} /></a>
          <nav className="ld-nav" aria-label="Sections">
            <a href="#how">How it works</a><a href="#reports">Reports</a><a href="#faq">Questions</a>
          </nav>
          <a href={APP} className="ld-btn primary">Start a free audit</a>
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
                <p className="ld-lead">Jade checks your website or code for the locks that future quantum computers will be able to open, gives you a clear readiness grade and shows you what to change first.</p>
                <div className="ld-cta">
                  <a href={APP} className="ld-btn primary lg">Start a free audit</a>
                  <a href="#how" className="ld-btn outline lg">See how it works</a>
                </div>
                <p className="ld-fine">Free readiness grade. Access is by PIN while Jade is in testing.</p>
              </div>
            </div>
          </div>
        </section>

        {/* 2. The problem */}
        <section className="ld-sec">
          <div className="ld-in">
            <div className="ld-head ld-rv">
              <div>
                <span className="ld-eyebrow">The problem</span>
                <h2 className="ld-display">The locks that protect the <span className="soft">internet will not hold for ever.</span></h2>
              </div>
              <p>Almost everything private online is protected by two families of mathematical locks, called RSA and elliptic curve cryptography. Today they are very hard to break. A large enough quantum computer will be able to open them.</p>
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
            <p className="ld-caption">Demo values. Sample scan of a fictional system.</p>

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
                <p>Attackers do not need a quantum computer today. They can copy encrypted data now, store it, and read it later once the locks can be opened. Records that must stay private for ten years or more are already exposed.</p>
              </div>
            </div>
            <div className="ld-dates">
              {DATES.map(([img, d, k, t]) => (
                <div key={d} className="ld-date ld-rv">
                  <img src={ART + img} alt="" loading="lazy" />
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
                <h2 className="ld-display">Three steps from <span className="soft">unknown to a plan.</span></h2>
              </div>
            </div>
            <ol className="ld-steps ld-rv" style={{ backgroundImage: `url(${ART}steps-band.jpg)` }}>
              {STEPS.map(([t, d], i) => (
                <li key={t}><span className="n">{pad(i)}</span><h3>{t}</h3><p>{d}</p></li>
              ))}
            </ol>
            <div className="ld-model ld-rv">
              <JadeMark size={24} />
              <p>The analysis is done by <b>Fahrenheit Research's homegrown security model</b>, working alongside a fast rule engine that keeps the measured facts, such as algorithm and key size, exactly as found.</p>
            </div>
          </div>
        </section>

        {/* 5. Free vs full */}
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
                    <li><Check />Readiness grade from A to F</li>
                    <li><Check />Readiness score out of 100</li>
                    <li><Check />Your top three risks, in plain language</li>
                  </ul>
                  <a href={APP} className="ld-btn primary lg">Start a free audit</a>
                </div>
              </div>
              <div className="ld-plan ld-rv" style={{ backgroundImage: `url(${ART}plan-full.jpg)` }}>
                <span className="ld-tag">Full report</span>
                <div className="ld-plan-name"><b>Full report</b><span>Paid · coming soon</span></div>
                <div className="ld-plan-body">
                  <h3>Everything your teams need to act</h3>
                  <ul>
                    <li><Check />Every finding, with location and explanation</li>
                    <li><Check />Cryptographic bill of materials (CBOM)</li>
                    <li><Check />Library upgrade path to quantum-safe versions</li>
                    <li><Check />Phased migration plan with suggested fixes</li>
                    <li><Check />Board and engineering reports as PDF</li>
                  </ul>
                  <span className="ld-btn outline lg soon" aria-disabled="true">Online payment coming soon</span>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* 6. FAQ */}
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

        {/* 7. Final call to action */}
        <section className="ld-sec ld-last">
          <div className="ld-in">
            <div className="ld-final ld-rv">
              <Lockup size={28} />
              <span className="ld-eyebrow">New from FR <i>·</i> Post-quantum readiness audit</span>
              <h2 className="ld-display">See how ready you <span className="soft">are in a few minutes.</span></h2>
              <p>Jade gives readiness assessment and guidance only.</p>
              <div className="ld-cta">
                <a href={APP} className="ld-btn cream lg">Start a free audit</a>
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
              <p>Post-quantum readiness audits for websites and code. Find the cryptography a quantum computer could break, and fix it first.</p>
              <span className="ld-foot-by">A product of <b>Fahrenheit Research</b></span>
            </div>
            <nav className="ld-foot-col" aria-label="Jade">
              <h4>Jade</h4>
              <a href="#how">How it works</a>
              <a href="#reports">Reports</a>
              <a href="#faq">Questions</a>
              <a href={APP}>Start a free audit</a>
            </nav>
          </div>
          <div className="ld-foot-art" aria-hidden>
            <div className="ld-foot-mark"><JadeMark size={64} /><span>Jade</span></div>
          </div>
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
