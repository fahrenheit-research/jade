import { useEffect, useRef } from "react";
import "@fontsource/manrope/300.css";
import "./landing.css";
import { JadeMark, Lockup } from "../components/brand";

const APP = "/app/";
/** Early access opens the console, which asks for a tester PIN while Jade is in testing. */
const ACCESS = APP;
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

const MATHS: [string, string, string][] = [
  ["Shor's algorithm", "Public key", "Shor's algorithm threatens RSA and elliptic curve keys."],
  ["Grover's algorithm", "Symmetric keys and hashes", "Grover's algorithm weakens symmetric keys and hashes, which is why AES-256 and SHA-384 are the safer choices."],
  ["Mosca's inequality", "Urgency", "Urgency is estimated by comparing how long your data must stay secret and how long migration will take against expected quantum timelines, an approach known as Mosca's inequality."],
];

const FAQ: [string, string][] = [
  ["What does Jade check?", "Jade looks for public key algorithms, key sizes, certificates, protocols and cryptographic libraries in code, configuration files, infrastructure as code and live endpoints, and flags those at risk from quantum computing or already weak today."],
  ["Do I have to share my source code?", "No. A website scan needs only an address. For a code review you choose what to share, and Jade is being built to process code once and then delete it."],
  ["Does a good grade mean my systems are approved?", "No. The grade is a readiness indicator to help you plan. It is not a certification, audit or compliance attestation."],
  ["When will quantum computers break today's encryption?", "Nobody knows for certain. Today's quantum computers are far too small. Published research in 2025 estimated that RSA-2048 could be broken with fewer than one million error-prone qubits in under a week, and standards bodies have set 2030 and 2035 as planning dates. Data that must stay secret for years should be protected now."],
  ["How long does an audit take?", "A website check takes a few minutes. A code review depends on the size of the repository."],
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
                <p>Attackers do not need a quantum computer today. They can copy encrypted data now, store it, and read it later once the locks can be opened. Records that must stay private for ten years or more may already be exposed.</p>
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
            <div className="ld-cols three">
              {MATHS.map(([t, k, d], i) => (
                <div key={t} className="ld-col ld-rv">
                  <div className="ld-col-top"><span className="n">{pad(i)}</span><span className="ld-k">{k}</span></div>
                  <h3>{t}</h3><p>{d}</p>
                </div>
              ))}
            </div>
            <p className="ld-note ld-rv">The numbers Jade learns from are checked by deterministic tools, not taken on trust.</p>
          </div>
        </section>

        {/* 6. Free vs full */}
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
                <div className="ld-plan-name"><b>Free audit</b><span>Free · early access</span></div>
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
                <div className="ld-plan-name"><b>Full report</b><span>Paid · coming soon</span></div>
                <div className="ld-plan-body">
                  <h3>Everything your teams need to act</h3>
                  <ul>
                    <li><Check />Every finding with its location and explanation</li>
                    <li><Check />Cryptographic Bill of Materials (CBOM) in CycloneDX 1.6</li>
                    <li><Check />Library upgrade paths to quantum-safe versions</li>
                    <li><Check />Phased migration plan with suggested changes</li>
                    <li><Check />Board and engineering reports as PDF</li>
                  </ul>
                  <span className="ld-btn outline lg soon" aria-disabled="true">Online payment coming soon</span>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* 7. FAQ */}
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

        {/* 8. Final call to action */}
        <section className="ld-sec ld-last">
          <div className="ld-in">
            <div className="ld-final ld-rv">
              <Lockup size={28} />
              <span className="ld-eyebrow">New from FR <i>·</i> Post-quantum readiness audit</span>
              <h2 className="ld-display">See how ready you <span className="soft">are in a few minutes.</span></h2>
              <p>Jade is in testing. Grades and findings support planning and should be reviewed by qualified security professionals.</p>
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
            <span>Readiness guidance only. Not a certification.</span>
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
