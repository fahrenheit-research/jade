import { useEffect, useRef, useState } from "react";
import { api } from "../api";
import { Lockup } from "../components/brand";
import { I } from "../components/kit";
import { useJade } from "../store";

const N = 6;

export default function Lock() {
  const { setLocked } = useJade();
  const [d, setD] = useState<string[]>(Array(N).fill(""));
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const refs = useRef<(HTMLInputElement | null)[]>([]);
  useEffect(() => { refs.current[0]?.focus(); }, []);

  async function submit(pin: string) {
    setBusy(true); setErr("");
    try {
      await api.post("/api/auth", { pin });
      setLocked(false);
    } catch (e: any) {
      setErr(e.message || "That PIN is not right.");
      setD(Array(N).fill(""));
      refs.current[0]?.focus();
    } finally { setBusy(false); }
  }

  function put(i: number, v: string) {
    const digits = v.replace(/\D/g, "");
    if (!digits) { const n = [...d]; n[i] = ""; setD(n); return; }
    const n = [...d];
    for (let k = 0; k < digits.length && i + k < N; k++) n[i + k] = digits[k];
    setD(n);
    const next = Math.min(N - 1, i + digits.length);
    refs.current[next]?.focus();
    if (n.every((x) => x)) submit(n.join(""));
  }

  const filled = d.filter(Boolean).length;
  return (
    <div className="lock lock2">
      <div className="l">
        <Lockup />
        <div className="mid">
          <span className="dk-bdg b-ok lk-test"><I.flask />In testing</span>
          <h1>Sign in to the console</h1>
          <p className="lk-sub">Enter the six-digit PIN you were given.</p>
          <form className="lk-form" onSubmit={(e) => { e.preventDefault(); if (d.every((x) => x)) submit(d.join("")); }}>
            <div className="lk-fh"><label htmlFor="pin0"><I.lock />Access PIN</label><span aria-live="polite">{filled} of {N}</span></div>
            <div className={`pin ${err ? "bad" : ""}`}>
              {d.map((v, i) => (
                <input key={i} id={`pin${i}`} ref={(el) => { refs.current[i] = el; }} value={v} inputMode="numeric" autoComplete="one-time-code"
                  aria-label={`PIN digit ${i + 1}`} maxLength={N} disabled={busy}
                  onChange={(e) => put(i, e.target.value)}
                  onKeyDown={(e) => { if (e.key === "Backspace" && !d[i] && i > 0) refs.current[i - 1]?.focus(); }} />
              ))}
            </div>
            {err && <div className="lk-err" role="alert"><I.alert />{err}</div>}
            <button type="submit" className="btn dark lk-go" disabled={busy || filled < N}>{busy ? "Signing in" : "Sign in"}<I.arrow /></button>
            <p className="lk-note"><I.clock />Test deployment. Sessions last twelve hours.</p>
          </form>
        </div>
        <div className="lk-foot"><span><I.info />Jade gives readiness assessment and guidance only.</span><a href="/">About Jade<I.arrow /></a></div>
      </div>
      <div className="art" role="img" aria-label="Green waves" />
    </div>
  );
}
