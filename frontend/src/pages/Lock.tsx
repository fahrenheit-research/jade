import { useEffect, useRef, useState } from "react";
import { api } from "../api";
import { Lockup } from "../components/brand";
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

  return (
    <div className="lock">
      <div className="l">
        <Lockup />
        <div className="mid">
          <span className="eyebrow">Post-quantum readiness</span>
          <h1>Find the cryptography a quantum computer could break.</h1>
                    <p className="muted" style={{ fontSize: 16, maxWidth: 460 }}>
            Jade reads code, configuration and certificates, builds a cryptographic bill of materials, ranks the risk and writes a migration plan.
          </p>
          <form onSubmit={(e) => { e.preventDefault(); if (d.every((x) => x)) submit(d.join("")); }} style={{ display: "grid", gap: 12, marginTop: 8 }}>
            <label className="small" style={{ fontWeight: 700, color: "var(--carbon)" }} htmlFor="pin0">Enter the access PIN</label>
            <div className={`pin ${err ? "bad" : ""}`}>
              {d.map((v, i) => (
                <input key={i} id={`pin${i}`} ref={(el) => { refs.current[i] = el; }} value={v} inputMode="numeric" autoComplete="one-time-code"
                  aria-label={`PIN digit ${i + 1}`} maxLength={N} disabled={busy}
                  onChange={(e) => put(i, e.target.value)}
                  onKeyDown={(e) => { if (e.key === "Backspace" && !d[i] && i > 0) refs.current[i - 1]?.focus(); }} />
              ))}
            </div>
            {err && <div className="notice err small" role="alert">{err}</div>}
          </form>
          <p className="xs muted">Test deployment. PIN protected, and each session lasts twelve hours. Jade gives readiness assessment and guidance only.</p>
        </div>
        <div className="row xs muted" style={{ justifyContent: "space-between" }}><a href="/">About Jade</a><span>Fahrenheit Research</span></div>
      </div>
      <div className="art" role="img" aria-label="Halftone seigaiha waves under a rising sun">
        <div className="cap">
          <span className="chip dark">Console</span>
          <span className="vlabel" style={{ color: "#2A1A0E" }}>Readiness</span>
        </div>
      </div>
    </div>
  );
}
