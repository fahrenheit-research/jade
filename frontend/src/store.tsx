import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import { MOCK_PRICE, MOCK_SESSION_PREFIX, mockPayActive, setMockPayActive, sleep } from "./mockpay";
import { api, Bundle, CheckoutPrice, Derived, Entitlement, importBom, Info, LockedError, openFull, PaywallError, PlanData, postDownload, ResultEvent, ResultRec, saveBlob, ScanBody, ScanEvent, setUnlockToken, Status, streamScan, SystemRow, Timelines } from "./api";
import { kv } from "./idb";

export interface ScanState {
  running: boolean; name: string; phase: string; files_found: number; files_scanned: number; candidates: number; reviewed: number;
  findings: number; elapsed: number; model: string | null; log: { t: number; msg: string }[]; error: string; useModel: boolean; kind?: "site" | "repo" | "git" | "bom";
}
const IDLE: ScanState = { running: false, name: "", phase: "", files_found: 0, files_scanned: 0, candidates: 0, reviewed: 0, findings: 0, elapsed: 0, model: null, log: [], error: "", useModel: true };

/** How many past scans this browser keeps (with their full results) for the start page list. */
const RECENT_KEEP = 30;

export interface Recent { id: string; name: string; created_at: number; grade?: string; score?: number; findings: number; model: string | null; locked?: boolean }

interface Ctx {
  info: Info | null; locked: boolean | null; setLocked: (v: boolean) => void; refreshInfo: () => void;
  hydrated: boolean; bundle: Bundle | null; derived: Derived | null; deriving: boolean; deriveErr: string | null; retryDerive: () => void; recent: Recent[];
  /** The result on screen: free view and sealed blob. `bundle` is set only once the full view is unlocked (or in dev mode). */
  rec: ResultRec | null; unlocked: boolean; teamUnlock: (pin: string) => Promise<void>;
  /** Paying for this one scan. `payState` drives the button while the buyer is away at Stripe. */
  payments: boolean; teamUnlockOn: boolean; price: CheckoutPrice | null;
  payState: "" | "starting" | "confirming"; buyUnlock: () => Promise<void>;
  scan: ScanState; startScan: (opts: { source: "sample" | "upload" | "site" | "git" | "sbom" | "cbom"; sample?: string; sampleName?: string; target?: string; url?: string; ref?: string; token?: string; username?: string; file?: Blob; fileName?: string; useModel: boolean }) => Promise<boolean>;
  timelines: Timelines | null;
  setStatus: (ids: string[], status: Status, reason?: string | null) => void;
  setSystem: (name: string, patch: Partial<SystemRow>) => void;
  setYears: (y: number) => void;
  regeneratePlan: (useModel: boolean) => Promise<void>;
  report: (kind: "board" | "engineering") => Promise<string>;
  cbom: () => Promise<string>;
  openRecent: (id: string) => Promise<void>;
  forget: () => Promise<void>;
  toast: string; say: (m: string) => void;
}

const C = createContext<Ctx>(null as unknown as Ctx);
export const useJade = () => useContext(C);

/** The bundle without source lines: what the server needs to recompute anything. */
export const lean = (b: Bundle) => { const { sources: _s, ...rest } = b; return rest; };

export function JadeProvider({ children }: { children: React.ReactNode }) {
  const [info, setInfo] = useState<Info | null>(null);
  const [locked, setLocked] = useState<boolean | null>(null);
  const [bundle, setBundle] = useState<Bundle | null>(null);
  const [rec, setRec] = useState<ResultRec | null>(null);
  const [derived, setDerived] = useState<Derived | null>(null);
  const [deriveErr, setDeriveErr] = useState<string | null>(null);
  const [deriveTick, setDeriveTick] = useState(0);
  const retryDerive = useCallback(() => setDeriveTick((x) => x + 1), []);
  const [deriving, setDeriving] = useState(false);
  const [recent, setRecent] = useState<Recent[]>([]);
  const [hydrated, setHydrated] = useState(false);
  const [scan, setScan] = useState<ScanState>(IDLE);
  const [toast, setToast] = useState("");
  const [timelines, setTimelines] = useState<Timelines | null>(null);
  const [payments, setPayments] = useState(false);
  const [teamUnlockOn, setTeamUnlockOn] = useState(false);
  const [price, setPrice] = useState<CheckoutPrice | null>(null);
  const [payState, setPayState] = useState<"" | "starting" | "confirming">("");
  const derivedFor = useRef(0);

  const say = useCallback((m: string) => { setToast(m); window.setTimeout(() => setToast((t) => (t === m ? "" : t)), 3600); }, []);

  const refreshInfo = useCallback(() => { api.get<Info>("/api/hosted/info").then(setInfo).catch(() => {}); }, []);

  useEffect(() => {
    api.get<{ locked: boolean }>("/api/auth").then((r) => setLocked(r.locked)).catch(() => setLocked(true));
    const onLock = () => setLocked(true);
    window.addEventListener("jade:locked", onLock);
    return () => window.removeEventListener("jade:locked", onLock);
  }, []);

  useEffect(() => {
    if (locked !== false) return;
    refreshInfo();
    api.get<Timelines>("/api/hosted/timelines").then(setTimelines).catch(() => {});
    api.get<Entitlement>("/api/hosted/entitlement").then((e) => {
      setMockPayActive(!e.payments && e.mode === "enforced"); // TEMPORARY local mock, see mockpay.ts
      setPayments(!!e.payments || mockPayActive); setTeamUnlockOn(!!e.team_unlock);
      if (e.payments) api.get<CheckoutPrice>("/api/hosted/checkout/price").then(setPrice).catch(() => {});
      else if (mockPayActive) setPrice(MOCK_PRICE);
    }).catch(() => {});
    (async () => {
      const id = await kv.get<string>("current_id");
      const recents = (await kv.get<Recent[]>("recent")) || [];
      setRecent(recents);
      if (id && !rec && !bundle) await load(id);
      else if (!id && !bundle) { const cur = await kv.get<Bundle>("current"); if (cur) setBundle(cur); } // results saved before v6
      setHydrated(true);
    })();
  }, [locked]);

  // Recompute risk and inventory on the server whenever the bundle changes. A request that fails or
  // hangs is retried once, then reported, so the results pages never sit on a loading state for good.
  useEffect(() => {
    if (!bundle || locked) return;
    const n = ++derivedFor.current;
    setDeriving(true); setDeriveErr(null);
    const attempt = (left: number): Promise<void> =>
      withTimeout(fullAction<Derived>("derive", bundle, rec), DERIVE_TIMEOUT_MS)
        .then((d) => { if (n === derivedFor.current) setDerived(d); })
        .catch((e) => {
          if (n !== derivedFor.current || e instanceof LockedError) return;
          if (e instanceof PaywallError) { setDeriveErr(e.message); return; }
          if (left > 0) return new Promise<void>((r) => window.setTimeout(r, 1200)).then(() => (n === derivedFor.current ? attempt(left - 1) : undefined));
          setDeriveErr(e instanceof TypeError ? "Jade could not reach the server. Check that it is running, then try again." : e.message || "The results could not be worked out.");
        });
    const t = window.setTimeout(() => { attempt(1).finally(() => { if (n === derivedFor.current) setDeriving(false); }); }, 250);
    return () => window.clearTimeout(t);
  }, [bundle, locked, deriveTick]);

  useEffect(() => { setUnlockToken(rec?.token); }, [rec]);

  async function load(id: string) {
    const r = await kv.get<ResultRec>(`rec:${id}`);
    const b = await kv.get<Bundle>(`bundle:${id}`);
    if (!r && !b) return false;
    setRec(r || null); setUnlockToken(r?.token);
    setBundle(b || null);
    await kv.set("current_id", id);
    return true;
  }

  const addRecent = useCallback(async (entry: Recent) => {
    const prev = ((await kv.get<Recent[]>("recent")) || []).filter((r) => r.id !== entry.id);
    const next = [entry, ...prev];
    for (const old of next.slice(RECENT_KEEP)) { await kv.del(`bundle:${old.id}`); await kv.del(`rec:${old.id}`); }
    await kv.set("recent", next.slice(0, RECENT_KEEP));
    setRecent(next.slice(0, RECENT_KEEP));
  }, []);

  const persist = useCallback(async (b: Bundle, grade?: string, score?: number) => {
    await kv.set("current_id", b.scan.id);
    await kv.set(`bundle:${b.scan.id}`, b);
    const entry: Recent = { id: b.scan.id, name: b.project.name, created_at: b.created_at, grade, score, findings: b.findings.filter((f) => f.status !== "rejected").length, model: b.scan.model_used ? b.scan.model_name : null };
    const prev = ((await kv.get<Recent[]>("recent")) || []).filter((r) => r.id !== b.scan.id);
    const next = [entry, ...prev];
    for (const old of next.slice(RECENT_KEEP)) { await kv.del(`bundle:${old.id}`); await kv.del(`rec:${old.id}`); }
    await kv.set("recent", next.slice(0, RECENT_KEEP));
    setRecent(next.slice(0, RECENT_KEEP));
  }, []);

  useEffect(() => { // keep the grade on the recent list once it is known
    if (bundle && derived) persist(bundle, bundle.site?.grade ?? derived.risk.readiness.grade, bundle.site?.score ?? derived.risk.readiness.score);
  }, [derived]);

  const update = useCallback((fn: (b: Bundle) => Bundle) => {
    setBundle((b) => { if (!b) return b; const nb = fn(b); kv.set(`bundle:${nb.scan.id}`, nb); return nb; });
  }, []);

  /** Take a result event (scan or import): keep the free view and sealed blob; keep the bundle only when the server sent it. */
  const accept = useCallback(async (ev: ResultEvent, label: string) => {
    if (!ev.free && !ev.bundle) throw new Error("The scan ended without a result.");
    const id = ev.free?.scan_id || ev.bundle!.scan.id;
    const r: ResultRec | null = ev.free && ev.sealed ? { scan_id: id, free: ev.free, sealed: ev.sealed, token: null, mode: ev.entitlement?.mode || (ev.bundle ? "dev" : "enforced"), created_at: Date.now() / 1000 } : null;
    setDerived(null);
    setRec(r); setUnlockToken(null);
    setBundle(ev.bundle || null);
    if (r) await kv.set(`rec:${id}`, r);
    if (ev.bundle) await kv.set(`bundle:${id}`, ev.bundle); else await kv.del(`bundle:${id}`);
    await kv.set("current_id", id);
    const f = ev.free;
    await addRecent({ id, name: f?.scope.name || ev.bundle?.project.name || label, created_at: ev.bundle?.created_at || Date.now() / 1000, grade: f?.grade, score: f?.score,
      findings: f?.scope.findings ?? ev.bundle?.findings.length ?? 0, model: f?.scope.model_used ? "model" : null, locked: !ev.bundle });
  }, [addRecent]);

  const startScan: Ctx["startScan"] = async ({ source, sample, sampleName, target, url, ref, token, username, file, fileName, useModel }) => {
    const label = source === "site" ? `${target} (website)` : source === "git" ? (url || "").replace(/^https?:\/\//, "") : source === "sample" ? (sampleName || "Northwind Ledger (sample)") : (fileName || "Upload").replace(/\.zip$/i, "");
    const kind = source === "site" ? "site" : source === "git" ? "git" : source === "sbom" || source === "cbom" ? "bom" : "repo";
    setScan({ ...IDLE, running: true, useModel, phase: source === "git" ? "fetching" : source === "sbom" || source === "cbom" ? "prepass" : "walking", name: label, kind });
    const t0 = Date.now();
    try {
      let ev: ResultEvent;
      if (source === "sbom" || source === "cbom") {
        ev = await importBom(file!, fileName || "bom.json", source);
      } else {
        let form: ScanBody;
        if (source === "site") form = { target: target || "", use_model: useModel };
        else if (source === "git") form = { url: url || "", ref: ref || undefined, use_model: useModel, ...(token ? { token } : {}), ...(token && username ? { username } : {}) };
        else {
          form = new FormData();
          form.set("source", source);
          form.set("use_model", String(useModel));
          if (sample) form.set("sample", sample);
          if (file) form.set("file", file, fileName || "upload.zip");
        }
        ev = await streamScan(form, (e: ScanEvent) => {
          setScan((s) => {
            const n = { ...s, elapsed: e.elapsed ?? s.elapsed };
            if (e.type === "start") { n.name = e.name; n.model = e.model; }
            if (e.type === "progress") {
              for (const k of ["phase", "files_found", "files_scanned", "candidates", "reviewed", "findings"] as const) if (e[k] !== undefined) (n as any)[k] = e[k];
              if (e.log) n.log = [...s.log, { t: e.elapsed ?? 0, msg: e.log }].slice(-60);
            }
            return n;
          });
        });
      }
      await accept(ev, label);
      setScan((s) => ({ ...s, running: false, phase: "done", elapsed: s.elapsed || (Date.now() - t0) / 1000 }));
      return true;
    } catch (e: any) {
      setScan((s) => ({ ...s, running: false, error: e.message || String(e) }));
      return false;
    }
  };

  /** Open the sealed result for `scanId` with a token minted for it, and keep both.
   *
   * The scan is looked up in this browser rather than taken from `rec`, because coming back from
   * Stripe the buyer may well have a different result on screen, or none loaded yet. */
  const applyToken = async (scanId: string, token: string) => {
    const target = rec && rec.scan_id === scanId ? rec : await kv.get<ResultRec>(`rec:${scanId}`);
    if (!target) throw new Error("That scan is no longer stored in this browser.");
    const b = await openFull(target.sealed, token);
    const nr: ResultRec = { ...target, token };
    setUnlockToken(token);
    setRec(nr); await kv.set(`rec:${scanId}`, nr);
    setDerived(null); setBundle(b); await kv.set(`bundle:${scanId}`, b);
    await kv.set("current_id", scanId);
    const list = ((await kv.get<Recent[]>("recent")) || []).map((r) => (r.id === scanId ? { ...r, locked: false } : r));
    await kv.set("recent", list); setRecent(list);
  };

  /** Courtesy unlock (its own PIN, not the console one): mint a token for this scan and open it. */
  const teamUnlock = async (pin: string) => {
    if (!rec) throw new Error("There is no sealed result to unlock.");
    const m = await api.post<{ token: string }>("/api/hosted/unlock/mint", { scan_id: rec.scan_id, pin });
    await applyToken(rec.scan_id, m.token);
  };

  /** Buy this one scan's full report. Sends the browser to Stripe's hosted page. */
  const buyUnlock = async () => {
    if (!rec) throw new Error("There is no sealed result to unlock.");
    setPayState("starting");
    if (mockPayActive) { // TEMPORARY local mock, see mockpay.ts
      await sleep(2400);
      window.location.assign(`/app/mock-checkout?scan=${encodeURIComponent(rec.scan_id)}`);
      return;
    }
    try {
      const s = await api.post<{ url: string; session_id: string }>("/api/hosted/checkout/start", { scan_id: rec.scan_id });
      // Written down before leaving the page: if the buyer pays and then closes the tab instead of
      // following the redirect back, the next visit can still claim what they paid for. The sealed
      // report exists only in this browser, so there is nowhere else to recover it from.
      await kv.set("pending_pay", { scan_id: rec.scan_id, session_id: s.session_id, at: Date.now() });
      window.location.assign(s.url);
    } catch (e) {
      setPayState("");
      throw e;
    }
  };

  // Coming back from Stripe. The session id is only a claim; the server checks it against Stripe
  // before minting anything, so nothing taken from the URL is trusted here.
  useEffect(() => {
    if (!hydrated) return;
    (async () => {
      const q = new URLSearchParams(window.location.search);
      const param = q.get("jade_pay") || "";
      const strip = () => {
        q.delete("jade_pay");
        const rest = q.toString();
        window.history.replaceState({}, "", window.location.pathname + (rest ? `?${rest}` : "") + window.location.hash);
      };
      if (param === "cancelled") {
        await kv.del("pending_pay"); strip();
        say("Payment cancelled. You have not been charged.");
        return;
      }
      const pending = await kv.get<{ scan_id: string; session_id: string }>("pending_pay");
      const session = param.startsWith("cs_") ? param : pending?.session_id;
      if (!session) return;
      if (param) strip();
      setPayState("confirming");
      if (session.startsWith(MOCK_SESSION_PREFIX)) { // TEMPORARY local mock, see mockpay.ts
        await sleep(1600);
        setPayState("");
        say("Mock payment received. With real Stripe keys the full report unlocks here; in the mock it stays locked.");
        return;
      }
      try {
        const r = await api.post<{ token: string; scan_id: string }>("/api/hosted/checkout/confirm", { session_id: session });
        await kv.del("pending_pay");
        await applyToken(r.scan_id, r.token);
        say("Payment received. The full report for this scan is unlocked.");
      } catch (e: any) {
        // A 402 means Stripe says that session was never paid, so there is nothing to wait for.
        // Anything else may be temporary, so the claim is left in place to retry on the next visit.
        if (e instanceof PaywallError) { await kv.del("pending_pay"); say("That payment did not complete. You have not been charged."); }
        else say(e.message || "We could not confirm that payment. It will be retried next time you open Jade.");
      } finally {
        setPayState("");
      }
    })();
  }, [hydrated]);

  const setStatus: Ctx["setStatus"] = (ids, status, reason = null) => {
    const set = new Set(ids);
    update((b) => ({ ...b, findings: b.findings.map((f) => (set.has(f.id) ? { ...f, status, status_reason: reason } : f)) }));
  };

  const setSystem: Ctx["setSystem"] = (name, patch) => {
    update((b) => {
      const base = (derived?.systems || b.systems).find((s) => s.name === name) || { name, data_lifetime_years: 5, internet_exposure: 25, edited: 0 };
      const others = b.systems.filter((s) => s.name !== name);
      return { ...b, systems: [...others, { ...base, ...patch, edited: 1 }] };
    });
  };

  const setYears = (y: number) => update((b) => ({ ...b, years_to_crqc: y }));

  const regeneratePlan = async (useModel: boolean) => {
    if (!bundle) return;
    const p = await fullAction<PlanData>("plan", bundle, rec, `?use_model=${useModel}`);
    update((b) => ({ ...b, plan: p }));
  };

  const report = (kind: "board" | "engineering") => big(bundle!) && rec
    ? postDownload(`/api/hosted/full/report?kind=${kind}`, sealedBody(bundle!, rec), `jade-${kind}-report.pdf`)
    : postDownload(`/api/hosted/report/${kind}`, lean(bundle!), `jade-${kind}-report.pdf`);
  const cbom = () => big(bundle!) && rec
    ? postDownload("/api/hosted/full/cbom", sealedBody(bundle!, rec), "jade.cbom.cdx.json")
    : postDownload("/api/hosted/cbom", lean(bundle!), "jade.cbom.cdx.json");

  const openRecent = async (id: string) => {
    setDerived(null);
    if (!(await load(id))) say("That scan is no longer stored in this browser.");
  };

  const forget = async () => {
    for (const r of recent) { await kv.del(`bundle:${r.id}`); await kv.del(`rec:${r.id}`); }
    await kv.del("current"); await kv.del("current_id"); await kv.del("recent");
    setRecent([]); setBundle(null); setRec(null); setDerived(null); setUnlockToken(null);
  };

  const value = useMemo<Ctx>(() => ({
    info, locked, setLocked, refreshInfo, hydrated, bundle, derived, deriving, deriveErr, retryDerive, recent, scan, startScan, setStatus, setSystem, setYears,
    regeneratePlan, report, cbom, openRecent, forget, toast, say, timelines, rec, unlocked: !!bundle, teamUnlock,
    payments, teamUnlockOn, price, payState, buyUnlock,
  }), [info, locked, hydrated, bundle, rec, derived, deriving, deriveErr, recent, scan, toast, timelines, payments, teamUnlockOn, price, payState]);

  return <C.Provider value={value}>{children}</C.Provider>;
}

/** Large results (for example openssl) go back to the server as the sealed blob plus the user's edits, so the
 *  request stays well under the platform's 4.5 MB body limit. Smaller ones use the plain bundle routes. */
const BIG = 3_500_000;
const big = (b: Bundle) => JSON.stringify(lean(b)).length > BIG;
function sealedBody(b: Bundle, rec: ResultRec) {
  const findings: Record<string, { status: string; status_reason: string | null }> = {};
  for (const f of b.findings) findings[f.id] = { status: f.status, status_reason: f.status_reason };
  return { sealed: rec.sealed, unlock_token: rec.token || undefined,
    edits: { findings, systems: b.systems.filter((s) => s.edited).map((s) => ({ name: s.name, data_lifetime_years: s.data_lifetime_years, internet_exposure: s.internet_exposure })), years_to_crqc: b.years_to_crqc } };
}
const DERIVE_TIMEOUT_MS = 30000;
function withTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const t = window.setTimeout(() => reject(new Error("The server took too long to work out the results.")), ms);
    p.then((v) => { window.clearTimeout(t); resolve(v); }, (e) => { window.clearTimeout(t); reject(e); });
  });
}
function fullAction<T>(action: "derive" | "plan", b: Bundle, rec: ResultRec | null, query = ""): Promise<T> {
  if (rec && big(b)) return api.post<T>(`/api/hosted/full/${action}${query}`, sealedBody(b, rec));
  return api.post<T>(`/api/hosted/${action}${query}`, lean(b));
}

export function downloadText(text: string, name: string, type = "text/plain") {
  saveBlob(new Blob([text], { type }), name);
}
