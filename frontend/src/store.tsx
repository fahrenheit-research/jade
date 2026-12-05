import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import { api, Bundle, Derived, importBom, Info, openFull, PlanData, postDownload, ResultEvent, ResultRec, saveBlob, ScanBody, ScanEvent, setUnlockToken, Status, streamScan, SystemRow, Timelines, CheckoutResult } from "./api";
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
  hydrated: boolean; bundle: Bundle | null; derived: Derived | null; deriving: boolean; recent: Recent[];
  /** The result on screen: free view and sealed blob. `bundle` is set only once the full view is unlocked (or in dev mode). */
  rec: ResultRec | null; unlocked: boolean; teamUnlock: (pin: string) => Promise<void>;
  pro: boolean; payUnlock: () => Promise<CheckoutResult>; applyUnlock: (token: string) => Promise<void>;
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
  const [deriving, setDeriving] = useState(false);
  const [recent, setRecent] = useState<Recent[]>([]);
  const [hydrated, setHydrated] = useState(false);
  const [scan, setScan] = useState<ScanState>(IDLE);
  const [toast, setToast] = useState("");
  const [timelines, setTimelines] = useState<Timelines | null>(null);
  const derivedFor = useRef(0);

  const say = useCallback((m: string) => { setToast(m); window.setTimeout(() => setToast((t) => (t === m ? "" : t)), 3600); }, []);

  const [pro, setPro] = useState(false);
  useEffect(() => { api.get<{ pro: boolean }>("/api/hosted/pro").then((r) => setPro(!!r.pro)).catch(() => {}); }, [locked]);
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
    (async () => {
      const id = await kv.get<string>("current_id");
      const recents = (await kv.get<Recent[]>("recent")) || [];
      setRecent(recents);
      if (id && !rec && !bundle) await load(id);
      else if (!id && !bundle) { const cur = await kv.get<Bundle>("current"); if (cur) setBundle(cur); } // results saved before v6
      setHydrated(true);
    })();
  }, [locked]);

  // Recompute risk and inventory on the server whenever the bundle changes.
  useEffect(() => {
    if (!bundle || locked) return;
    const n = ++derivedFor.current;
    setDeriving(true);
    const t = window.setTimeout(() => {
      fullAction<Derived>("derive", bundle, rec)
        .then((d) => { if (n === derivedFor.current) setDerived(d); })
        .catch((e) => { if (n === derivedFor.current && e.name !== "LockedError") say(e.message); })
        .finally(() => { if (n === derivedFor.current) setDeriving(false); });
    }, 250);
    return () => window.clearTimeout(t);
  }, [bundle, locked]);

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
      if (!ev.bundle && ev.free && ev.sealed && pro) { // Jade Pro (test mode) opens every new scan in full
        try {
          const t = await api.post<{ token: string }>("/api/hosted/pro/token", { scan_id: ev.free.scan_id });
          await unlockWith({ scan_id: ev.free.scan_id, free: ev.free, sealed: ev.sealed, token: null, mode: "enforced", created_at: Date.now() / 1000 }, t.token);
        } catch { setPro(false); }
      }
      setScan((s) => ({ ...s, running: false, phase: "done", elapsed: s.elapsed || (Date.now() - t0) / 1000 }));
      return true;
    } catch (e: any) {
      setScan((s) => ({ ...s, running: false, error: e.message || String(e) }));
      return false;
    }
  };

  /** Open the sealed full result of `r` with an unlock token and keep it. */
  const unlockWith = async (r: ResultRec, token: string) => {
    const rec = r;
    const b = await openFull(rec.sealed, token);
    const nr = { ...rec, token };
    setUnlockToken(token);
    setRec(nr); await kv.set(`rec:${rec.scan_id}`, nr);
    setDerived(null); setBundle(b); await kv.set(`bundle:${rec.scan_id}`, b);
    const list = ((await kv.get<Recent[]>("recent")) || []).map((x) => (x.id === rec.scan_id ? { ...x, locked: false } : x));
    await kv.set("recent", list); setRecent(list);
  };

  /** Dummy checkout (test mode): the server sets the Jade Pro entitlement and returns a token for this scan. No card data is sent. */
  const payUnlock = async () => {
    const res = await api.post<CheckoutResult>("/api/hosted/checkout", { plan: "pro", scan_id: rec?.scan_id });
    setPro(true);
    return res;
  };
  const applyUnlock = async (token: string) => { if (rec) await unlockWith(rec, token); };

  /** Admin unlock (PIN-protected): mint a token for this scan, then open the sealed full result with it. */
  const teamUnlock = async (pin: string) => {
    if (!rec) throw new Error("There is no sealed result to unlock.");
    const m = await api.post<{ token: string }>("/api/hosted/unlock/mint", { scan_id: rec.scan_id, pin });
    const b = await openFull(rec.sealed, m.token);
    const nr = { ...rec, token: m.token };
    setUnlockToken(m.token);
    setRec(nr); await kv.set(`rec:${rec.scan_id}`, nr);
    setDerived(null); setBundle(b); await kv.set(`bundle:${rec.scan_id}`, b);
    const list = ((await kv.get<Recent[]>("recent")) || []).map((r) => (r.id === rec.scan_id ? { ...r, locked: false } : r));
    await kv.set("recent", list); setRecent(list);
  };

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
    info, locked, setLocked, refreshInfo, hydrated, bundle, derived, deriving, recent, scan, startScan, setStatus, setSystem, setYears,
    regeneratePlan, report, cbom, openRecent, forget, toast, say, timelines, rec, unlocked: !!bundle, teamUnlock, pro, payUnlock, applyUnlock,
  }), [info, locked, hydrated, bundle, rec, derived, deriving, recent, scan, toast, timelines, pro]);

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
function fullAction<T>(action: "derive" | "plan", b: Bundle, rec: ResultRec | null, query = ""): Promise<T> {
  if (rec && big(b)) return api.post<T>(`/api/hosted/full/${action}${query}`, sealedBody(b, rec));
  return api.post<T>(`/api/hosted/${action}${query}`, lean(b));
}

export function downloadText(text: string, name: string, type = "text/plain") {
  saveBlob(new Blob([text], { type }), name);
}
