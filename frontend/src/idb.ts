/** A tiny IndexedDB key-value store. Scan bundles stay in this browser only. */
const DB = "jade-console";
const STORE = "kv";

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => r.result.createObjectStore(STORE);
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}

async function run<T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest): Promise<T> {
  const db = await open();
  return new Promise<T>((resolve, reject) => {
    const tx = db.transaction(STORE, mode);
    const req = fn(tx.objectStore(STORE));
    req.onsuccess = () => resolve(req.result as T);
    req.onerror = () => reject(req.error);
  });
}

export const kv = {
  get: <T,>(k: string) => run<T | undefined>("readonly", (s) => s.get(k)).catch(() => undefined),
  set: (k: string, v: unknown) => run<void>("readwrite", (s) => s.put(v, k)).catch(() => undefined),
  del: (k: string) => run<void>("readwrite", (s) => s.delete(k)).catch(() => undefined),
};
