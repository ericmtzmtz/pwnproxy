/**
 * Generic one-shot handoff storage for page navigations (sessionStorage under
 * a random id + a short-lived in-tab memory copy). Used by the Send-to-Scanner
 * flow so large bodies/cookies travel out of `location.search` instead of
 * tripping the dev server's request-header limit (HTTP 431) or leaking secrets
 * into the address bar and history. Kept payload-agnostic to stay reusable
 * and free of circular imports.
 */

const SEED_PREFIX = "pwnproxy:handoff-seed:";
const SEED_TTL_MS = 5 * 60 * 1000; // stale seeds are purged, never kept forever
const MAX_SEEDS = 5;

interface SeedRecord<T> {
  payload: T;
  ts: number;
}

// Tab-memory copy: survives an immediate re-read (HMR remount, double mount)
// even when sessionStorage is unavailable or the entry was already consumed.
const memorySeeds = new Map<string, SeedRecord<unknown>>();

function hasStorage(): boolean {
  return typeof window !== "undefined" && typeof window.sessionStorage !== "undefined";
}

function purgeMemorySeeds(now: number) {
  for (const [id, rec] of memorySeeds) {
    if (now - rec.ts > SEED_TTL_MS) memorySeeds.delete(id);
  }
  while (memorySeeds.size > MAX_SEEDS) {
    const oldest = memorySeeds.keys().next().value;
    if (oldest === undefined) break;
    memorySeeds.delete(oldest);
  }
}

function purgeStorageSeeds(storage: Storage, keepKey: string) {
  // Only one handoff is in flight at a time: every previous seed (kept or
  // expired) is obsolete the moment a new one is stashed.
  const doomed: string[] = [];
  for (let i = 0; i < storage.length; i += 1) {
    const key = storage.key(i);
    if (key && key.startsWith(SEED_PREFIX) && key !== keepKey) doomed.push(key);
  }
  for (const key of doomed) storage.removeItem(key);
}

function newSeedId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}

/** Stash a JSON-serializable payload for the next navigation; returns the
 *  seed id, or null when it cannot survive a full-page navigation (SSR, no
 *  sessionStorage / quota exceeded) so the caller can fall back. */
export function stashSeed(payload: object): string | null {
  if (typeof window === "undefined") return null;
  const seedId = newSeedId();
  const now = Date.now();
  purgeMemorySeeds(now);
  memorySeeds.set(seedId, { payload, ts: now });
  if (!hasStorage()) return null;
  try {
    const storage = window.sessionStorage;
    purgeStorageSeeds(storage, `${SEED_PREFIX}${seedId}`);
    storage.setItem(`${SEED_PREFIX}${seedId}`, JSON.stringify({ payload, ts: now }));
  } catch {
    // Quota exceeded or storage denied: the memory copy alone cannot survive
    // window.location.href navigation, so report failure to the caller.
    memorySeeds.delete(seedId);
    return null;
  }
  return seedId;
}

/** Read (and retire) a stashed payload. Keeps a short-lived memory copy so a
 *  re-render or HMR remount in the same page load does not lose it. Returns
 *  null when the id is unknown, expired, or corrupt. */
export function consumeSeed<T>(seedId: string): T | null {
  const now = Date.now();
  purgeMemorySeeds(now);
  const mem = memorySeeds.get(seedId);
  if (mem && now - mem.ts <= SEED_TTL_MS) return mem.payload as T;
  if (!hasStorage()) return null;
  try {
    const raw = window.sessionStorage.getItem(`${SEED_PREFIX}${seedId}`);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<SeedRecord<T>>;
    if (!parsed.payload || typeof parsed.payload !== "object") return null;
    memorySeeds.set(seedId, { payload: parsed.payload as T, ts: now });
    window.sessionStorage.removeItem(`${SEED_PREFIX}${seedId}`);
    return parsed.payload as T;
  } catch {
    return null;
  }
}