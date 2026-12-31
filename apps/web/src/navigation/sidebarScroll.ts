/**
 * Sidebar scroll memory: the sidebar list must stay where the user left it
 * across navigations, which are full document loads (one HTML document per
 * section). Pure logic only; the DOM side effects live in the inline script
 * right after the <nav> in Sidebar.astro (restores before first paint) and in
 * its scroll handler. Any divergence between the two is guarded by
 * tests/sidebarScroll.test.ts, which asserts the inline script uses this key
 * and these rules.
 */

export const SIDEBAR_SCROLL_KEY = "pwnproxy-sidebar-scroll";

/** Breathing room kept above and below the active link when it must be revealed. */
export const SIDEBAR_REVEAL_MARGIN = 8;

/** Stored value -> scrollTop. A missing, corrupt or non-string value means "nothing stored". */
export function parseSidebarScroll(raw: unknown): number | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!/^\d+(?:\.\d+)?$/.test(trimmed)) return null;
  const value = Number(trimmed);
  return Number.isFinite(value) ? value : null;
}

/** Keeps a scroll offset inside [0, maxScroll]; a non-finite value becomes 0. */
export function clampScrollTop(value: number, maxScroll: number): number {
  const max = maxScroll > 0 && Number.isFinite(maxScroll) ? maxScroll : 0;
  if (!Number.isFinite(value)) return 0;
  return Math.min(Math.max(0, value), max);
}

/** Value stored in sessionStorage for a scroll offset: a whole, non-negative number. */
export function formatSidebarScroll(scrollTop: number): string {
  return String(Number.isFinite(scrollTop) ? Math.max(0, Math.round(scrollTop)) : 0);
}

export interface SidebarRevealInput {
  /** Current nav scrollTop. */
  scrollTop: number;
  /** Visible height of the nav (its clientHeight). */
  clientHeight: number;
  /** Full content height of the nav (its scrollHeight). */
  scrollHeight: number;
  /** Top of the active link, measured in the nav's scroll content. */
  itemTop: number;
  /** Height of the active link. */
  itemHeight: number;
  margin?: number;
}

/**
 * ScrollTop that brings the active link fully into view with `margin` around
 * it, moving as little as possible. When the link is already fully visible
 * with that margin, the current scrollTop comes back unchanged.
 */
export function revealScrollTop(input: SidebarRevealInput): number {
  const margin = input.margin ?? SIDEBAR_REVEAL_MARGIN;
  const max = input.scrollHeight - input.clientHeight;
  const current = clampScrollTop(input.scrollTop, max);
  const itemBottom = input.itemTop + input.itemHeight;
  let next = current;
  if (input.itemTop - margin < current) next = input.itemTop - margin;
  else if (itemBottom + margin > current + input.clientHeight) {
    next = itemBottom + margin - input.clientHeight;
  }
  return clampScrollTop(next, max);
}

interface ReadableStorage {
  getItem: (key: string) => string | null;
}

interface WritableStorage {
  setItem: (key: string, value: string) => void;
}

/** Read the remembered offset from a Storage-like object; a throwing storage counts as empty. */
export function readSidebarScroll(storage: ReadableStorage | null | undefined): number | null {
  try {
    return parseSidebarScroll(storage?.getItem(SIDEBAR_SCROLL_KEY) ?? null);
  } catch {
    return null;
  }
}

/** Persist the offset; a throwing storage is ignored (the nav still works, it just forgets). */
export function writeSidebarScroll(
  storage: WritableStorage | null | undefined,
  scrollTop: number,
): void {
  try {
    storage?.setItem(SIDEBAR_SCROLL_KEY, formatSidebarScroll(scrollTop));
  } catch {
    // Storage blocked: this navigation only.
  }
}
