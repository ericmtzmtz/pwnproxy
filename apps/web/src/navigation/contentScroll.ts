/**
 * Scroll memory for the content pane under the ClientRouter.
 *
 * The scrolling container is the inner <div id="content-scroll"> of `main`, not
 * the window, so the router's own scroll restoration (which only touches the
 * window) cannot see it. A fresh navigation starts at the top; a back/forward
 * traversal restores the offset the entry had when it was left. Offsets live
 * for the document lifetime, keyed by the entry's URL.
 *
 * The pure parts are unit-tested; the DOM binding listens to the router events.
 */
import type { TransitionBeforeSwapEvent } from "astro:transitions/client";

/** Id of the scrolling container in Base.astro. */
export const CONTENT_SCROLL_ID = "content-scroll";

/** Key an entry by its URL (query included: Agents views share a pathname). */
export function scrollEntryKey(url: Pick<URL, "pathname" | "search">): string {
  return `${url.pathname}${url.search}`;
}

export interface ScrollMemory {
  save(key: string, top: number): void;
  read(key: string): number;
  has(key: string): boolean;
}

export function createScrollMemory(): ScrollMemory {
  const positions = new Map<string, number>();
  return {
    save(key: string, top: number): void {
      positions.set(key, Number.isFinite(top) ? Math.max(0, top) : 0);
    },
    read(key: string): number {
      return positions.get(key) ?? 0;
    },
    has(key: string): boolean {
      return positions.has(key);
    },
  };
}

/**
 * Wire the memory to the router. Returns a disposer (registered once per
 * document; tests can drive it without a browser).
 */
type ScrollGlobal = typeof globalThis & { __pwnproxyContentScroll?: boolean };

export function installContentScroll(doc: Document = document): () => void {
  if (doc === document && (globalThis as ScrollGlobal).__pwnproxyContentScroll) {
    return () => {};
  }
  if (doc === document) (globalThis as ScrollGlobal).__pwnproxyContentScroll = true;
  const memory = createScrollMemory();
  let pending: { key: string; restore: boolean } | null = null;

  const onBeforeSwap = (event: Event): void => {
    const ev = event as TransitionBeforeSwapEvent;
    const leaving = doc.getElementById(CONTENT_SCROLL_ID);
    if (leaving) memory.save(scrollEntryKey(ev.from), leaving.scrollTop);
    pending = {
      key: scrollEntryKey(ev.to),
      restore: ev.navigationType === "traverse",
    };
  };

  const onPageLoad = (): void => {
    const target = doc.getElementById(CONTENT_SCROLL_ID);
    const plan = pending;
    pending = null;
    if (!target) return;
    target.scrollTop = plan?.restore ? memory.read(plan.key) : 0;
  };

  doc.addEventListener("astro:before-swap", onBeforeSwap);
  doc.addEventListener("astro:page-load", onPageLoad);
  return () => {
    if (doc === document) (globalThis as ScrollGlobal).__pwnproxyContentScroll = false;
    doc.removeEventListener("astro:before-swap", onBeforeSwap);
    doc.removeEventListener("astro:page-load", onPageLoad);
  };
}
