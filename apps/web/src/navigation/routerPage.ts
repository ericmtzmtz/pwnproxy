/**
 * Binds {@link createPageLifecycle} to Astro's ClientRouter events.
 *
 * Imported by every page module script: `mountPage(init)` registers work for
 * the page, and the `astro:*` listeners are attached here exactly once per
 * document. The registry and the "already listening" flag live on `globalThis`
 * so that even if a swap re-evaluates a bundled entry script, every page
 * initializer still shares one registry and the listeners are never stacked.
 */
import { createPageLifecycle, type PageInit } from "./pageLifecycle";

type RouterPageGlobal = typeof globalThis & {
  __pwnproxyPageLifecycle?: ReturnType<typeof createPageLifecycle>;
  __pwnproxyRouterListeners?: boolean;
};

const routerGlobal = globalThis as RouterPageGlobal;

export const pageLifecycle: ReturnType<typeof createPageLifecycle> =
  routerGlobal.__pwnproxyPageLifecycle ?? createPageLifecycle();
routerGlobal.__pwnproxyPageLifecycle = pageLifecycle;

/** Register a page initializer; it runs on this page-load and every return. */
export function mountPage(init: PageInit): void {
  pageLifecycle.register(init);
}

if (typeof document !== "undefined" && !routerGlobal.__pwnproxyRouterListeners) {
  routerGlobal.__pwnproxyRouterListeners = true;
  // `astro:before-swap` fires while the leaving page is still in the DOM and
  // before the new document replaces it: the right moment to stop timers and
  // listeners. `astro:page-load` fires once per navigation (and on the first
  // load, when the router's load listener runs).
  document.addEventListener("astro:before-swap", () => pageLifecycle.stop());
  document.addEventListener("astro:page-load", () => pageLifecycle.run());
}
