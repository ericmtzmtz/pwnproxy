/**
 * Per-page init/cleanup registry for the ClientRouter world.
 *
 * Module scripts execute once per document, but their page is swapped in and
 * out many times. Each script registers an initializer here; the registry runs
 * every initializer on `astro:page-load` and every cleanup it returned on
 * `astro:before-swap`, so timers, listeners and in-flight work stop before the
 * page leaves and start again — exactly once — when it is shown again.
 *
 * Pure (no DOM), so the cycle is unit-tested in tests/routerLifecycle.test.ts.
 */

/** Starts work for the current page; returns a cleanup when it owns resources. */
export type PageInit = () => void | (() => void);

export interface PageLifecycle {
  /** Add an initializer. A module registers once, at module scope. */
  register(init: PageInit): void;
  /** Run every cleanup from the previous run, then every initializer. */
  run(): void;
  /** Run every cleanup and forget them. Safe to call twice. */
  stop(): void;
}

export function createPageLifecycle(): PageLifecycle {
  const inits: PageInit[] = [];
  let cleanups: Array<() => void> = [];

  const stop = (): void => {
    const pending = cleanups;
    cleanups = [];
    // Iterate over a copy: a cleanup must not be able to disturb the loop.
    for (const cleanup of pending) cleanup();
  };

  const run = (): void => {
    stop();
    const next: Array<() => void> = [];
    for (const init of inits) {
      const cleanup = init();
      if (typeof cleanup === "function") next.push(cleanup);
    }
    cleanups = next;
  };

  return {
    register(init: PageInit): void {
      inits.push(init);
    },
    run,
    stop,
  };
}
