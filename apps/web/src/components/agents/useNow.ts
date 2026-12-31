import { useEffect, useState } from "preact/hooks";

/**
 * One shared one-second clock for the whole page.
 *
 * ONLY the leaf components that actually print a time call this: the run
 * state chip (and its dialog), the header metrics line, and the "updated Nm
 * ago" line of a board card. One `setInterval` for the whole page, one tick
 * that fans out to the live subscribers, and nothing re-renders when nobody
 * is subscribed (a terminal run, a closed dialog, a page with no time on
 * screen). `WorkspaceView`, the board component itself, the chat and the
 * detail panel never call it, so they never re-render with the clock — a
 * caller that needs a time inside a big component puts the clock in a child
 * leaf instead.
 */

type Listener = (nowMs: number) => void;

const listeners = new Set<Listener>();
let timer: number | null = null;
let current = Date.now();

function tick(): void {
  current = Date.now();
  for (const listener of [...listeners]) listener(current);
}

function subscribe(listener: Listener): () => void {
  listeners.add(listener);
  if (timer === null) {
    current = Date.now();
    timer = window.setInterval(tick, 1000);
  }
  return () => {
    listeners.delete(listener);
    if (listeners.size === 0 && timer !== null) {
      window.clearInterval(timer);
      timer = null;
    }
  };
}

/**
 * Current clock in milliseconds, refreshed once a second while `active` and
 * at least one component is subscribed. A component that passes `active=false`
 * (a terminal run) reads the clock once and never re-renders with it.
 */
export function useNow(active: boolean): number {
  const [now, setNow] = useState(current);
  useEffect(() => {
    if (!active) return;
    const unsubscribe = subscribe(setNow);
    setNow(current);
    return unsubscribe;
  }, [active]);
  useEffect(() => {
    if (active) setNow(Date.now());
  }, [active]);
  return now;
}
