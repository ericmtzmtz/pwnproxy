/**
 * Debounced-save queue for the Repeater's raw request editor.
 *
 * The editor sends `updateTab` 800 ms after the last keystroke. When the page
 * is left (the island unmounts on a client-side navigation), the timers are
 * cleared, so anything still pending would be lost: the queue keeps the
 * latest unsent value per tab so the unmount can flush it once.
 *
 * Pure state only; the component owns the timers and the `updateTab` calls.
 *
 * Rules:
 * - the last value scheduled for a tab wins; the earlier pending value is
 *   replaced, never sent;
 * - a timer that fires claims its own entry exactly once (`claim`); if a newer
 *   value replaced it in the meantime the claim is refused, and the newer
 *   value is sent by its own timer or by the flush;
 * - a closed tab (`cancel`) is dropped and never flushed;
 * - `drain` returns every pending entry once and empties the queue.
 */

export interface PendingSave {
  id: number;
  value: string;
}

export interface SaveQueue {
  /** Records the latest value for a tab; returns the token of this save. */
  schedule(id: number, value: string): number;
  /** A timer fired: returns the save to send, or null when it is stale. */
  claim(id: number, token: number): PendingSave | null;
  /** The tab was closed: its pending save is dropped. */
  cancel(id: number): void;
  /** Everything still pending, once; empties the queue. */
  drain(): PendingSave[];
  /** Whether a tab still has an unsent value. */
  has(id: number): boolean;
}

interface Entry {
  value: string;
  token: number;
}

export function createSaveQueue(): SaveQueue {
  const pending = new Map<number, Entry>();
  let nextToken = 0;

  return {
    schedule(id: number, value: string): number {
      nextToken += 1;
      pending.set(id, { value, token: nextToken });
      return nextToken;
    },
    claim(id: number, token: number): PendingSave | null {
      const entry = pending.get(id);
      if (!entry || entry.token !== token) return null;
      pending.delete(id);
      return { id, value: entry.value };
    },
    cancel(id: number): void {
      pending.delete(id);
    },
    drain(): PendingSave[] {
      const out: PendingSave[] = [];
      for (const [id, entry] of pending) out.push({ id, value: entry.value });
      pending.clear();
      return out;
    },
    has(id: number): boolean {
      return pending.has(id);
    },
  };
}
