/**
 * Guard that keeps only the newest of several overlapping requests.
 *
 * Each request takes a ticket with `next()`. When its answer arrives, the page
 * applies it only if `isCurrent(ticket)` is still true — an older answer that
 * arrives late (a slow page after the user already moved on) is dropped
 * instead of overwriting the newer one on screen.
 */
export interface LatestGuard {
  /** Issue a ticket for a new request; every older ticket stops being current. */
  next(): number;
  /** Whether the answer to `ticket` is still the one the page is waiting for. */
  isCurrent(ticket: number): boolean;
}

export function createLatestGuard(): LatestGuard {
  let latest = 0;
  return {
    next() {
      latest += 1;
      return latest;
    },
    isCurrent(ticket: number) {
      return ticket === latest;
    },
  };
}
