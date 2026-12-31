/**
 * Where a palette choice goes, in ONE place beside sameView.ts.
 *
 * The Proxy page keeps its view in the query string and restores it from its
 * own history entries. A ClientRouter swap on the same section would remount
 * the island and lose the loaded pages and scroll, so picking "Search traffic
 * for …" or "Open flow #n" WHILE ALREADY THERE must be a real history entry
 * (`pushState`, keeping the router's `history.state`) followed by the same
 * event the inline guard in Base.astro announces (`pwnproxy:sameview-popstate`).
 * From any other section the usual `navigate()` of astro:transitions/client is
 * the right thing: it mounts the Proxy island, which reads the new URL.
 *
 * Pure decision here; the DOM side is a handful of lines in
 * components/CommandPalette.tsx (guarded by tests/paletteNavigation.test.ts).
 */
import { VIEW_QUERY_KEYS, isSameViewTraversal } from "./sameView.ts";

/** The event ProxyPage listens to for same-view history moves. */
export const SAME_VIEW_EVENT = "pwnproxy:sameview-popstate";

export type PaletteStep =
  | { kind: "history"; mode: "push" | "replace"; href: string }
  | { kind: "event"; name: typeof SAME_VIEW_EVENT }
  | { kind: "navigate"; href: string };

export type PaletteNavigationKind = "same-view" | "navigate" | "none";

function site(url: URL): string {
  return `${url.protocol}//${url.host}`;
}

/**
 * The bare decision, without the steps: do nothing ("none"), stay on the same
 * view and announce a history move ("same-view"), or let the router swap
 * pages ("navigate").
 */
export function decidePaletteNavigation(currentHref: string, targetHref: string): PaletteNavigationKind {
  const here = new URL(currentHref);
  const to = new URL(targetHref, here);
  if (to.href === here.href) return "none";
  const keys = VIEW_QUERY_KEYS[normalize(to.pathname)];
  const sameView =
    normalize(here.pathname) === normalize(to.pathname) &&
    keys !== undefined &&
    isSameViewTraversal(here, to, keys);
  return sameView ? "same-view" : "navigate";
}

function normalize(pathname: string): string {
  const trimmed = pathname.replace(/\/+$/, "");
  return trimmed === "" ? "/" : trimmed;
}

/**
 * The literal steps the dialog runs, in order. The history step only ever
 * touches a pathname that belongs to VIEW_QUERY_KEYS and the same origin, and
 * it pushes (never replaces) so Back returns to what was on screen before.
 */
export function paletteNavigationPlan(currentHref: string, targetHref: string): PaletteStep[] {
  const kind = decidePaletteNavigation(currentHref, targetHref);
  if (kind === "none") return [];
  const here = new URL(currentHref);
  const to = new URL(targetHref, here);
  if (kind === "navigate") return [{ kind: "navigate", href: `${to.pathname}${to.search}${to.hash}` }];
  if (site(here) !== site(to)) return [{ kind: "navigate", href: to.href }];
  return [
    { kind: "history", mode: "push", href: `${to.pathname}${to.search}` },
    { kind: "event", name: SAME_VIEW_EVENT },
  ];
}
