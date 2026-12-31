/**
 * The one helper for script-triggered in-app navigations.
 *
 * A plain `window.location.href = …` is a full document load, which would
 * throw away the persisted sidebar, the WebSocket and every toast. Same-origin
 * targets go through Astro's `navigate()` so they follow the same client-side
 * transition as a clicked link; anything else is handed to the browser.
 *
 * Only paths built by the app belong here. A session or token change keeps
 * using a real reload (`window.location.reload()`): every island must fetch
 * its data again for the new session.
 */
import { navigate } from "astro:transitions/client";
import { resolveClientNavigation } from "./navigateTarget";

export function goTo(href: string): void {
  if (typeof window === "undefined") return;
  const target = resolveClientNavigation(href, window.location.href);
  if (target.kind === "router") {
    void navigate(target.href);
    return;
  }
  window.location.href = target.href;
}
