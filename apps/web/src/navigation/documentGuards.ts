/**
 * Per-navigation document guards for the ClientRouter.
 *
 * Every client-side navigation swaps the `<html>` attributes and the `<head>`
 * elements, so the `needs-token` / `needs-session` classes the inline head
 * scripts set on the first load are gone after the swap. These hooks re-apply
 * them in `astro:after-swap` (inside the view-transition update callback,
 * before the new frame is painted, so `main` is never visible without a token
 * or a session) and stop a session-less navigation before its page is fetched.
 *
 * Installed once per document (module scope is evaluated once per document).
 */
import { getToken } from "@/api/client";
import type { TransitionBeforePreparationEvent } from "astro:transitions/client";
import {
  REDIRECT_AFTER_SESSION_KEY,
  SESSION_ACTIVE_KEY,
  documentFlags,
  sessionNavigationAllowed,
} from "./sessionGuard";

/** Whether this tab already picked a session (same rule as the inline script). */
export function hasStoredSession(): boolean {
  try {
    return Boolean(localStorage.getItem(SESSION_ACTIVE_KEY));
  } catch {
    return false;
  }
}

/** Re-apply the token/session classes to the current `<html>` element. */
export function syncDocumentFlags(): void {
  const html = document.documentElement;
  const flags = documentFlags(getToken() !== null, hasStoredSession());
  html.classList.toggle("needs-token", flags.needsToken);
  html.classList.toggle("needs-session", flags.needsSession);
}

type SessionReadyWindow = Window & { __sessionReady?: () => void };

/** AppShell calls this once the session prompt is handled. Safe to redefine. */
function defineSessionReady(): void {
  (window as SessionReadyWindow).__sessionReady = () => {
    document.documentElement.classList.remove("needs-session");
  };
}

type GuardedWindow = Window & { __pwnproxyDocumentGuards?: boolean };

export function installDocumentGuards(): void {
  // A module entry re-evaluated by a swap must not stack duplicate listeners.
  if ((window as GuardedWindow).__pwnproxyDocumentGuards) return;
  (window as GuardedWindow).__pwnproxyDocumentGuards = true;
  defineSessionReady();

  document.addEventListener("astro:before-preparation", (event) => {
    const ev = event as TransitionBeforePreparationEvent;
    if (sessionNavigationAllowed(ev.to.pathname, hasStoredSession())) return;
    // Let the browser load the target document: its inline head script stores
    // the return path and replaces to "/" (exactly like a typed URL).
    ev.preventDefault();
  });

  document.addEventListener("astro:after-swap", () => {
    defineSessionReady();
    syncDocumentFlags();
    if (!hasStoredSession() && window.location.pathname !== "/") {
      // Safety net: a swap should never land on a guarded route without a
      // session, but if it does, leave before anything can be used.
      try {
        sessionStorage.setItem(
          REDIRECT_AFTER_SESSION_KEY,
          window.location.pathname + window.location.search,
        );
      } catch {
        // Storage blocked: still go to the session prompt.
      }
      window.location.replace("/");
    }
  });
}
