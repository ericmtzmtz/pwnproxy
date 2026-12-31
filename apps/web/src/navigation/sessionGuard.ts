/**
 * Pure decisions for the per-navigation session and token guards.
 *
 * The guards themselves live in `documentGuards.ts` (DOM); keeping the rules
 * pure lets tests pin them without a browser. Mirrors the inline head scripts
 * in Base.astro: no session means only "/" (the session prompt) may be shown.
 */

/** localStorage key: the name of the session this tab is working on. */
export const SESSION_ACTIVE_KEY = "session-active";

/** sessionStorage key: where to return once a session is picked. */
export const REDIRECT_AFTER_SESSION_KEY = "redirect-after-session";

export interface DocumentFlags {
  needsToken: boolean;
  needsSession: boolean;
}

/** The `needs-token` / `needs-session` classes the `<html>` element must carry. */
export function documentFlags(hasToken: boolean, hasSession: boolean): DocumentFlags {
  return { needsToken: !hasToken, needsSession: !hasSession };
}

/** Whether a client-side navigation may proceed: only "/" skips the session guard. */
export function sessionNavigationAllowed(pathname: string, hasSession: boolean): boolean {
  return hasSession || pathname === "/";
}
