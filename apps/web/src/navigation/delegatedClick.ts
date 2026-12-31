/**
 * What a delegated document click means for the sidebar, the mobile drawer and
 * the sidebar's session modals.
 *
 * Both click listeners are delegated on `document` because the ClientRouter
 * replaces everything outside the persisted <aside> on every swap (the session
 * modals, the backdrop, the mobile menu button). A real click's `target` is
 * the DEEPEST node the pointer landed on, not the element that carries the
 * id: inside the hamburger it is an <svg>/<line>, inside the Retry wrapper it
 * is the <button>. Comparing `event.target.id` therefore misses almost every
 * real click.
 *
 * So: buttons are matched through `target.closest("button")` (the id lives on
 * the button), and the two backdrops — plain divs, not buttons — only match by
 * target identity (a click anywhere inside the dialog must NOT close it).
 */

/** The action a document click should run. */
export type ClickAction =
  | "none"
  | "open-sidebar"
  | "close-sidebar"
  | "open-switch"
  | "open-new"
  | "submit-switch"
  | "submit-new"
  | "close-switch"
  | "close-new"
  | "retry-list"
  | "open-palette";

/** Minimal shape the decision reads; a real Element satisfies it. */
export interface ClickTarget {
  id?: string;
  closest(selector: string): { id?: string } | null;
}

const BUTTON_ACTIONS: Record<string, ClickAction> = {
  "menu-btn": "open-sidebar",
  "sidebar-session-switch": "open-switch",
  "sidebar-session-new": "open-new",
  "modal-switch-go": "submit-switch",
  "modal-new-go": "submit-new",
  "modal-switch-close": "close-switch",
  "modal-new-close": "close-new",
  "modal-switch-retry": "retry-list",
  "sidebar-command-palette": "open-palette",
};

/** The action for a delegated click whose deepest node is `target`. */
export function clickAction(target: ClickTarget | null | undefined): ClickAction {
  if (!target) return "none";
  // Backdrops: plain divs, so identity of the target is the only test that
  // also means "clicked outside the dialog".
  if (target.id === "modal-switch") return "close-switch";
  if (target.id === "modal-new") return "close-new";
  if (target.id === "backdrop") return "close-sidebar";
  // Buttons: the id rides on the button itself, whatever icon/span is inside.
  const buttonId = target.closest("button")?.id;
  return (buttonId && BUTTON_ACTIONS[buttonId]) || "none";
}
