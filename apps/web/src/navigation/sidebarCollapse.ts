/**
 * Collapsible sidebar (desktop only): stored state and the rules behind the
 * toggle, pure and testable in Node.
 *
 * At `lg` and up the sidebar can be contracted to an icon rail (~56 px). The
 * preference lives in localStorage and is applied BEFORE first paint by the
 * inline script in the <head> of Base.astro (so a reload never shows the menu
 * open and then closing), mirroring this module the same way theme.ts is
 * mirrored (tests/sidebarCollapse.test.ts keeps the two in sync).
 *
 * Below `lg` the sidebar is the mobile drawer and nothing changes: it always
 * shows the labels, whatever the stored preference says. The CSS rule
 * (`html[data-collapsed="true"] #sidebar` under `@media (min-width: 64rem)`) is
 * the only place the preference is read for layout; the `data-collapsed`
 * attribute itself mirrors localStorage at every width.
 *
 * The `data-collapsed` attribute lives on <html> (like `needs-token`), because
 * the ClientRouter swaps <body> children attributes: an attribute on <aside>
 * would be lost on navigation (the aside is persisted but Astro re-applies the
 * server-rendered attributes after the swap).
 */

export const SIDEBAR_COLLAPSE_KEY = "pwnproxy-sidebar-collapsed";

/** Tailwind's `lg` breakpoint: 64rem (1024 px at the default font size). */
export const SIDEBAR_DESKTOP_QUERY = "(min-width: 64rem)";

/** Width of the contracted rail in px: the CSS custom property `--sb-rail-w` (src/style.css) copies this. */
export const SIDEBAR_RAIL_WIDTH = 56;

/** Stored value -> collapsed? Only the exact strings "true"/"false" count; anything else is expanded. */
export function parseSidebarCollapsed(raw: unknown): boolean {
  return raw === "true";
}

/** Value stored in localStorage for a state: "true" or "false". */
export function formatSidebarCollapsed(collapsed: boolean): string {
  return collapsed ? "true" : "false";
}

interface ReadableStorage {
  getItem: (key: string) => string | null;
}

interface WritableStorage {
  setItem: (key: string, value: string) => void;
}

/** Read the stored preference; a missing, corrupt or throwing storage counts as expanded. */
export function readSidebarCollapsed(storage: ReadableStorage | null | undefined): boolean {
  try {
    return parseSidebarCollapsed(storage?.getItem(SIDEBAR_COLLAPSE_KEY) ?? null);
  } catch {
    return false;
  }
}

/** Persist the preference; a throwing storage is ignored (the sidebar still toggles, it just forgets). */
export function writeSidebarCollapsed(
  storage: WritableStorage | null | undefined,
  collapsed: boolean,
): void {
  try {
    storage?.setItem(SIDEBAR_COLLAPSE_KEY, formatSidebarCollapsed(collapsed));
  } catch {
    // Storage blocked: this page only.
  }
}

/** A Storage-ish object, or null when the browser refuses it (sandboxed iframe, blocked cookies). */
export type StorageLike = ReadableStorage | WritableStorage;

/**
 * `window.localStorage` can THROW on the property access itself (a sandboxed
 * iframe or a blocked-cookies context), before any getItem/setItem call, so a
 * try/catch *inside* readSidebarCollapsed never sees it. This runs the access
 * inside the same guard: the accessor is what throws, not the storage.
 */
export function readSidebarCollapsedFrom(accessor: () => ReadableStorage | null | undefined): boolean {
  let storage: ReadableStorage | null | undefined = null;
  try {
    storage = accessor();
  } catch {
    return false;
  }
  return readSidebarCollapsed(storage);
}

/** Write counterpart of readSidebarCollapsedFrom: the accessor itself may throw. */
export function writeSidebarCollapsedTo(
  accessor: () => WritableStorage | null | undefined,
  collapsed: boolean,
): void {
  let storage: WritableStorage | null | undefined = null;
  try {
    storage = accessor();
  } catch {
    return;
  }
  writeSidebarCollapsed(storage, collapsed);
}

/** The next state for the toggle button. */
export function toggleCollapsed(collapsed: boolean): boolean {
  return !collapsed;
}

/** Accessible name of the toggle button, in both states. */
export function collapseButtonLabel(collapsed: boolean): string {
  return collapsed ? "Expand sidebar" : "Collapse sidebar";
}

export interface CollapseKeyInput {
  key: string;
  ctrl: boolean;
  meta: boolean;
  alt: boolean;
  shift: boolean;
  composing?: boolean;
}

export interface CollapseKeyState {
  /** Viewport is at the `lg` breakpoint or wider (the rail exists there). */
  desktop: boolean;
  /** A modal dialog is open (native <dialog> or a role="dialog"/aria-modal panel). */
  modalOpen: boolean;
  /** The event comes from a text field or other typing surface. */
  typing: boolean;
}

/** Ctrl+B / Cmd+B toggles the rail; never while typing, with a modal open, or below `lg`. */
export function collapseKeyAction(input: CollapseKeyInput, state: CollapseKeyState): "toggle" | "ignore" {
  if (!state.desktop || state.modalOpen || state.typing) return "ignore";
  if (input.composing) return "ignore";
  if (!(input.ctrl || input.meta) || input.alt || input.shift) return "ignore";
  if (input.key.toLowerCase() !== "b") return "ignore";
  return "toggle";
}

/** Tag names that take typed text: a shortcut pressed there must not steal the keystroke. */
const TYPING_TAGS = new Set(["INPUT", "TEXTAREA", "SELECT"]);

export interface TypingTargetLike {
  tagName?: string;
  isContentEditable?: boolean | "plaintext-only" | "inherit";
}

/** True when the event target is a field the user types into (or contenteditable). */
export function isTypingTarget(target: TypingTargetLike | null | undefined): boolean {
  if (!target) return false;
  if (target.isContentEditable === true || target.isContentEditable === "plaintext-only") return true;
  return typeof target.tagName === "string" && TYPING_TAGS.has(target.tagName.toUpperCase());
}

/**
 * Where the sessions popover (a top-layer popover, positioned with `left` /
 * `top`) goes for a trigger rect. Expanded: directly above the trigger,
 * aligned with its left edge (the current behaviour). Collapsed: directly to
 * the right of the trigger's right edge (its left edge at `triggerRight + EDGE`,
 * hugging the 56 px rail), bottom-aligned with the trigger when it fits on
 * screen; else above it clamped into the viewport. At `lg` (1024 px) the 192 px
 * popover beside the 56 px rail always fits, so the rail never hides its entries.
 */
export interface PopoverPlacementInput {
  collapsed: boolean;
  triggerLeft: number;
  triggerRight: number;
  triggerTop: number;
  triggerBottom: number;
  popWidth: number;
  popHeight: number;
  viewportWidth: number;
  viewportHeight: number;
}

export function sessionsPopoverPlacement(input: PopoverPlacementInput): { left: number; top: number } {
  const EDGE = 4;
  const maxLeft = Math.max(EDGE, input.viewportWidth - EDGE - input.popWidth);
  const above = Math.max(EDGE, input.triggerTop - input.popHeight - EDGE);
  if (!input.collapsed) {
    // Expanded: unchanged from before (left aligned with the trigger, a 4 px
    // floor from the top; never clamped sideways so the list column's exact
    // placement stays as it was).
    return { left: input.triggerLeft, top: above };
  }
  // Right edge of the trigger (in the rail that is the rail's inner edge): the
  // popover starts EDGE px past it, never under the rail. Using the trigger's
  // right (not triggerLeft + popWidth) is what keeps it hugging the button
  // whichever width the popover ends up having.
  const beside = input.triggerRight + EDGE;
  const maxTop = Math.max(EDGE, input.viewportHeight - EDGE - input.popHeight);
  if (beside + input.popWidth <= input.viewportWidth - EDGE) {
    const alignedBottom = input.triggerBottom - input.popHeight;
    return { left: beside, top: Math.min(Math.max(EDGE, alignedBottom), maxTop) };
  }
  // Below lg there is no rail and the drawer shows the labels: the popover
  // still hugs the button's right edge (so it never lands on the trigger),
  // clamped into the viewport; above it, like the expanded case.
  return { left: Math.min(Math.max(EDGE, beside), maxLeft), top: above };
}
