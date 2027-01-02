/**
 * Pure part of the Roles page's view switcher (Map | List): which view is
 * saved, which view a stored value means, and the ARIA state of the two
 * buttons. No DOM, no globals: the page passes the storage it has.
 */

/** The two views of the Roles catalog. */
export const ROLES_VIEWS = ["map", "list"] as const;

export type RolesView = (typeof ROLES_VIEWS)[number];

/** Where the person's choice is kept between visits. */
export const ROLES_VIEW_STORAGE_KEY = "pwnproxy.roles.view";

/** The view shown when nothing (or nothing valid) is saved. */
export const DEFAULT_ROLES_VIEW: RolesView = "map";

/**
 * How long a success notice of the page floats before it clears itself: the
 * same 4 s the role dialog's footer and the Tools tab use.
 */
export const PAGE_NOTICE_MS = 4000;

/**
 * The view a stored value means. Anything that is not exactly `"map"` or
 * `"list"` (null, empty, another casing, garbage) is the default — a bad
 * stored value never leaves the page without a view.
 */
export function viewFromStored(raw: string | null | undefined): RolesView {
  return raw === "map" || raw === "list" ? raw : DEFAULT_ROLES_VIEW;
}

/**
 * `aria-pressed` of the two switcher buttons for the view on screen: exactly
 * one is pressed.
 */
export function viewButtonPressed(view: RolesView): Record<RolesView, "true" | "false"> {
  return {
    map: view === "map" ? "true" : "false",
    list: view === "list" ? "true" : "false",
  };
}

/**
 * The last line of a List card: version, tool count (proper singular: "1
 * tool") and the enabled state. `toolsCount` is the server's count.
 */
export function roleCardFooter(summary: {
  version: number;
  tools_count: number;
  enabled: boolean;
}): string {
  const tools = `${summary.tools_count} ${summary.tools_count === 1 ? "tool" : "tools"}`;
  return `v${summary.version} · ${tools} · ${summary.enabled ? "Enabled" : "Disabled"}`;
}
