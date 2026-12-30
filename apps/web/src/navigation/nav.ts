/** Sidebar navigation data: groups, order and icons are pure data so tests can assert them exactly. */

export interface NavItem {
  href: string;
  label: string;
  icon: string;
  /** Sidebar badge element id, when the item has one. */
  badgeId?: string;
}

export interface NavGroup {
  /** Visible heading, e.g. "Target". The `id` of its heading element is derived. */
  heading: string;
  items: NavItem[];
}

export const DASHBOARD_ITEM: NavItem = { href: "/", label: "Dashboard", icon: "grid" };

export const NAV_GROUPS: NavGroup[] = [
  {
    heading: "Target",
    items: [
      { href: "/scope", label: "Scope", icon: "target" },
      { href: "/crawler", label: "Crawler", icon: "globe" },
      { href: "/cartographer", label: "Cartographer", icon: "map" },
    ],
  },
  {
    heading: "Traffic",
    items: [
      { href: "/proxy", label: "Proxy", icon: "zap" },
      { href: "/interceptor", label: "Interceptor", icon: "shield", badgeId: "sidebar-interceptor-badge" },
    ],
  },
  {
    heading: "Testing",
    items: [
      { href: "/repeater", label: "Repeater", icon: "repeat" },
      { href: "/intruder", label: "Intruder", icon: "crosshair" },
      { href: "/scanners", label: "Scanners", icon: "search", badgeId: "sidebar-scanners-badge" },
      { href: "/bruteforce", label: "Bruteforce", icon: "hash" },
    ],
  },
  {
    heading: "Agents",
    items: [
      { href: "/pwnagent", label: "PwnAgent", icon: "bot" },
      { href: "/hunt", label: "Hunt", icon: "radar" },
    ],
  },
  {
    heading: "Results",
    items: [{ href: "/reports", label: "Reports", icon: "file-text" }],
  },
];

/** Every nav link in display order, Dashboard first and Settings last. */
export const NAV_ITEMS: NavItem[] = [
  DASHBOARD_ITEM,
  ...NAV_GROUPS.flatMap((group) => group.items),
  { href: "/settings", label: "Settings", icon: "settings" },
];

/** Heading element id for a group, e.g. "Target" -> "nav-target-heading". */
export function groupHeadingId(heading: string): string {
  return `nav-${heading.toLowerCase()}-heading`;
}

/**
 * The nav href that should carry aria-current="page" for a page path.
 * `/pwnagent/roles` belongs to PwnAgent; every other path must match exactly.
 */
export function activeHrefFor(current: string): string | null {
  if (NAV_ITEMS.some((item) => item.href === current)) return current;
  if (current.startsWith("/pwnagent/")) return "/pwnagent";
  return null;
}

export function isActiveItem(item: NavItem, current: string): boolean {
  return activeHrefFor(current) === item.href;
}

/** Scanners badge: hidden at zero, the exact count otherwise. */
export function scannersBadgeText(count: number): string | null {
  return count > 0 ? String(count) : null;
}

/** Accessible wording for the finished-scans badge: hidden at zero. */
export function finishedScansLabel(count: number): string | null {
  if (count <= 0) return null;
  return count === 1 ? "1 finished scan" : `${count} finished scans`;
}

/**
 * Counts distinct finished scans from WS events. Only `scan.completed` is
 * terminal; `scan.started` and `scan.coverage` are progress. A repeated
 * `scan.completed` for the same `task_id` counts once.
 */
export interface FinishedScanTracker {
  count: number;
  seenTaskIds: Set<string>;
}

export function createFinishedScanTracker(): FinishedScanTracker {
  return { count: 0, seenTaskIds: new Set() };
}

export function recordScanEvent(
  tracker: FinishedScanTracker,
  msg: { type?: unknown; task_id?: unknown },
): number {
  if (msg.type !== "scan.completed") return tracker.count;
  if (typeof msg.task_id === "string" && msg.task_id !== "") {
    if (tracker.seenTaskIds.has(msg.task_id)) return tracker.count;
    tracker.seenTaskIds.add(msg.task_id);
  }
  tracker.count += 1;
  return tracker.count;
}

/** Interceptor badge: accessible pending-request wording, hidden at zero. */
export function interceptorPendingLabel(count: number): string | null {
  if (count <= 0) return null;
  return count === 1 ? "1 pending request" : `${count} pending requests`;
}

/**
 * Sets the Interceptor badge from a real server count. `null` means the read
 * failed (or the server answered 503): the badge stays hidden, never guessed.
 */
export function updateInterceptorBadge(badge: HTMLElement, pendingCount: number | null): void {
  applyBadge(badge, pendingCount === null ? 0 : pendingCount, interceptorPendingLabel, scannersBadgeText);
}

/** Apply a badge count to a DOM badge element (0 hides it for real). */
export function applyBadge(
  badge: HTMLElement,
  count: number,
  label: (n: number) => string | null,
  display: (n: number) => string | null = label,
): void {
  const text = label(count);
  if (text === null) {
    badge.classList.add("hidden");
    badge.classList.remove("inline-flex");
    badge.textContent = "";
    badge.removeAttribute("aria-label");
    return;
  }
  const shown = display(count);
  badge.classList.remove("hidden");
  badge.classList.add("inline-flex");
  badge.textContent = shown ?? text;
  badge.setAttribute("aria-label", text);
}
