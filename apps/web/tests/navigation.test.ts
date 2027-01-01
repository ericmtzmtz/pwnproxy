import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  DASHBOARD_ITEM,
  NAV_GROUPS,
  NAV_ITEMS,
  activeHrefFor,
  applyBadge,
  createFinishedScanTracker,
  finishedScansLabel,
  groupHeadingId,
  interceptorPendingLabel,
  isActiveItem,
  recordScanEvent,
  scannersBadgeText,
  updateInterceptorBadge,
} from "../src/navigation/nav.ts";
import { NAV_ICONS } from "../src/navigation/icons.ts";
import { drawerState } from "../src/navigation/drawer.ts";

const sidebar = readFileSync(new URL("../src/ui/Sidebar.astro", import.meta.url), "utf8");

test("groups and order are exact", () => {
  assert.equal(DASHBOARD_ITEM.href, "/");
  assert.deepEqual(
    NAV_GROUPS.map((g) => [g.heading, g.items.map((i) => i.href)]),
    [
      ["Target", ["/scope", "/crawler", "/cartographer"]],
      ["Traffic", ["/proxy", "/interceptor"]],
      ["Testing", ["/repeater", "/intruder", "/scanners", "/bruteforce"]],
      ["Agents", ["/agents"]],
      ["Results", ["/reports"]],
    ],
  );
  assert.deepEqual(
    NAV_ITEMS.map((i) => i.href),
    ["/", "/scope", "/crawler", "/cartographer", "/proxy", "/interceptor", "/repeater", "/intruder", "/scanners", "/bruteforce", "/agents", "/reports", "/settings"],
  );
  assert.equal(groupHeadingId("Target"), "nav-target-heading");
});

test("every page has a nav entry (roles, lessons and schedules map to Agents)", () => {
  const pagesDir = fileURLToPath(new URL("../src/pages", import.meta.url));
  const routes: string[] = [];
  const walk = (dir: string, prefix: string) => {
    for (const entry of readdirSync(dir)) {
      const full = join(dir, entry);
      if (statSync(full).isDirectory()) walk(full, `${prefix}/${entry}`);
      else if (entry === "index.astro") routes.push(prefix === "" ? "/" : prefix);
      else if (entry.endsWith(".astro")) routes.push(`${prefix}/${entry.replace(/\.astro$/, "")}`);
    }
  };
  walk(pagesDir, "");
  assert.deepEqual(routes.sort(), [
    "/", "/agents", "/agents/lessons", "/agents/roles", "/agents/schedules", "/bruteforce", "/cartographer",
    "/crawler", "/interceptor", "/intruder", "/proxy", "/repeater", "/reports", "/scanners",
    "/scope", "/settings",
  ]);
  for (const route of routes) assert.notEqual(activeHrefFor(route), null, route);
});

test("icons are unique per item and defined", () => {
  const icons = NAV_ITEMS.map((i) => i.icon);
  assert.equal(new Set(icons).size, icons.length);
  for (const icon of icons) assert.ok(NAV_ICONS[icon]?.length, icon);
});

test("active href: exact match and the /agents subpages", () => {
  assert.equal(activeHrefFor("/scanners"), "/scanners");
  assert.equal(activeHrefFor("/agents"), "/agents");
  assert.equal(activeHrefFor("/agents/roles"), "/agents");
  assert.equal(activeHrefFor("/agents/lessons"), "/agents");
  assert.equal(activeHrefFor("/agents/schedules"), "/agents");
  assert.equal(activeHrefFor("/nope"), null);
  assert.equal(isActiveItem(NAV_ITEMS.find((i) => i.href === "/agents")!, "/agents/roles"), true);
  assert.equal(isActiveItem(NAV_ITEMS.find((i) => i.href === "/agents")!, "/agents/lessons"), true);
});

test("sidebar markup: aria, nav label, popover and badge ids", () => {
  assert.match(sidebar, /<nav aria-label="Primary"/);
  assert.match(sidebar, /aria-labelledby=\{groupHeadingId\(group\.heading\)\}/);
  assert.match(sidebar, /aria-current=\{activeHref === item\.href \? "page" : undefined\}/);
  assert.match(sidebar, /popovertarget="sidebar-sessions-pop"/);
  assert.match(readFileSync(new URL("../src/navigation/nav.ts", import.meta.url), "utf8"), /badgeId: "sidebar-interceptor-badge"/);
  assert.match(readFileSync(new URL("../src/navigation/nav.ts", import.meta.url), "utf8"), /badgeId: "sidebar-scanners-badge"/);
  assert.match(sidebar, /id=\{item\.badgeId\}/);
  assert.doesNotMatch(sidebar, /hidden inline-flex/);
  assert.match(sidebar, /id="sidebar"/);
  assert.match(sidebar, /data-open=\{open\}/);
  assert.match(sidebar, /role="dialog" aria-modal="true" aria-labelledby="modal-switch-title"/);
  assert.match(sidebar, /role="dialog" aria-modal="true" aria-labelledby="modal-new-title"/);
  assert.match(sidebar, /e\.key !== "Escape"/);
  assert.match(sidebar, /toggleBtn\(\)\?\.focus\(\)/);
});

test("sidebar modals are resolved by id when used, not cached across swaps", () => {
  // The modals sit OUTSIDE the persisted <aside>, so ClientRouter replaces
  // them on every swap. A module-level reference goes stale after the first
  // navigation and the buttons do nothing until a reload; the script must look
  // each node up at the moment it acts.
  const moduleStart = sidebar.indexOf("<script>", sidebar.indexOf("</aside>"));
  const body = sidebar.slice(moduleStart);
  assert.doesNotMatch(body, /const switchModal = document\.getElementById/);
  assert.doesNotMatch(body, /const newModal = document\.getElementById/);
  assert.doesNotMatch(body, /const switchList = document\.getElementById/);
  assert.match(body, /const \$ = <T extends HTMLElement>\(id: string\): T \| null => document\.getElementById\(id\)/);
  // One delegated click handler on the document (bound once), and it decides
  // through the shared pure `clickAction`: a real click's target is an icon
  // or a <button>, so comparing event.target.id directly misses it.
  const clickHandlers = [...body.matchAll(/document\.addEventListener\("click"/g)];
  assert.equal(clickHandlers.length, 1, "one delegated click listener");
  assert.match(body, /import \{ clickAction \} from "@\/navigation\/delegatedClick"/);
  assert.match(body, /switch \(clickAction\(target\)\)/);
  assert.match(body, /case "retry-list": void refreshSessionList\(\); break;/);
  assert.doesNotMatch(body, /target\?\.id/, "no comparison against the raw target id");
  // Escape closes whichever modal is currently open; it also resolves by id.
  assert.match(body, /for \(const id of \["modal-switch", "modal-new"\]\)/);
});

test("the hamburger and the backdrop are decided by the same clickAction", () => {
  const base = readFileSync(new URL("../src/layouts/Base.astro", import.meta.url), "utf8");
  const moduleStart = base.indexOf("<script>", base.indexOf("</html>"));
  const body = base.slice(moduleStart);
  assert.match(body, /import \{ clickAction \} from "@\/navigation\/delegatedClick"/);
  assert.match(body, /if \(action === "open-sidebar"\) openSidebar\(\);/);
  // The backdrop close restores focus to the hamburger: the drawer is a modal
  // below `lg`, so dismissing it by pointer has to return focus to its
  // trigger, exactly like Escape does (closeSidebarAndRestoreFocus calls
  // closeSidebar under the hood).
  assert.match(body, /else if \(action === "close-sidebar"\) closeSidebarAndRestoreFocus\(\);/);
  assert.match(body, /function closeSidebarAndRestoreFocus\(\): void \{\s*closeSidebar\(\);\s*returnFocusToMenuButton\(\);/);
  // The click decision goes through `clickAction`, never a raw target id. (The
  // `close` listener for the palette does compare `event.target.id`, which is
  // a different question — which dialog closed — so scope this check to the
  // delegated click listeners.)
  const clickBlocks = [...body.matchAll(/document\.addEventListener\(\s*"click",[\s\S]*?\n  \);/g)].map((m) => m[0]);
  assert.ok(clickBlocks.length >= 1);
  for (const block of clickBlocks) {
    assert.doesNotMatch(block, /\(event\.target as Element \| null\)\?\.id/, "no raw target id in a click listener");
  }
});

test("drawerState: exact booleans for all four narrow x open combinations", () => {
  // Contract (Eric, 31-dic-2026):
  //  - narrow + open  : the panel IS the modal dialog; the page behind is inert.
  //  - narrow + closed: no role (the palette's modal gate reads role="dialog");
  //    the panel is off-screen and must be inert so Tab cannot reach it.
  //  - wide (either)  : plain sidebar — no role, nothing inert on either side.
  assert.deepEqual(drawerState({ narrow: true, open: true }), { modal: true, sidebarInert: false, backgroundInert: true });
  assert.deepEqual(drawerState({ narrow: true, open: false }), { modal: false, sidebarInert: true, backgroundInert: false });
  assert.deepEqual(drawerState({ narrow: false, open: true }), { modal: false, sidebarInert: false, backgroundInert: false });
  assert.deepEqual(drawerState({ narrow: false, open: false }), { modal: false, sidebarInert: false, backgroundInert: false });
});

test("the narrow-viewport drawer applies drawerState: role only when modal, inert both ways", () => {
  const base = readFileSync(new URL("../src/layouts/Base.astro", import.meta.url), "utf8");
  const moduleStart = base.indexOf("<script>", base.indexOf("</html>"));
  const body = base.slice(moduleStart);

  // The hamburger names itself and states what it controls.
  assert.match(base, /id="menu-btn"[\s\S]*aria-label="Open navigation menu"[\s\S]*aria-controls="sidebar"[\s\S]*aria-expanded="false"/);
  assert.match(body, /setMenuButtonExpanded\(true\)/);
  assert.match(body, /setMenuButtonExpanded\(false\)/);

  // The pure module decides; the DOM half just applies its three booleans.
  assert.match(body, /import \{ drawerState \} from "@\/navigation\/drawer"/);
  assert.match(body, /const state = drawerState\(\{\s*narrow: isDrawer\(\),\s*open: sidebar\.dataset\.open === "true",?\s*\}\)/);
  assert.match(body, /sidebar\.inert = state\.sidebarInert/);
  assert.match(body, /setBackgroundInert\(state\.backgroundInert\)/);
  assert.match(body, /syncDrawerRole\(state\.modal\)/);

  // The role lives inside `syncDrawerRole(modal)`: only the `modal` branch
  // writes role/aria-modal/aria-label, and the other removes them.
  assert.match(body, /if \(modal\) \{\s*sidebar\.setAttribute\("role", "dialog"\)/);
  assert.match(body, /sidebar\.removeAttribute\("role"\)/);
  assert.match(body, /sidebar\.removeAttribute\("aria-modal"\)/);
  assert.doesNotMatch(body, /isDrawer\(\)\) \{\s*sidebar\.setAttribute\("role", "dialog"\)/, "no role by width alone");

  // The background's inert never touches the sidebar or its own backdrop.
  assert.match(body, /if \(el === sidebar \|\| el\.id === "backdrop"\) continue;/);
  assert.match(body, /el\.inert = inert/);

  // Ordering: `openSidebar` syncs (which clears the panel's inert) BEFORE
  // moving focus inside; `closeSidebar` syncs (background inert cleared)
  // BEFORE `closeSidebarAndRestoreFocus` focuses the hamburger.
  const openAt = body.indexOf("function openSidebar()");
  const openBody = body.slice(openAt, body.indexOf("function returnFocusToMenuButton()"));
  assert.ok(openBody.indexOf("syncDrawer();") < openBody.indexOf("focusInsideDrawer();"), "sync before focus inside");
  assert.match(body, /function closeSidebarAndRestoreFocus\(\): void \{\s*closeSidebar\(\);\s*returnFocusToMenuButton\(\);/);
  const closeBody = body.slice(body.indexOf("function closeSidebar()"), body.indexOf("function openSidebar()"));
  assert.ok(closeBody.indexOf("syncDrawer();") >= 0, "closeSidebar syncs the state");

  // Escape closes the drawer and returns the focus to the hamburger.
  assert.match(body, /if \(event\.key === "Escape" && sidebarEl\(\)\?\.dataset\.open === "true"\)/);
  assert.match(body, /menuBtn\?\.focus\(\{ preventScroll: true \}\)/);
});

test("the drawer closes BEFORE the overlay it opens (palette / session modal) and the breakpoint reuses closeSidebar", () => {
  const base = readFileSync(new URL("../src/layouts/Base.astro", import.meta.url), "utf8");
  const moduleStart = base.indexOf("<script>", base.indexOf("</html>"));
  const body = base.slice(moduleStart);

  // Capture-phase click: runs before Sidebar's own delegated opener, which
  // module was registered first. Closes the drawer for the three outgoing
  // controls, and only for them (the plain Sessions popover toggle keeps it).
  const captureClickAt = body.search(/document\.addEventListener\(\r?\n\s*"click",/);
  assert.ok(captureClickAt > 0, "a capture-phase click listener exists");
  const captureClick = body.slice(captureClickAt, body.indexOf("// Ctrl+K / Cmd+K with the drawer open"));
  assert.match(captureClick, /if \(action !== "open-palette" && action !== "open-switch" && action !== "open-new"\) return;/);
  assert.match(captureClick, /closeSidebar\(\);/);
  assert.match(captureClick, /,\s*true,?\s*\);/);
  // It must not steal the focus the modal/palette is about to take.
  assert.doesNotMatch(captureClick, /returnFocusToMenuButton/);

  // Ctrl+K under lg with the drawer open: same capture-phase close, before
  // the palette's own keydown listener evaluates the modal gate.
  const ctrlKAt = body.indexOf("// Ctrl+K / Cmd+K with the drawer open");
  const ctrlK = body.slice(ctrlKAt, body.indexOf("function restoreDrawerFocusAfterOverlay"));
  assert.match(ctrlK, /event\.key\.toLowerCase\(\) !== "k"/);
  assert.match(ctrlK, /closeSidebar\(\);/);
  assert.match(ctrlK, /,\s*true,?\s*\);/);

  // After the overlay closes under lg, the focus never stays on a sidebar
  // control (inert) or on <body>: it goes to the hamburger. Both the palette
  // (`close` on the dialog, captured) and the session modals (the document
  // event Sidebar dispatches) share the same rule.
  assert.match(body, /function restoreDrawerFocusAfterOverlay\(\)/);
  assert.match(body, /const hiddenFocus = active !== null && active\.checkVisibility\(\) === false;/);
  assert.match(body, /if \(landedInSidebar \|\| hiddenFocus \|\| active === null \|\| active === document\.body\)/);
  assert.match(body, /pwnproxy:session-modal-closed/);
  assert.match(body, /\(event\.target as Element \| null\)\?\.id !== "command-palette"/);

  // The breakpoint crossing reuses `closeSidebar` instead of duplicating it,
  // and covers the narrow direction through `syncDrawer`.
  const breakAt = body.indexOf("const onDrawerBreakpoint");
  const breakBody = body.slice(breakAt, body.indexOf("drawerMedia.addEventListener"));
  assert.match(breakBody, /closeSidebar\(\);\s*return;/);
  assert.match(breakBody, /syncDrawer\(\);/);
  assert.doesNotMatch(breakBody, /dataset\.open = "false"/, "no duplicated body");
  // No stale/confusing comment about matchMedia's change event.
  assert.doesNotMatch(body, /A resize cannot fire a document resize event/);
});

test("badges: 0 hidden, 1 and many exact", () => {
  assert.equal(scannersBadgeText(0), null);
  assert.equal(scannersBadgeText(1), "1");
  assert.equal(scannersBadgeText(137), "137");
  assert.equal(interceptorPendingLabel(0), null);
  assert.equal(interceptorPendingLabel(1), "1 pending request");
  assert.equal(interceptorPendingLabel(3), "3 pending requests");
  assert.equal(interceptorPendingLabel(42), "42 pending requests");
  assert.equal(finishedScansLabel(0), null);
  assert.equal(finishedScansLabel(1), "1 finished scan");
  assert.equal(finishedScansLabel(3), "3 finished scans");
});

class FakeBadge {
  classes = new Set<string>(["hidden"]);
  textContent = "";
  attrs = new Map<string, string>();
  classList = {
    add: (c: string) => this.classes.add(c),
    remove: (c: string) => this.classes.delete(c),
  };
  setAttribute(k: string, v: string) { this.attrs.set(k, v); }
  removeAttribute(k: string) { this.attrs.delete(k); }
}

test("interceptor badge follows the real count down to 0", () => {
  const badge = new FakeBadge() as unknown as HTMLElement;
  updateInterceptorBadge(badge, 3);
  assert.equal(badge.textContent, "3");
  assert.equal(badge.attrs.get("aria-label"), "3 pending requests");
  assert.equal(badge.classes.has("hidden"), false);
  updateInterceptorBadge(badge, 1);
  assert.equal(badge.textContent, "1");
  assert.equal(badge.attrs.get("aria-label"), "1 pending request");
  updateInterceptorBadge(badge, 0);
  assert.equal(badge.textContent, "");
  assert.equal(badge.classes.has("hidden"), true);
  assert.equal(badge.attrs.has("aria-label"), false);
  // A failed read (or 503) leaves the badge hidden even after a visible count.
  updateInterceptorBadge(badge, 2);
  assert.equal(badge.textContent, "2");
  updateInterceptorBadge(badge, null);
  assert.equal(badge.textContent, "");
  assert.equal(badge.classes.has("hidden"), true);
});

test("scanners badge counts only distinct finished scans", () => {
  const tracker = createFinishedScanTracker();
  assert.equal(recordScanEvent(tracker, { type: "scan.started", task_id: "t1" }), 0);
  assert.equal(recordScanEvent(tracker, { type: "scan.coverage", task_id: "t1" }), 0);
  assert.equal(recordScanEvent(tracker, { type: "scan.completed", task_id: "t1" }), 1);
  assert.equal(recordScanEvent(tracker, { type: "scan.completed", task_id: "t1" }), 1);
  assert.equal(recordScanEvent(tracker, { type: "scan.completed", task_id: "t2" }), 2);
  assert.equal(recordScanEvent(tracker, { type: "interceptor" }), 2);
});

test("no dead badge presets: interceptor/scan_status have no server emitter", () => {
  const presets = readFileSync(new URL("../src/components/notification/TOAST_PRESETS.ts", import.meta.url), "utf8");
  assert.doesNotMatch(presets, /interceptor:|scan_status:/);
  assert.doesNotMatch(presets, /badgeTarget: "#sidebar-/);
  const layer = readFileSync(new URL("../src/components/notification/NotificationLayer.tsx", import.meta.url), "utf8");
  assert.match(layer, /msg\.type === "scan\.completed"/);
  assert.match(layer, /recordScanEvent/);
  assert.doesNotMatch(layer, /badgeTarget/);
  assert.match(sidebar, /getStatus\(\)/);
  assert.match(sidebar, /refreshInterceptorBadge/);
  const interceptorPage = readFileSync(new URL("../src/pages/interceptor/index.astro", import.meta.url), "utf8");
  assert.match(interceptorPage, /sidebar-interceptor-badge/);
  assert.match(interceptorPage, /status\.pending_count/);
});
