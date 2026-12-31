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

test("every page has a nav entry (roles maps to Agents)", () => {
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
    "/", "/agents", "/agents/roles", "/bruteforce", "/cartographer", "/crawler", "/interceptor",
    "/intruder", "/proxy", "/repeater", "/reports", "/scanners", "/scope", "/settings",
  ]);
  for (const route of routes) assert.notEqual(activeHrefFor(route), null, route);
});

test("icons are unique per item and defined", () => {
  const icons = NAV_ITEMS.map((i) => i.icon);
  assert.equal(new Set(icons).size, icons.length);
  for (const icon of icons) assert.ok(NAV_ICONS[icon]?.length, icon);
});

test("active href: exact match and /agents/roles", () => {
  assert.equal(activeHrefFor("/scanners"), "/scanners");
  assert.equal(activeHrefFor("/agents"), "/agents");
  assert.equal(activeHrefFor("/agents/roles"), "/agents");
  assert.equal(activeHrefFor("/nope"), null);
  assert.equal(isActiveItem(NAV_ITEMS.find((i) => i.href === "/agents")!, "/agents/roles"), true);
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
  assert.match(body, /else if \(action === "close-sidebar"\) closeSidebar\(\);/);
  assert.doesNotMatch(body, /\(event\.target as Element \| null\)\?\.id/);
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
