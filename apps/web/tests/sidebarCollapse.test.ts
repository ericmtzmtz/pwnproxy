import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  SIDEBAR_COLLAPSE_KEY,
  SIDEBAR_DESKTOP_QUERY,
  SIDEBAR_RAIL_WIDTH,
  collapseButtonLabel,
  collapseKeyAction,
  formatSidebarCollapsed,
  isTypingTarget,
  parseSidebarCollapsed,
  readSidebarCollapsed,
  readSidebarCollapsedFrom,
  sessionsPopoverPlacement,
  toggleCollapsed,
  writeSidebarCollapsed,
  writeSidebarCollapsedTo,
} from "../src/navigation/sidebarCollapse.ts";

const base = readFileSync(new URL("../src/layouts/Base.astro", import.meta.url), "utf8");
const sidebar = readFileSync(new URL("../src/ui/Sidebar.astro", import.meta.url), "utf8");
const theme = readFileSync(new URL("../src/ui/ThemeToggle.astro", import.meta.url), "utf8");
const css = readFileSync(new URL("../src/style.css", import.meta.url), "utf8");

test("storage key and rail width are the agreed ones", () => {
  assert.equal(SIDEBAR_COLLAPSE_KEY, "pwnproxy-sidebar-collapsed");
  assert.equal(SIDEBAR_RAIL_WIDTH, 56);
  assert.equal(SIDEBAR_DESKTOP_QUERY, "(min-width: 64rem)");
});

test("only the exact strings true/false decide the state", () => {
  assert.equal(parseSidebarCollapsed("true"), true);
  assert.equal(parseSidebarCollapsed("false"), false);
  for (const bad of [null, undefined, "", "1", "True", "TRUE", "yes", "on", true, false, 0, 1, {}, []]) {
    assert.equal(parseSidebarCollapsed(bad), false, JSON.stringify(bad));
  }
  assert.equal(formatSidebarCollapsed(true), "true");
  assert.equal(formatSidebarCollapsed(false), "false");
});

test("reading tolerates corrupt values and a throwing or missing storage", () => {
  assert.equal(readSidebarCollapsed({ getItem: () => "true" }), true);
  assert.equal(readSidebarCollapsed({ getItem: () => "false" }), false);
  assert.equal(readSidebarCollapsed({ getItem: () => "bogus" }), false);
  assert.equal(readSidebarCollapsed({ getItem: () => null }), false);
  assert.equal(readSidebarCollapsed({ getItem: () => { throw new Error("blocked"); } }), false);
  assert.equal(readSidebarCollapsed(null), false);
  assert.equal(readSidebarCollapsed(undefined), false);
});

test("writing uses the shared key and swallows a blocked storage", () => {
  const seen: Array<[string, string]> = [];
  writeSidebarCollapsed({ setItem: (k, v) => { seen.push([k, v]); } }, true);
  writeSidebarCollapsed({ setItem: (k, v) => { seen.push([k, v]); } }, false);
  assert.deepEqual(seen, [
    ["pwnproxy-sidebar-collapsed", "true"],
    ["pwnproxy-sidebar-collapsed", "false"],
  ]);
  assert.doesNotThrow(() => writeSidebarCollapsed({ setItem: () => { throw new Error("blocked"); } }, true));
  assert.doesNotThrow(() => writeSidebarCollapsed(null, true));
  assert.doesNotThrow(() => writeSidebarCollapsed(undefined, true));
});

test("the accessor guard covers window.localStorage throwing on the property access itself", () => {
  // Reading `window.localStorage` in a sandboxed iframe throws a SecurityError
  // BEFORE getItem is called; a try/catch inside readSidebarCollapsed never
  // sees it. The guarded wrappers take the accessor and catch the throw.
  assert.equal(
    readSidebarCollapsedFrom(() => { throw new Error("SecurityError"); }),
    false,
  );
  assert.equal(
    readSidebarCollapsedFrom(() => undefined),
    false,
  );
  assert.equal(
    readSidebarCollapsedFrom(() => ({ getItem: (k) => (k === "pwnproxy-sidebar-collapsed" ? "true" : null) })),
    true,
  );
  assert.doesNotThrow(() => writeSidebarCollapsedTo(() => { throw new Error("SecurityError"); }, true));
  const seen: Array<[string, string]> = [];
  writeSidebarCollapsedTo(() => ({ setItem: (k, v) => { seen.push([k, v]); } }), true);
  assert.deepEqual(seen, [["pwnproxy-sidebar-collapsed", "true"]]);
});

test("toggle flips and labels name the action of each state", () => {
  assert.equal(toggleCollapsed(false), true);
  assert.equal(toggleCollapsed(true), false);
  assert.equal(collapseButtonLabel(false), "Collapse sidebar");
  assert.equal(collapseButtonLabel(true), "Expand sidebar");
});

test("Ctrl+B / Cmd+B toggles only on desktop, outside fields and modals", () => {
  const key = { key: "b", ctrl: true, meta: false, alt: false, shift: false };
  const state = { desktop: true, modalOpen: false, typing: false };
  assert.equal(collapseKeyAction(key, state), "toggle");
  assert.equal(collapseKeyAction({ ...key, ctrl: false, meta: true }, state), "toggle");
  assert.equal(collapseKeyAction({ ...key, key: "B" }, state), "toggle");
  // Below lg: never (the rail does not exist there).
  assert.equal(collapseKeyAction(key, { ...state, desktop: false }), "ignore");
  // Modal open: never.
  assert.equal(collapseKeyAction(key, { ...state, modalOpen: true }), "ignore");
  // Typing in a field: never.
  assert.equal(collapseKeyAction(key, { ...state, typing: true }), "ignore");
  // Composing text: never.
  assert.equal(collapseKeyAction({ ...key, composing: true }, state), "ignore");
  // No modifier, or extra modifiers: never.
  assert.equal(collapseKeyAction({ ...key, ctrl: false }, state), "ignore");
  assert.equal(collapseKeyAction({ ...key, alt: true }, state), "ignore");
  assert.equal(collapseKeyAction({ ...key, shift: true }, state), "ignore");
  // Another key: never.
  assert.equal(collapseKeyAction({ ...key, key: "k" }, state), "ignore");
  assert.equal(collapseKeyAction({ ...key, key: "v" }, state), "ignore");
});

test("typing targets are the text fields and contenteditable", () => {
  assert.equal(isTypingTarget({ tagName: "INPUT" }), true);
  assert.equal(isTypingTarget({ tagName: "input" }), true);
  assert.equal(isTypingTarget({ tagName: "TEXTAREA" }), true);
  assert.equal(isTypingTarget({ tagName: "SELECT" }), true);
  assert.equal(isTypingTarget({ tagName: "div", isContentEditable: true }), true);
  assert.equal(isTypingTarget({ tagName: "div", isContentEditable: "plaintext-only" }), true);
  assert.equal(isTypingTarget({ tagName: "DIV", isContentEditable: false }), false);
  assert.equal(isTypingTarget({ tagName: "BUTTON" }), false);
  assert.equal(isTypingTarget({ tagName: "A" }), false);
  assert.equal(isTypingTarget({ tagName: "BODY" }), false);
  assert.equal(isTypingTarget(null), false);
  assert.equal(isTypingTarget(undefined), false);
});

test("sessions popover: above the trigger expanded, hugging the button's right edge collapsed", () => {
  const shared = {
    triggerLeft: 8,
    triggerRight: 48,
    triggerTop: 740,
    triggerBottom: 772,
    popWidth: 192,
    popHeight: 80,
    viewportWidth: 1440,
    viewportHeight: 800,
  };
  // Expanded: directly above, left-aligned with the trigger (4 px floor).
  assert.deepEqual(sessionsPopoverPlacement({ ...shared, collapsed: false }), { left: 8, top: 656 });
  assert.deepEqual(
    sessionsPopoverPlacement({ ...shared, collapsed: false, triggerTop: 60 }),
    { left: 8, top: 4 },
  );
  // Collapsed at 1440: left edge = triggerRight (rail inner edge) + 4 = 52,
  // bottom-aligned with the trigger.
  assert.deepEqual(sessionsPopoverPlacement({ ...shared, collapsed: true }), { left: 52, top: 692 });
  // The left edge does NOT depend on the popover width: a 100 px popover
  // still sits at 52, not at 48 + 100 + 4.
  assert.deepEqual(
    sessionsPopoverPlacement({ ...shared, collapsed: true, popWidth: 100 }),
    { left: 52, top: 692 },
  );
  // Collapsed at the lg edge (1024): still fits beside the rail.
  assert.deepEqual(
    sessionsPopoverPlacement({ ...shared, collapsed: true, viewportWidth: 1024 }),
    { left: 52, top: 692 },
  );
  // Much narrower than lg (200): beside does not fit (52 + 192 > 200 - 4) ->
  // above, still starting at the trigger's right edge, clamped to maxLeft
  // (200 - 4 - 192 = 4, so 52 is clamped down to 4); the trigger stays clear.
  assert.deepEqual(
    sessionsPopoverPlacement({ ...shared, collapsed: true, viewportWidth: 200 }),
    { left: 4, top: 656 },
  );
  // At exactly the width where beside just fits (52 + 192 + 4 = 248): the
  // beside branch is taken, bottom-aligned.
  assert.deepEqual(
    sessionsPopoverPlacement({ ...shared, collapsed: true, viewportWidth: 248 }),
    { left: 52, top: 692 },
  );
  // One px narrower: above, clamped to maxLeft (247 - 4 - 192 = 51).
  assert.deepEqual(
    sessionsPopoverPlacement({ ...shared, collapsed: true, viewportWidth: 247 }),
    { left: 51, top: 656 },
  );
  // A trigger nearer the viewport bottom: the beside position is clamped up
  // (viewportHeight - EDGE - popHeight = 800 - 4 - 80 = 716).
  assert.deepEqual(
    sessionsPopoverPlacement({ ...shared, collapsed: true, triggerTop: 790, triggerBottom: 822 }),
    { left: 52, top: 716 },
  );
});

/** The inline <head> script in Base.astro that sets <html data-collapsed>. */
function collapseHeadScript(): string {
  const start = base.indexOf("pwnproxy-sidebar-collapsed");
  assert.ok(start > -1, "Base.astro has the collapse head script");
  const open = base.lastIndexOf("<script", start);
  const close = base.indexOf("</script>", start);
  return base.slice(open, close);
}

test("inline head script sets <html data-collapsed> before first paint with the same key and rules", () => {
  const script = collapseHeadScript();
  const head = base.slice(0, base.indexOf("</head>"));
  assert.ok(head.includes("pwnproxy-sidebar-collapsed"), "the script is in <head>");
  assert.ok(base.indexOf("pwnproxy-sidebar-collapsed") < base.indexOf("<body"), "runs before any content");
  assert.ok(script.includes('localStorage.getItem("pwnproxy-sidebar-collapsed") === "true"'), "exact true check, same key");
  assert.ok(script.includes('document.documentElement.dataset.collapsed = collapsed ? "true" : "false"'), "writes the mark on <html>");
  // Every storage access is guarded.
  const reads = script.split("localStorage.").slice(1);
  assert.equal(reads.length, 1);
  assert.ok(script.includes("try {") && script.includes("catch (err)"), "storage guarded");
  // A throwing storage must fall back to expanded, not throw.
  assert.ok(script.includes("var collapsed = false;"), "default is expanded");
});

test("sidebar markup: toggle button in the header, both states, accessible name, shortcut", () => {
  // The toggle is in the header, before the Search button row.
  const headerStart = sidebar.indexOf('class="flex shrink-0 items-center gap-2 border-b border-neutral-800 px-4 py-3"');
  const headerEnd = sidebar.indexOf("</div>", headerStart);
  const header = sidebar.slice(headerStart, headerEnd);
  assert.ok(header.includes('id="sidebar-collapse-toggle"'), "toggle in the header");
  assert.ok(header.includes('aria-label="Collapse sidebar"'), "initial name");
  assert.ok(header.includes('aria-expanded="true"'), "initial expanded");
  assert.ok(header.includes('aria-controls="sidebar"'), "controls the sidebar");
  assert.ok(header.includes('aria-keyshortcuts="Control+B Meta+B"'), "advertises the shortcut");
  assert.ok(header.includes("hidden"), "hidden below lg (only shown at lg)");
  assert.ok(header.includes("lg:inline-flex"), "shown at lg");
  assert.ok(header.includes('type="button"'), "a real button");
  assert.ok(header.includes("data-tip="), "carries a tooltip");
  // The chip takes the auto margin and the button follows it: one right-aligned
  // group (a long name truncates in the chip, the button keeps its 28 px box).
  const chip = header.slice(header.indexOf('id="sidebar-session-name"'), header.indexOf(">", header.indexOf('id="sidebar-session-name"')));
  assert.ok(chip.includes("ml-auto"), "the session chip carries ml-auto");
  const btn = header.slice(header.indexOf('id="sidebar-collapse-toggle"'), header.indexOf(">", header.indexOf('id="sidebar-collapse-toggle"')));
  assert.ok(!btn.includes("ml-auto"), "the toggle does not carry a second ml-auto");
  // The inline script in the aside applies the stored state before paint.
  const inline = sidebar.slice(sidebar.indexOf("is:inline"), sidebar.indexOf("</script>", sidebar.indexOf("is:inline")));
  assert.ok(inline.includes('localStorage.getItem("pwnproxy-sidebar-collapsed") === "true"'), "inline mirrors the key");
  assert.ok(inline.includes('btn.setAttribute("aria-expanded", collapsed ? "false" : "true")'), "inline sets aria-expanded");
});

test("sidebar module: click toggles, shortcut is document-level, state re-syncs after a swap", () => {
  const moduleStart = sidebar.indexOf("<script>", sidebar.indexOf("</aside>"));
  const body = sidebar.slice(moduleStart);
  assert.ok(body.includes('collapseBtn()?.addEventListener("click"'), "click bound once on the persisted aside");
  assert.ok(body.includes('document.addEventListener("keydown", onCollapseKeyDown)'), "shortcut at document level");
  assert.ok(body.includes("window.matchMedia(SIDEBAR_DESKTOP_QUERY).matches"), "desktop gate uses the shared query");
  assert.ok(body.includes("isTypingTarget(event.target as HTMLElement | null)"), "typing gate");
  assert.ok(body.includes("anyModalOpen()"), "modal gate");
  // after-swap restores the mark inside the transition step (before paint).
  const afterSwap = body.slice(body.indexOf('document.addEventListener("astro:after-swap"'));
  assert.ok(afterSwap.includes("applyCollapsedState(currentCollapsed())"), "re-syncs after swap");
  assert.ok(
    body.indexOf("applyCollapsedState(currentCollapsed())") <
      body.indexOf('document.addEventListener("astro:page-load"'),
    "the swap hook is installed before page-load",
  );
  assert.ok(body.includes('applyCollapsedState(event.newValue === "true")'), "follows other tabs");
  // Popover placement now goes through the pure rule.
  assert.ok(body.includes("sessionsPopoverPlacement({"), "popover uses the pure placement");
  assert.ok(body.includes("triggerRight: trigger.right,"), "popover hugs the trigger's right edge");
  // Storage access goes through the guarded accessor (window.localStorage can
  // throw on the property access itself, before readSidebarCollapsed runs).
  assert.ok(body.includes("const windowStorage = () => window.localStorage;"), "single accessor");
  assert.ok(body.includes("readSidebarCollapsedFrom(windowStorage)"), "reads through the guard");
  assert.ok(body.includes("writeSidebarCollapsedTo(windowStorage, collapsed)"), "writes through the guard");
  assert.ok(!body.includes("readSidebarCollapsed(window.localStorage)"), "no unguarded access");
  assert.ok(!body.includes("writeSidebarCollapsed(window.localStorage"), "no unguarded write");
});

test("rail CSS: 56 px at lg only, labels visually hidden (name kept), divider headings, badge over the icon, theme stack, reduced motion", () => {
  const ios = css.indexOf("/* ── Collapsible sidebar");
  assert.ok(ios > -1, "the collapse block exists");
  const block = css.slice(ios);
  // Only under lg: the first rule inside the media query is the collapsed width.
  const media = block.indexOf("@media (min-width: 64rem)");
  assert.ok(media > -1, "scoped to lg and up");
  const collapsed = block.slice(media);
  // The mark lives on <html> (the server-rendered <aside> attributes are reset
  // by the router on every swap; <html data-collapsed> is set before paint and
  // re-synced in astro:after-swap).
  const markLiteral = 'html[data-collapsed="true"] #sidebar';
  const mark = String.raw`html\[data-collapsed="true"\] #sidebar`;
  assert.match(collapsed, /html\[data-collapsed="true"\] #sidebar\s*\{\s*width:\s*var\(--sb-rail-w\);\s*\}/);
  assert.match(block, /--sb-rail-w:\s*56px;/);
  assert.match(block, /--sb-full-w:\s*16rem;/);
  // Labels must NOT be display:none (the text names the link/button): the
  // visually-hidden pattern (out of flow, 1px, clipped) keeps them readable
  // by assistive tech and contributes no flex gap.
  assert.ok(collapsed.includes(`${markLiteral} .sb-label`), "labels handled in the rail");
  const labelRule = collapsed.match(new RegExp(`${mark} \\.sb-label\\s*\\{[^}]*\\}`));
  assert.ok(labelRule, "the .sb-label rail rule exists");
  assert.ok(labelRule[0].includes("position: absolute;"), "out of flow: no space, no gap");
  assert.ok(labelRule[0].includes("width: 1px;") && labelRule[0].includes("height: 1px;"), "1px box");
  assert.ok(labelRule[0].includes("clip-path: inset(50%);"), "clipped");
  assert.ok(labelRule[0].includes("white-space: nowrap;"), "one line");
  assert.ok(!/display:\s*none/.test(labelRule[0]), "labels are not display:none");
  // Ornaments (the Sessions chevron and the kbd hint) DO go to display:none.
  assert.match(collapsed, new RegExp(`${mark} #sidebar-command-palette kbd,\\s*${mark} #sidebar-sessions-chevron\\s*\\{\\s*display:\\s*none;`));
  // The h2 keeps its own rule (no .sb-label class on it any more) and shrinks
  // to a 1px divider; its text lives in a .sb-label span that keeps the name.
  assert.match(collapsed, new RegExp(`${mark} section > h2\\s*\\{[^}]*height:\\s*1px;[^}]*background:\\s*var\\(--color-neutral-800\\)`));
  assert.ok(sidebar.includes('<h2 id={groupHeadingId(group.heading)} class="px-3 pb-1 text-[11px] font-semibold uppercase tracking-wider text-muted-500"><span class="sb-label">'), "heading text is in a visually hidden span");
  // Badge over the icon, scoped to the nav, only when it has a count AND text
  // (hidden at zero, empty at zero: no empty dot).
  assert.match(collapsed, new RegExp(`${mark} #sidebar-nav a\\[data-tip\\] > span\\[id\\$="-badge"\\]:not\\(\\.hidden\\):not\\(:empty\\)\\s*\\{[^}]*position:\\s*absolute`));
  // Theme options stack vertically, 28px tall, text hidden.
  assert.match(collapsed, new RegExp(`${mark} \\.theme-group\\s*\\{[^}]*flex-direction:\\s*column`));
  assert.match(collapsed, new RegExp(`${mark} \\.theme-group \\.theme-option\\s*\\{[^}]*height:\\s*28px`));
  assert.match(collapsed, new RegExp(`${mark} \\.theme-group \\.theme-pill-text\\s*\\{\\s*display:\\s*none;`));
  // The collapse toggle is centred: no auto margin in the column header.
  assert.match(collapsed, new RegExp(`${mark} #sidebar-collapse-toggle\\s*\\{\\s*margin-left:\\s*0;\\s*\\}`));
  // Short width transition, disabled under reduced motion.
  assert.match(block, /#sidebar\s*\{[^}]*transition:\s*width 150ms ease;/);
  assert.match(block, /@media \(prefers-reduced-motion: reduce\)\s*\{\s*#sidebar\s*\{\s*transition:\s*none;\s*\}\s*\}/);
  // Tooltip is fixed (outside the nav's scroll), never clipped by overflow.
  assert.match(block, /#sidebar-tooltip\s*\{[^}]*position:\s*fixed;[^}]*pointer-events:\s*none;/);
});

test("tooltip: every rail control carries a data-tip label and the theme keeps all three names", () => {
  // Every nav link, the Dashboard link, Settings, Sessions and Search.
  assert.ok(sidebar.includes("data-tip={DASHBOARD_ITEM.label}"), "dashboard tooltip");
  assert.ok(sidebar.includes("data-tip={item.label}"), "group item tooltip");
  assert.ok(sidebar.includes("data-tip={settings.label}"), "settings tooltip");
  assert.ok(sidebar.includes('data-tip="Sessions"'), "sessions tooltip");
  assert.ok(sidebar.includes('data-tip="Search commands (Ctrl+K)"'), "search tooltip");
  assert.ok(sidebar.includes('data-tip="Collapse sidebar (Ctrl+B)"'), "toggle tooltip");
  // Theme: aria-label + tooltip per radio, all three values present.
  for (const label of ["Light", "Dark", "System"]) {
    assert.ok(theme.includes(`label: "${label}"`), `theme option ${label}`);
  }
  assert.equal(theme.match(/data-tip=\{opt\.label\}/g)?.length, 1, "each option has a tooltip");
  assert.equal(theme.match(/aria-label=\{opt\.label\}/g)?.length, 1, "each radio is named by its option");
  // The active session name stays reachable in the Sessions tooltip.
  assert.ok(sidebar.includes("sessionsToggle.dataset.tip = label"), "sessions tooltip carries the session");
  // ...and in the Sessions control's accessible NAME (the chip in the header
  // is a different element, and a data-tip is not a name): an always sr-only
  // span inside the button (never painted in either state), filled from
  // fetchSession.
  assert.ok(sidebar.includes('<span id="sidebar-session-label" class="sr-only"></span>'), "session name span inside Sessions");
  assert.ok(sidebar.includes("if (sessionLabel) sessionLabel.textContent = data.name ? ` (${data.name})` : \"\";"), "session name fills it");
  // The Search button's text is its .sb-label span (no bare text node), so its
  // name survives the rail; the span keeps "Search" on its own line, which the
  // palette test's /^\s*Search$/m reads.
  assert.match(sidebar, /<span class="sb-label">\s*\n\s*Search\s*\n\s*<\/span>/, "search text in a .sb-label span");
  assert.match(sidebar, /^\s*Search$/m, "search stays on its own line");
  // Every nav link carries a .sb-label name span (Dashboard + groups + Settings).
  assert.ok(sidebar.includes('<span class="sb-label">{DASHBOARD_ITEM.label}</span>'), "dashboard label span");
  assert.ok(sidebar.includes('<span class="sb-label">{item.label}</span>'), "item label span");
  assert.ok(sidebar.includes('<span class="sb-label">{settings.label}</span>'), "settings label span");
});
