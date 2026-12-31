import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  SIDEBAR_REVEAL_MARGIN,
  SIDEBAR_SCROLL_KEY,
  clampScrollTop,
  formatSidebarScroll,
  parseSidebarScroll,
  readSidebarScroll,
  revealScrollTop,
  writeSidebarScroll,
} from "../src/navigation/sidebarScroll.ts";

const sidebar = readFileSync(new URL("../src/ui/Sidebar.astro", import.meta.url), "utf8");
const css = readFileSync(new URL("../src/style.css", import.meta.url), "utf8");

/** The inline script that runs right after the nav, verbatim. */
function inlineNavScript(): string {
  const start = sidebar.indexOf("is:inline");
  assert.ok(start > -1, "Sidebar.astro has an is:inline script");
  const open = sidebar.lastIndexOf("<script", start);
  const close = sidebar.indexOf("</script>", start);
  return sidebar.slice(open, close);
}

test("storage key is the agreed pwnproxy-sidebar-scroll", () => {
  assert.equal(SIDEBAR_SCROLL_KEY, "pwnproxy-sidebar-scroll");
  assert.equal(SIDEBAR_REVEAL_MARGIN, 8);
});

test("stored offset parses only whole non-negative numbers", () => {
  assert.equal(parseSidebarScroll("0"), 0);
  assert.equal(parseSidebarScroll("120"), 120);
  assert.equal(parseSidebarScroll(" 240 "), 240);
  assert.equal(parseSidebarScroll("120.5"), 120.5);
  for (const bad of [
    null, undefined, "", " ", "abc", "12px", "-5", "+5", "1e3", "0x10",
    "NaN", "Infinity", "120,5", "١٢٠", 120, 0, true, {}, [],
  ]) {
    assert.equal(parseSidebarScroll(bad), null, JSON.stringify(bad));
  }
});

test("scroll offsets clamp to the scrollable range", () => {
  assert.equal(clampScrollTop(500, 600), 500);
  assert.equal(clampScrollTop(-5, 600), 0);
  assert.equal(clampScrollTop(700, 600), 600);
  assert.equal(clampScrollTop(100, -20), 0);
  assert.equal(clampScrollTop(NaN, 600), 0);
  assert.equal(clampScrollTop(Infinity, 600), 0);
  assert.equal(clampScrollTop(100, NaN), 0);
});

test("persisted value is a whole, non-negative number", () => {
  assert.equal(formatSidebarScroll(0), "0");
  assert.equal(formatSidebarScroll(120.4), "120");
  assert.equal(formatSidebarScroll(120.5), "121");
  assert.equal(formatSidebarScroll(-3), "0");
  assert.equal(formatSidebarScroll(NaN), "0");
  assert.equal(formatSidebarScroll(Infinity), "0");
});

test("reading tolerates corrupt values and a throwing or missing storage", () => {
  assert.equal(readSidebarScroll({ getItem: () => "240" }), 240);
  assert.equal(readSidebarScroll({ getItem: () => "0" }), 0);
  assert.equal(readSidebarScroll({ getItem: () => "bogus" }), null);
  assert.equal(readSidebarScroll({ getItem: () => null }), null);
  assert.equal(readSidebarScroll({ getItem: () => { throw new Error("blocked"); } }), null);
  assert.equal(readSidebarScroll(null), null);
  assert.equal(readSidebarScroll(undefined), null);
});

test("writing uses the shared key and swallows a blocked storage", () => {
  const seen: Array<[string, string]> = [];
  writeSidebarScroll({ setItem: (k, v) => { seen.push([k, v]); } }, 240.6);
  writeSidebarScroll({ setItem: (k, v) => { seen.push([k, v]); } }, -4);
  assert.deepEqual(seen, [
    ["pwnproxy-sidebar-scroll", "241"],
    ["pwnproxy-sidebar-scroll", "0"],
  ]);
  assert.doesNotThrow(() => writeSidebarScroll({ setItem: () => { throw new Error("blocked"); } }, 10));
  assert.doesNotThrow(() => writeSidebarScroll(null, 10));
  assert.doesNotThrow(() => writeSidebarScroll(undefined, 10));
});

test("reveal leaves the offset alone when the active link is fully visible with margin", () => {
  assert.equal(
    revealScrollTop({ scrollTop: 100, clientHeight: 400, scrollHeight: 1000, itemTop: 200, itemHeight: 32 }),
    100,
  );
  // Exactly touching both margins is still visible.
  assert.equal(
    revealScrollTop({ scrollTop: 100, clientHeight: 400, scrollHeight: 1000, itemTop: 108, itemHeight: 32 }),
    100,
  );
  assert.equal(
    revealScrollTop({ scrollTop: 100, clientHeight: 400, scrollHeight: 1000, itemTop: 460, itemHeight: 32 }),
    100,
  );
  // A custom margin of 0 accepts the bare edge.
  assert.equal(
    revealScrollTop({ scrollTop: 0, clientHeight: 400, scrollHeight: 1000, itemTop: 0, itemHeight: 32, margin: 0 }),
    0,
  );
});

test("reveal moves the minimum: one pixel less would clip the margin", () => {
  // 361 + 32 + 8 = 401 > 400, one pixel past the bottom margin.
  assert.equal(
    revealScrollTop({ scrollTop: 0, clientHeight: 400, scrollHeight: 1000, itemTop: 361, itemHeight: 32 }),
    1,
  );
  // 100 - 8 = 92 < 100, one pixel above the top margin is already enough.
  assert.equal(
    revealScrollTop({ scrollTop: 100, clientHeight: 400, scrollHeight: 1000, itemTop: 109, itemHeight: 32 }),
    100,
  );
  assert.equal(
    revealScrollTop({ scrollTop: 100, clientHeight: 400, scrollHeight: 1000, itemTop: 107, itemHeight: 32 }),
    99,
  );
});

test("reveal handles the bottom and top edges and clamps to the scroll range", () => {
  assert.equal(
    revealScrollTop({ scrollTop: 0, clientHeight: 400, scrollHeight: 1000, itemTop: 600, itemHeight: 32 }),
    240,
  );
  assert.equal(
    revealScrollTop({ scrollTop: 300, clientHeight: 400, scrollHeight: 1000, itemTop: 100, itemHeight: 32 }),
    92,
  );
  // A link at the very end of the list: the 8 px margin cannot fit below it.
  assert.equal(
    revealScrollTop({ scrollTop: 100, clientHeight: 400, scrollHeight: 1000, itemTop: 980, itemHeight: 32 }),
    600,
  );
  // Content shorter than the viewport: nothing scrolls.
  assert.equal(
    revealScrollTop({ scrollTop: 100, clientHeight: 400, scrollHeight: 300, itemTop: 10, itemHeight: 32 }),
    0,
  );
});

test("inline nav script restores before paint, mirrors the module, and never uses scrollIntoView", () => {
  const script = inlineNavScript();
  const navClose = sidebar.indexOf("</nav>");
  const asideClose = sidebar.indexOf("</aside>");
  assert.ok(navClose > -1 && asideClose > navClose);
  // The nav is a flex child of the sidebar: its height only settles once the
  // footer inside the aside is parsed, so the script must come after </aside>
  // and still be the first script (parser-blocking, before first paint).
  assert.equal(sidebar.indexOf("<script", navClose), sidebar.indexOf(script),
    "the scroll script is the first script after the nav");
  assert.ok(sidebar.indexOf(script) > asideClose, "the script sits after the whole aside is parsed");
  assert.ok(sidebar.indexOf(script) < sidebar.indexOf("modal-switch"), "the script runs before the modals");

  assert.ok(script.includes('var KEY = "pwnproxy-sidebar-scroll"'), "same storage key as the module");
  assert.ok(script.includes("var MARGIN = 8"), "same margin as the module");
  assert.ok(script.includes("sessionStorage.getItem(KEY)"), "reads the session key");
  assert.ok(script.includes("sessionStorage.setItem(KEY"), "writes the session key");
  assert.ok(script.includes('document.getElementById("sidebar-nav")'), "targets the nav by its id");
  assert.ok(sidebar.includes('<nav aria-label="Primary" id="sidebar-nav"'), "the nav carries that id");
  assert.ok(script.includes('a[aria-current="page"]'), "reads the active link from aria-current");
  assert.ok(script.includes('window.addEventListener("pagehide", save)'), "saves on the way out");
  assert.ok(!script.includes("scrollIntoView"), "must not move other containers");
  assert.ok(!/window\.scrollTo|document\.documentElement\.scrollTop/.test(script), "only the nav scrolls");

  // Every storage access is guarded: a blocked sessionStorage must not break the page.
  const reads = script.split("sessionStorage.").slice(1);
  assert.equal(reads.length, 2);
  for (const access of reads) {
    const lineStart = script.lastIndexOf("\n", script.indexOf(`sessionStorage.${access}`));
    const line = script.slice(lineStart, script.indexOf("\n", lineStart + 1));
    assert.ok(line.includes("try {"), `guarded: ${line.trim()}`);
    assert.ok(line.includes("catch"), `caught: ${line.trim()}`);
  }
  // The nav is found by id only: the script is not tied to the markup around it.
  assert.ok(script.includes("if (!nav) return;"));
});

test("menu rows stay compact enough to fit the list in a short window", () => {
  const linkClass = sidebar.slice(sidebar.indexOf("function linkClass"), sidebar.indexOf("---", sidebar.indexOf("function linkClass")));
  assert.ok(linkClass.includes("py-1.5"), "link rows use the compact vertical padding");
  assert.ok(linkClass.includes("leading-5"), "link rows use the compact line box");
  assert.ok(linkClass.includes("text-sm"), "font size is kept");
  assert.ok(sidebar.includes('class="flex shrink-0 items-center gap-2 border-b border-neutral-800 px-4 py-3"'), "header is compact");
  assert.ok(sidebar.includes('<section aria-labelledby={groupHeadingId(group.heading)} class="mt-3">'), "group spacing is compact");
  assert.ok(sidebar.includes("px-3 pb-1 text-[11px]"), "group headings are compact");
  assert.ok(css.includes("#sidebar-nav"), "nav scrollbar gutter is reserved in the stylesheet");
  assert.match(css, /#sidebar-nav\s*\{[^}]*scrollbar-gutter:\s*stable/);
});

test("module script keeps the persisted nav scroll across a client-side swap", () => {
  const moduleStart = sidebar.indexOf("<script>", sidebar.indexOf("</aside>"));
  assert.ok(moduleStart > -1, "Sidebar.astro has its module script");
  const moduleScript = sidebar.slice(moduleStart, sidebar.indexOf("</script>", moduleStart));
  // The aside is moved into the new body during the swap, which resets the nav
  // to the top: take the offset before the swap and put it back after it.
  const before = moduleScript.indexOf('document.addEventListener("astro:before-swap"');
  const after = moduleScript.indexOf('document.addEventListener("astro:after-swap"');
  const pageLoad = moduleScript.indexOf('document.addEventListener("astro:page-load"');
  assert.ok(before > -1 && after > before, "saves before the swap and restores after it");
  assert.ok(pageLoad > after, "the page-load hook runs after the restore hook is installed");
  assert.ok(moduleScript.includes("nav.scrollTop = clampScrollTop(savedNavScroll, max)"));
  assert.ok(moduleScript.includes("syncActiveLink();"));
  assert.ok(moduleScript.includes("refreshBadgeWhenSessionReady();"));
  // The module hook must be registered once, not per page-load.
  assert.equal(moduleScript.split('document.addEventListener("astro:page-load"').length - 1, 1);
});

test("styles enable cross-document view transitions, a still sidebar and reduced-motion opt-out", () => {
  assert.match(css, /@view-transition\s*\{\s*navigation:\s*auto;\s*\}/);
  assert.match(css, /#sidebar\s*\{[^}]*view-transition-name:\s*sidebar/);
  assert.match(
    css,
    /@media \(prefers-reduced-motion: reduce\)\s*\{\s*@view-transition\s*\{\s*navigation:\s*none;\s*\}\s*\}/,
  );
  assert.match(css, /::view-transition-old\(root\)[^{]*\{[^}]*animation-duration:\s*100ms/);
  assert.match(css, /::view-transition-new\(root\)[^{]*\{[^}]*animation-duration:\s*100ms/);
  // The sidebar's own picture swaps instantly: no fade on the list itself.
  assert.match(css, /::view-transition-old\(sidebar\),\s*::view-transition-new\(sidebar\)\s*\{[^}]*animation-duration:\s*0s/);
});
