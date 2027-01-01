import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  buildCommands,
  filterCommands,
  groupResults,
  guardStateFrom,
  moveActive,
  normalizeQuery,
  parseFlowQuery,
  trafficSearchHref,
  flowHref,
  paletteGuard,
  isComposingKey,
  THEME_COMMANDS,
} from "../src/navigation/commandPalette.ts";
import { NAV_ITEMS } from "../src/navigation/nav.ts";

const base = buildCommands();

test("every nav item from nav.ts is a goto command in display order, plus Settings and the three Agent settings pages", () => {
  const go = base.filter((c) => c.group === "Go to");
  const hrefs = go.map((c) => c.href);
  // The list is read from nav.ts, never copied: adding a section adds a command.
  for (const item of NAV_ITEMS) assert.ok(hrefs.includes(item.href), `missing ${item.href}`);
  assert.equal(go[0]!.href, "/");
  // The three Agent pages close the list, in order after the Agent roles row.
  assert.deepEqual(go.slice(-3).map((c) => [c.href, c.label]), [
    ["/agents/roles", "Agent roles"],
    ["/agents/lessons", "Agent lessons"],
    ["/agents/schedules", "Agent schedules"],
  ]);
  assert.equal(go.filter((c) => c.href === "/settings").length, 1);
  for (const href of ["/agents/roles", "/agents/lessons", "/agents/schedules"]) {
    assert.equal(go.filter((c) => c.href === href).length, 1, href);
  }
  // No duplicates anywhere.
  const ids = filterCommands(base, "e").map((c) => c.id);
  assert.equal(new Set(ids).size, ids.length);
});

test("theme commands exist for Light, Dark and System in that order", () => {
  const theme = base.filter((c) => c.group === "Theme");
  assert.deepEqual(
    theme.map((c) => [c.id, c.label]),
    [
      ["theme:light", "Theme: Light"],
      ["theme:dark", "Theme: Dark"],
      ["theme:system", "Theme: System"],
    ],
  );
  assert.deepEqual(THEME_COMMANDS.map((t) => t.preference), ["light", "dark", "system"]);
  for (const c of theme) assert.equal(c.prefer, "theme");
});

test("no command that launches traffic, deletes, starts or stops anything, or switches session", () => {
  const labels = base.map((c) => c.label.toLowerCase()).join("\n");
  for (const word of ["delete", "drop", "forward", "start", "stop", "attack", "switch", "new session", "outscope", "reload", "clear"]) {
    assert.equal(labels.includes(word), false, `forbidden word: ${word}`);
  }
  // Only the two kinds exist, and every non-theme command goes somewhere.
  assert.deepEqual([...new Set(base.map((c) => c.prefer))].sort(), ["goto", "theme"]);
  for (const c of base) {
    if (c.prefer === "goto") assert.ok(typeof c.href === "string" && c.href.startsWith("/"), c.label);
  }
});

test("normalizeQuery lowercases and collapses whitespace", () => {
  assert.equal(normalizeQuery("  Open   FLOW "), "open flow");
  assert.equal(normalizeQuery("\t"), "");
  assert.equal(normalizeQuery(""), "");
});

test("matching is by words, case-insensitive, in any order, with short synonyms", () => {
  // "traffic" reaches Proxy through the synonym list.
  const r1 = filterCommands(base, "traffic").map((c) => c.id);
  assert.ok(r1.includes("goto:/proxy"), JSON.stringify(r1));
  // "roles" reaches Agent roles.
  const r2 = filterCommands(base, "roles").map((c) => c.id);
  assert.ok(r2.includes("goto:/agents/roles"), JSON.stringify(r2));
  // Word order does not matter: "role agent" still finds Agent roles.
  const r3 = filterCommands(base, "role agent").map((c) => c.id);
  assert.ok(r3.includes("goto:/agents/roles"), JSON.stringify(r3));
  // "lessons" and "schedules" each lead with their own Agent page.
  assert.equal(filterCommands(base, "lessons")[0]!.id, "goto:/agents/lessons");
  assert.equal(filterCommands(base, "schedules")[0]!.id, "goto:/agents/schedules");
  // Synonyms with no label word: "learned" reaches Agent lessons, "cron" and
  // "recurring" reach Agent schedules.
  assert.ok(filterCommands(base, "learned").some((c) => c.id === "goto:/agents/lessons"));
  assert.ok(filterCommands(base, "cron").some((c) => c.id === "goto:/agents/schedules"));
  assert.ok(filterCommands(base, "recurring").some((c) => c.id === "goto:/agents/schedules"));
  // Negative: neither row answers to a word that is not its own.
  assert.equal(filterCommands(base, "lessons").some((c) => c.id === "goto:/agents/schedules"), false);
  assert.equal(filterCommands(base, "schedules").some((c) => c.id === "goto:/agents/lessons"), false);
  // The three Agent pages share the "agent" word: typing it reaches all three,
  // the label's first word still ranking ahead of the keyword-only matches.
  const agent = filterCommands(base, "agent").map((c) => c.id);
  for (const id of ["goto:/agents/roles", "goto:/agents/lessons", "goto:/agents/schedules"]) {
    assert.ok(agent.includes(id), id);
  }
  // A word that matches nothing keeps only the typed-text traffic action and
  // no static section at all.
  assert.deepEqual(filterCommands(base, "zzzqqq").map((c) => c.id), ["traffic:search"]);
  // Empty query lists the whole static set in its original order, no traffic row.
  assert.deepEqual(filterCommands(base, "   ").map((c) => c.id), base.map((c) => c.id));
});

test("results are ranked: a section match leads, themes behind it, traffic search last", () => {
  // "proxy" -> the Proxy section is the first row and the first visible row
  // after grouping (Enter goes to Proxy, not to a traffic search).
  const proxyList = filterCommands(base, "proxy");
  assert.equal(proxyList[0].id, "goto:/proxy");
  assert.equal(groupResults(proxyList)[0].items[0].command.id, "goto:/proxy");
  const intruder = filterCommands(base, "intr").map((c) => c.id);
  assert.equal(intruder[0], "goto:/intruder");
  // A command whose label starts with the term comes before a synonym-only match.
  const searchList = filterCommands(base, "report").map((c) => c.id);
  assert.equal(searchList[0], "goto:/reports");
  // "theme": the three theme rows keep their order and lead, the traffic
  // search closes. Settings does NOT match "theme" (it has no "theme" keyword):
  // if it did, the "Go to" group would sit ahead of the Theme rows and Enter
  // on "theme" would go to Settings instead of switching to Light.
  assert.deepEqual(filterCommands(base, "theme").map((c) => c.id), [
    "theme:light",
    "theme:dark",
    "theme:system",
    "traffic:search",
  ]);
  // The first VISIBLE row is "Theme: Light": Enter on "theme" switches to light.
  assert.equal(groupResults(filterCommands(base, "theme"))[0].items[0].command.id, "theme:light");
  // "conf" matches Settings only through its keyword, and it still wins over
  // the typed-text search that follows it (a word-start keyword match).
  assert.deepEqual(filterCommands(base, "conf").map((c) => c.id), ["goto:/settings", "traffic:search"]);
});

test("a section name typed in the palette goes to the section on Enter, never to the traffic search", () => {
  // "sc" -> Scope is the best word-start section match: first row, first
  // grouped row (Enter goes to Scope).
  const sc = filterCommands(base, "sc");
  assert.equal(sc[0].id, "goto:/scope");
  assert.equal(groupResults(sc)[0].items[0].command.id, "goto:/scope");
  // "proxy" -> Proxy, same rule.
  const proxy = filterCommands(base, "proxy");
  assert.equal(proxy[0].id, "goto:/proxy");
  assert.equal(groupResults(proxy)[0].items[0].command.id, "goto:/proxy");
  // A plain section name with no prefix also leads: "reports", "settings".
  assert.equal(filterCommands(base, "reports")[0].id, "goto:/reports");
  assert.equal(filterCommands(base, "settings")[0].id, "goto:/settings");
  // "zzz" matches no section: the typed-text search is the only (first) row.
  const zzz = filterCommands(base, "zzz");
  assert.deepEqual(zzz.map((c) => c.id), ["traffic:search"]);
  assert.equal(groupResults(zzz)[0].items[0].command.id, "traffic:search");
  // A number still puts "Open flow #n" first, before every section and search.
  const n = filterCommands(base, "25");
  assert.equal(n[0].id, "traffic:flow");
  assert.equal(groupResults(n)[0].items[0].command.id, "traffic:flow");
});

test("every section label typed in full (lowercase) puts that section first on screen", () => {
  // The divergence fixed for "theme" (a keyword of another command pushing a
  // different group ahead) must not exist for any section: typing any nav
  // label exactly, in lowercase, makes that section the first VISIBLE row, so
  // Enter goes there.
  const sections = [
    ...NAV_ITEMS.map((item) => ({ label: item.label, href: item.href })),
    { label: "Agent roles", href: "/agents/roles" },
    { label: "Agent lessons", href: "/agents/lessons" },
    { label: "Agent schedules", href: "/agents/schedules" },
  ];
  for (const { label, href } of sections) {
    const query = label.toLowerCase();
    const list = filterCommands(base, query);
    const first = groupResults(list)[0]?.items[0]?.command.id;
    assert.equal(first, `goto:${href}`, `"${query}" should lead with ${href}, got ${first}`);
  }
});

test("word-start matching only: 'sc' never pulls in the theme rows by 'scheme'", () => {
  // "sc" is a SUBSTRING of "scheme", not a word start, so it must not match a
  // theme. (A previous version matched haystack.includes(w), which showed all
  // three themes.)
  const sc = filterCommands(base, "sc").map((c) => c.id);
  for (const theme of ["theme:light", "theme:dark", "theme:system"]) {
    assert.equal(sc.includes(theme), false, theme);
  }
  // Nor do word interiors match: "heme" and "olor" reach no theme, "heme"
  // does not reach "Theme: ..." and "olor" does not reach "color".
  assert.equal(filterCommands(base, "heme").some((c) => c.id.startsWith("theme:")), false);
  assert.deepEqual(filterCommands(base, "olor").map((c) => c.id), ["traffic:search"]);
  // A real word start still matches: "color" reaches the three themes.
  const color = filterCommands(base, "color").map((c) => c.id);
  for (const theme of ["theme:light", "theme:dark", "theme:system"]) {
    assert.ok(color.includes(theme), theme);
  }
  // And "sc" still reaches Scope by its label prefix.
  assert.equal(filterCommands(base, "sc")[0].id, "goto:/scope");
  // "scheme" is not a keyword (only "color" / "appearance" / "mode"): it
  // reaches no theme.
  assert.equal(filterCommands(base, "scheme").some((c) => c.id.startsWith("theme:")), false);
});

test("the typed-text traffic commands sit behind the static matches, except a flow number", () => {
  const withText = filterCommands(base, "login");
  assert.deepEqual(
    withText.map((c) => [c.id, c.group, c.label]),
    [["traffic:search", "Traffic", "Search traffic for \u201clogin\u201d"]],
  );
  const numeric = filterCommands(base, "42");
  // A number is also a search term: both actions are offered, the flow first.
  assert.deepEqual(numeric.map((c) => c.id), ["traffic:flow", "traffic:search"]);
  assert.equal(numeric[1]!.label, "Search traffic for \u201c42\u201d");
  assert.equal(numeric[0]!.label, "Open flow #42");
  // A query with words is a search sentence, not a flow id: no flow action.
  assert.deepEqual(filterCommands(base, "42 login").map((c) => c.id), ["traffic:search"]);
  // A matching section keeps the lead; the search closes the list.
  assert.deepEqual(filterCommands(base, "proxy").map((c) => c.id), ["goto:/proxy", "traffic:search"]);
});

test("flow command only for positive integers; leading zeros and junk are not flow ids", () => {
  assert.equal(parseFlowQuery("42"), 42);
  assert.equal(parseFlowQuery(" 7 "), 7);
  assert.equal(parseFlowQuery("0"), null);
  assert.equal(parseFlowQuery("-3"), null);
  assert.equal(parseFlowQuery("1.5"), null);
  assert.equal(parseFlowQuery("12a"), null);
  assert.equal(parseFlowQuery(""), null);
  assert.equal(parseFlowQuery("99999999999999999999"), null);
  assert.equal(parseFlowQuery("007"), null);
});

test("traffic hrefs are encoded and never touch other view keys", () => {
  assert.equal(trafficSearchHref("login"), "/proxy?q=login");
  assert.equal(trafficSearchHref("a b"), "/proxy?q=a%20b");
  assert.equal(trafficSearchHref("x&y=z"), "/proxy?q=x%26y%3Dz");
  // A quote in the query cannot break out of the search value.
  assert.equal(trafficSearchHref('a"b'), "/proxy?q=a%22b");
  assert.equal(flowHref(42), "/proxy?flow=42");
});

test("command ids for the traffic actions are unique and never collide with goto ids", () => {
  const withText = filterCommands(base, "12");
  const ids = withText.map((c) => c.id);
  assert.equal(new Set(ids).size, ids.length);
  assert.ok(ids.includes("traffic:flow"));
  assert.ok(!base.some((c) => c.id.startsWith("traffic:")));
});

test("groupResults keeps list order, numbers positions for aria-activedescendant and skips empty groups", () => {
  const list = filterCommands(base, "42");
  const groups = groupResults(list);
  // A flow number puts Traffic first (its "Open flow #42" row is the first
  // visible row: Enter opens the flow).
  assert.deepEqual(
    groups.map((g) => g.group),
    ["Traffic", "Go to", "Theme"].filter((g) => list.some((c) => c.group === g)),
  );
  const flat = groups.flatMap((g) => g.items.map((i) => i.index));
  assert.deepEqual(flat, list.map((_, i) => i));
  // No results: no groups.
  assert.deepEqual(groupResults([]), []);
});

test("group positions follow the visual grouped order, not the scoring order", () => {
  // A query that mixes groups ("sc" hits the Scope section and ends with the
  // traffic search): the on-screen order is Go to, then Traffic, and the
  // numbered positions (aria-activedescendant and the arrow keys) must walk
  // that same visual order.
  const list = filterCommands(base, "sc");
  const groups = groupResults(list);
  assert.deepEqual(
    groups.map((g) => g.group),
    ["Go to", "Traffic"],
  );
  // Every visual position is numbered 0..n-1, once each, in screen order.
  const flat = groups.flatMap((g) => g.items.map((i) => i.index));
  assert.deepEqual(flat, list.map((_, i) => i));
  // The first visible row is Scope, the section match (Visual row 0).
  const firstVisible = groups[0]!.items[0]!;
  assert.equal(firstVisible.index, 0);
  assert.equal(firstVisible.command.id, "goto:/scope");
  // Every command of the list is rendered exactly once in the grouped rows.
  assert.deepEqual(
    groups.flatMap((g) => g.items.map((i) => i.command.id)).sort(),
    list.map((c) => c.id).sort(),
  );
  // The flow number is the one exception that leads: its group is first.
  const numeric = filterCommands(base, "42");
  assert.deepEqual(groupResults(numeric).map((g) => g.group), ["Traffic"]);
});

test("moveActive wraps around and handles an empty list", () => {
  assert.equal(moveActive(-1, 1, "ArrowDown"), 0);
  assert.equal(moveActive(0, 3, "ArrowDown"), 1);
  assert.equal(moveActive(2, 3, "ArrowDown"), 0);
  assert.equal(moveActive(0, 3, "ArrowUp"), 2);
  assert.equal(moveActive(1, 3, "ArrowUp"), 0);
  assert.equal(moveActive(-1, 3, "ArrowUp"), 2);
  assert.equal(moveActive(-1, 3, "Home"), 0);
  assert.equal(moveActive(1, 3, "End"), 2);
  assert.equal(moveActive(0, 0, "ArrowDown"), -1);
  assert.equal(moveActive(0, 0, "Home"), -1);
});

test("the palette opens only when the page is really usable", () => {
  const open = { tokenBlocked: false, sessionBlocked: false, sessionPending: false, otherDialog: false, paletteOpen: false };
  const ctrlK = { key: "k", ctrl: true, meta: false, alt: false, shift: false };
  const metaK = { key: "K", ctrl: false, meta: true, alt: false, shift: false };
  assert.equal(paletteGuard(ctrlK, open), "open");
  assert.equal(paletteGuard(metaK, open), "open");
  // Ctrl+Shift+K, Ctrl+Alt+K, Meta+Shift+K, Ctrl+E and a bare k are not ours.
  assert.equal(paletteGuard({ ...ctrlK, shift: true }, open), "ignore");
  assert.equal(paletteGuard({ ...ctrlK, alt: true }, open), "ignore");
  assert.equal(paletteGuard({ ...metaK, shift: true }, open), "ignore");
  assert.equal(paletteGuard({ ...ctrlK, key: "e" }, open), "ignore");
  assert.equal(paletteGuard({ ...ctrlK, ctrl: false }, open), "ignore");
  // Blocked pages: do not open, and do NOT preventDefault, so the key keeps
  // doing whatever else it would do.
  assert.equal(paletteGuard(ctrlK, { ...open, tokenBlocked: true }), "ignore");
  assert.equal(paletteGuard(ctrlK, { ...open, sessionBlocked: true }), "ignore");
  assert.equal(paletteGuard(ctrlK, { ...open, sessionPending: true }), "ignore");
  // Another modal dialog is open: not ours to open on top of it.
  assert.equal(paletteGuard(ctrlK, { ...open, otherDialog: true }), "ignore");
  // Composing text (IME) never opens it.
  assert.equal(paletteGuard({ ...ctrlK, composing: true }, open), "ignore");
});

test("only Ctrl+K/Meta+K opens it; the slash shortcut is gone and never toggles it closed", () => {
  const open = { tokenBlocked: false, sessionBlocked: false, sessionPending: false, otherDialog: false, paletteOpen: false };
  const slash = { key: "/", ctrl: false, meta: false, alt: false, shift: false };
  // "/" was not asked for and could clash with pages that use the key: not ours.
  assert.equal(paletteGuard(slash, open), "ignore");
  // Open: the trigger is disabled and a second Ctrl+K is swallowed instead of toggling.
  assert.equal(paletteGuard(slash, { ...open, paletteOpen: true }), "ignore");
  assert.equal(paletteGuard({ key: "k", ctrl: true, meta: false, alt: false, shift: false }, { ...open, paletteOpen: true }), "ignore");
  // Another dialog takes precedence over the shortcut too.
  assert.equal(paletteGuard(slash, { ...open, otherDialog: true }), "ignore");
});

test("keyboard events during an IME composition never execute the active item", () => {
  assert.equal(isComposingKey({ isComposing: true, keyCode: 229 }), true);
  assert.equal(isComposingKey({ isComposing: false, keyCode: 229 }), true);
  assert.equal(isComposingKey({ isComposing: false, keyCode: 13 }), false);
  assert.equal(isComposingKey({ isComposing: false }), false);
});

test("guardStateFrom turns what the DOM shows into the guard state", () => {
  const ready = guardStateFrom({
    tokenGate: false,
    needsSession: false,
    sessionPrompt: false,
    otherDialog: false,
    paletteOpen: false,
  });
  assert.equal(paletteGuard({ key: "k", ctrl: true, meta: false, alt: false, shift: false }, ready), "open");
  // A stored session missing (the prompt is up): closed, without touching the key.
  const prompt = guardStateFrom({
    tokenGate: false,
    needsSession: false,
    sessionPrompt: true,
    otherDialog: false,
    paletteOpen: false,
  });
  assert.equal(
    paletteGuard({ key: "k", ctrl: true, meta: false, alt: false, shift: false }, prompt),
    "ignore",
  );
  // Token gate or no session chosen: closed too.
  for (const gate of [
    { tokenGate: true, needsSession: false, sessionPrompt: false },
    { tokenGate: false, needsSession: true, sessionPrompt: false },
  ]) {
    const state = guardStateFrom({ ...gate, otherDialog: false, paletteOpen: false });
    assert.equal(
      paletteGuard({ key: "k", ctrl: true, meta: false, alt: false, shift: false }, state),
      "ignore",
      JSON.stringify(gate),
    );
  }
  // Another dialog open, and ours already open, both keep it closed.
  for (const flag of [{ otherDialog: true }, { paletteOpen: true }]) {
    const state = guardStateFrom({
      tokenGate: false,
      needsSession: false,
      sessionPrompt: false,
      otherDialog: false,
      paletteOpen: false,
      ...flag,
    });
    assert.equal(
      paletteGuard({ key: "k", ctrl: true, meta: false, alt: false, shift: false }, state),
      "ignore",
      JSON.stringify(flag),
    );
  }
});

test("the dialog, sidebar and Base contract are wired once, in the right place", () => {
  const sidebar = readFileSync(new URL("../src/ui/Sidebar.astro", import.meta.url), "utf8");
  const baseAstro = readFileSync(new URL("../src/layouts/Base.astro", import.meta.url), "utf8");
  const palette = readFileSync(new URL("../src/components/CommandPalette.tsx", import.meta.url), "utf8");
  const theme = readFileSync(new URL("../src/theme/theme.ts", import.meta.url), "utf8");

  // One dialog and one instance in the whole document, mounted in Base, and it
  // persists so the ClientRouter never gives a page a second listener.
  assert.match(baseAstro, /<CommandPalette client:idle transition:persist="command-palette" \/>/);
  assert.equal(baseAstro.match(/<CommandPalette /g)?.length, 1);
  assert.equal(baseAstro.match(/<ClientRouter \/>/g)?.length, 1);
  assert.equal(baseAstro.match(/<Sidebar /g)?.length, 1);
  // Theme writing goes through the same key as ThemeToggle and updates its radios.
  assert.match(theme, /THEME_STORAGE_KEY = "pwnproxy-theme"/);
  assert.match(palette, /THEME_STORAGE_KEY/);
  assert.match(palette, /input\[name="pwnproxy-theme"\]/);
  assert.match(palette, /meta\[name="color-scheme"\]/);
  // Navigation goes through the router, and same-view edits through history +
  // the event ProxyPage already listens to.
  assert.match(palette, /from "astro:transitions\/client"/);
  assert.match(palette, /sameview-popstate|paletteNavigation/);
  // The dialog closes on navigation and is a native <dialog> opened modally.
  assert.match(palette, /astro:before-swap/);
  assert.match(palette, /showModal\(\)/);
  assert.match(palette, /role="combobox"|combobox/);
  assert.match(palette, /aria-activedescendant/);
  // The sidebar trigger is a real button with the key hint, before the footer
  // (inside the nav, not pinned where it would push the list into scrolling).
  assert.match(sidebar, /id="sidebar-command-palette"/);
  assert.match(sidebar, /pwnproxy:command-palette/);
  assert.match(sidebar, /^\s*Search$/m);
  // The key is visible on the button, and the button sits above the nav so
  // the list never has to scroll to reach it.
  assert.match(sidebar, /aria-keyshortcuts="Control\+K Meta\+K"/);
  assert.ok(sidebar.indexOf('id="sidebar-command-palette"') < sidebar.indexOf('id="sidebar-nav"'));
  // Nothing in the palette talks to the API.
  assert.doesNotMatch(palette, /fetch\(|apiFetch|sendBeacon|XMLHttpRequest/);
});
