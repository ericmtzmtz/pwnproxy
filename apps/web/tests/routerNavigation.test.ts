import { test } from "node:test";
import assert from "node:assert/strict";

import { resolveClientNavigation } from "../src/navigation/navigateTarget.ts";
import { documentFlags, sessionNavigationAllowed } from "../src/navigation/sessionGuard.ts";
import { createScrollMemory, scrollEntryKey } from "../src/navigation/contentScroll.ts";
import {
  NAV_LINK_ACTIVE_CLASSES,
  NAV_LINK_CLASSES,
  NAV_LINK_IDLE_CLASSES,
  activeHrefForPath,
  applyNavHighlight,
  navLinkClass,
} from "../src/navigation/nav.ts";

test("same-origin http(s) targets go through the ClientRouter", () => {
  assert.deepEqual(
    resolveClientNavigation("/scanners?seed=abc", "http://127.0.0.1:17172/proxy"),
    { kind: "router", href: "http://127.0.0.1:17172/scanners?seed=abc" },
  );
  assert.deepEqual(
    resolveClientNavigation("https://app.test/agents?view=activity", "https://app.test/"),
    { kind: "router", href: "https://app.test/agents?view=activity" },
  );
  assert.deepEqual(
    resolveClientNavigation("settings", "http://127.0.0.1:17172/proxy"),
    { kind: "router", href: "http://127.0.0.1:17172/settings" },
  );
});

test("cross-origin and non-http targets stay document navigations", () => {
  assert.deepEqual(
    resolveClientNavigation("https://example.com/out", "http://127.0.0.1:17172/"),
    { kind: "document", href: "https://example.com/out" },
  );
  assert.deepEqual(
    resolveClientNavigation("mailto:ops@example.com", "http://127.0.0.1:17172/"),
    { kind: "document", href: "mailto:ops@example.com" },
  );
  assert.deepEqual(
    resolveClientNavigation("javascript:void(0)", "http://127.0.0.1:17172/"),
    { kind: "document", href: "javascript:void(0)" },
  );
  assert.deepEqual(
    resolveClientNavigation("http://[broken", "http://127.0.0.1:17172/"),
    { kind: "document", href: "http://[broken" },
  );
});

test("document flags mirror the token and session guards", () => {
  assert.deepEqual(documentFlags(true, true), { needsToken: false, needsSession: false });
  assert.deepEqual(documentFlags(false, true), { needsToken: true, needsSession: false });
  assert.deepEqual(documentFlags(true, false), { needsToken: false, needsSession: true });
  assert.deepEqual(documentFlags(false, false), { needsToken: true, needsSession: true });
});

test("only the session prompt ('/') opens without a session", () => {
  assert.equal(sessionNavigationAllowed("/", false), true);
  for (const path of ["/scope", "/agents", "/agents/roles", "/settings", "/proxy/", ""]) {
    assert.equal(sessionNavigationAllowed(path, false), false, path);
    assert.equal(sessionNavigationAllowed(path, true), true, path);
  }
});

test("content scroll memory remembers per URL including the query", () => {
  const memory = createScrollMemory();
  assert.equal(memory.has("/agents?view=activity"), false);
  memory.save(scrollEntryKey(new URL("http://x.test/agents?view=activity")), 240);
  memory.save(scrollEntryKey(new URL("http://x.test/agents?view=workspace")), 90);
  assert.equal(memory.has("/agents?view=activity"), true);
  assert.equal(memory.read("/agents?view=activity"), 240);
  assert.equal(memory.read("/agents?view=workspace"), 90);
  assert.equal(memory.read("/scope"), 0);

  // Invalid offsets clamp to the top instead of poisoning the memory.
  memory.save("/scope", -50);
  assert.equal(memory.read("/scope"), 0);
  memory.save("/scope", Number.NaN);
  assert.equal(memory.read("/scope"), 0);
  assert.deepEqual(scrollEntryKey(new URL("http://x.test/scope")), "/scope");
});

class FakeLink {
  attrs = new Map<string, string>();
  className = "";
  getAttribute(name: string): string | null {
    return this.attrs.has(name) ? this.attrs.get(name)! : null;
  }
  setAttribute(name: string, value: string): void {
    this.attrs.set(name, value);
  }
  removeAttribute(name: string): void {
    this.attrs.delete(name);
  }
}

test("applyNavHighlight marks the active link and clears the rest", () => {
  const scope = new FakeLink();
  const proxy = new FakeLink();
  const links = [
    { href: "/scope", link: scope },
    { href: "/proxy", link: proxy },
    { href: null, link: new FakeLink() },
  ];

  applyNavHighlight(links, "/scope");
  assert.equal(scope.getAttribute("aria-current"), "page");
  assert.equal(scope.className, `${NAV_LINK_CLASSES} ${NAV_LINK_ACTIVE_CLASSES}`);
  assert.equal(proxy.getAttribute("aria-current"), null);
  assert.equal(proxy.className, `${NAV_LINK_CLASSES} ${NAV_LINK_IDLE_CLASSES}`);

  // Switching pages removes the old marker and moves the classes.
  applyNavHighlight(links, "/proxy");
  assert.equal(scope.getAttribute("aria-current"), null);
  assert.equal(scope.className, navLinkClass(false));
  assert.equal(proxy.getAttribute("aria-current"), "page");
  assert.equal(proxy.className, navLinkClass(true));

  // No matching link (unknown path): every link is cleared.
  applyNavHighlight(links, null);
  assert.equal(scope.getAttribute("aria-current"), null);
  assert.equal(proxy.getAttribute("aria-current"), null);
  assert.equal(proxy.className, navLinkClass(false));
});

test("applyNavHighlight is idempotent and does not rewrite an unchanged link", () => {
  let writes = 0;
  const link = new FakeLink();
  const spy = {
    getAttribute: (name: string) => link.getAttribute(name),
    setAttribute: (name: string, value: string) => {
      writes += 1;
      link.setAttribute(name, value);
    },
    removeAttribute: (name: string) => {
      writes += 1;
      link.removeAttribute(name);
    },
    get className() {
      return link.className;
    },
    set className(value: string) {
      writes += 1;
      link.className = value;
    },
  };

  applyNavHighlight([{ href: "/scope", link: spy }], "/scope");
  const afterFirst = writes;
  assert.ok(afterFirst > 0);
  applyNavHighlight([{ href: "/scope", link: spy }], "/scope");
  applyNavHighlight([{ href: "/scope", link: spy }], "/scope");
  assert.equal(writes, afterFirst, "already-correct state is left untouched");
  assert.equal(link.getAttribute("aria-current"), "page");
});

test("sidebar links use the shared class strings", () => {
  assert.equal(
    navLinkClass(true),
    "flex items-center gap-2.5 rounded-md px-3 py-1.5 text-sm leading-5 font-medium transition-colors bg-primary-800/40 text-primary-200",
  );
  assert.equal(
    navLinkClass(false),
    "flex items-center gap-2.5 rounded-md px-3 py-1.5 text-sm leading-5 font-medium transition-colors text-neutral-400 hover:bg-neutral-800 hover:text-neutral-200",
  );
});

test("activeHrefForPath tolerates trailing slashes and maps /agents/roles to Agents", () => {
  assert.equal(activeHrefForPath("/"), "/");
  assert.equal(activeHrefForPath("/scope/"), "/scope");
  assert.equal(activeHrefForPath("/agents/roles"), "/agents");
  assert.equal(activeHrefForPath("/agents/roles/"), "/agents");
  assert.equal(activeHrefForPath("/nope"), null);
});
