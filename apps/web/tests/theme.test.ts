import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  THEME_STORAGE_KEY,
  parseThemePreference,
  colorSchemeForPreference,
  readStoredTheme,
} from "../src/theme/theme.ts";

test("storage key is the agreed pwnproxy-theme", () => {
  assert.equal(THEME_STORAGE_KEY, "pwnproxy-theme");
});

test("valid stored values are kept", () => {
  assert.equal(parseThemePreference("light"), "light");
  assert.equal(parseThemePreference("dark"), "dark");
  assert.equal(parseThemePreference("system"), "system");
});

test("invalid, missing, and non-string values fall back to system", () => {
  for (const bad of [null, undefined, "", "Light", "DARK", "auto", "light-dark", 0, 1, true, {}, []]) {
    assert.equal(parseThemePreference(bad), "system", JSON.stringify(bad));
  }
});

test("colorSchemeForPreference maps system to 'light dark'", () => {
  assert.equal(colorSchemeForPreference("system"), "light dark");
  assert.equal(colorSchemeForPreference("light"), "light");
  assert.equal(colorSchemeForPreference("dark"), "dark");
});

test("readStoredTheme reads, tolerates invalid values, and survives throwing storage", () => {
  assert.equal(readStoredTheme({ getItem: () => "dark" }), "dark");
  assert.equal(readStoredTheme({ getItem: () => "bogus" }), "system");
  assert.equal(readStoredTheme({ getItem: () => null }), "system");
  assert.equal(readStoredTheme(null), "system");
  assert.equal(readStoredTheme(undefined), "system");
  assert.equal(
    readStoredTheme({ getItem: () => { throw new Error("blocked"); } }),
    "system",
  );
});

test("inline head script in Base.astro uses the same key and values as theme.ts", () => {
  const base = readFileSync(new URL("../src/layouts/Base.astro", import.meta.url), "utf8");
  const head = base.slice(0, base.indexOf("</head>"));
  assert.match(head, /<meta name="color-scheme" content="light dark" \/>/);
  assert.ok(head.indexOf('meta[name="color-scheme"]') > -1, "inline script sets the meta");
  assert.ok(head.includes('localStorage.getItem("pwnproxy-theme")'), "same storage key");
  assert.ok(head.includes('v === "light" || v === "dark"'), "only light/dark force a scheme; everything else is system");
  assert.ok(head.includes('"light dark"'), "system fallback present");
  // The script must run before any rendering content, i.e. be in <head>.
  assert.ok(head.indexOf("pwnproxy-theme") < base.indexOf("<body"));
});
