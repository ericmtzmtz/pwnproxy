/**
 * Tests for the pure Scanners page model (`components/scanners/scannersModel.ts`).
 *
 * The scan summary says what the server will really run: `scannersModel.ts` is
 * fed the plugin catalog the server publishes (`GET /plugins`) and the form's
 * own state, and the WORDINGS are decided there — every expectation below is
 * the exact full text it must paint. No catalog data, no numbers.
 *
 * Run with `npm test` (node --test, type stripping; no extra dependencies).
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  DEFAULT_TARGET_URL,
  scanLaunchError,
  scanSummary,
} from "../src/components/scanners/scannersModel.ts";

const cat = [
  { name: "sqli", source: "builtin", package: null, version: "1.0", enabled: true, error: null },
  { name: "xss", source: "builtin", package: null, version: "1.0", enabled: true, error: null },
  { name: "cors", source: "builtin", package: null, version: "1.0", enabled: false, error: null },
];

test("scanSummary: all scanners selected counts the enabled ones and the depth", () => {
  assert.equal(
    scanSummary(cat, "", "fast"),
    "Will run 2 of 3 scanners (disabled: cors) · Fast depth",
  );
});

test("scanSummary: no disabled plugins says so without the brake", () => {
  const allOn = cat.map((p) => ({ ...p, enabled: true }));
  assert.equal(scanSummary(allOn, "", "deep"), "Will run 3 enabled scanners · Deep depth");
});

test("scanSummary: one scanner chosen names only it, never a count of the rest", () => {
  assert.equal(scanSummary(cat, "xss", "standard"), "Will run XSS only · Standard depth");
});

test("scanSummary: a chosen scanner that is off will not run and says why", () => {
  assert.equal(
    scanSummary(cat, "cors", "fast"),
    "CORS will not run: it is disabled — turn it on under Plugins",
  );
});

test("scanSummary: a broken chosen scanner says it failed to load", () => {
  const broken = [{ name: "jwt", source: "builtin", package: null, version: "1.0", enabled: false, error: "boom" }];
  assert.equal(scanSummary(broken, "jwt", "fast"), "JWT will not run: it failed to load (boom)");
  assert.equal(scanSummary(broken, "", "fast"), "Will run 0 of 1 scanners (broken: jwt) · Fast depth");
});

test("scanSummary: the hunt depth keeps the manual-only note the depth select shows", () => {
  assert.equal(
    scanSummary(cat.slice(0, 2), "", "hunt"),
    "Will run 2 enabled scanners · Hunt depth (manual, no time cap)",
  );
});

test("scanSummary: a single enabled scanner reads '1 enabled scanner', not 'scanners'", () => {
  assert.equal(
    scanSummary(cat.slice(0, 1), "", "fast"),
    "Will run 1 enabled scanner · Fast depth",
  );
  assert.equal(scanSummary(cat.slice(0, 1), "", "" as never), "Will run 1 enabled scanner");
});

test("scanSummary: an unknown depth says nothing rather than invent a depth word", () => {
  assert.equal(
    scanSummary(cat.slice(0, 2), "", "" as never),
    "Will run 2 enabled scanners",
  );
});

test("scanSummary: no catalog yet invents no numbers", () => {
  assert.equal(scanSummary([], "", "fast"), null);
});

test("scanSummary: a catalog that failed to load (`error` set) invents nothing", () => {
  assert.equal(scanSummary([], "", "fast", "catalog unreachable"), null);
});

test("scanSummary: a chosen scanner that is not in the catalog says so", () => {
  assert.equal(
    scanSummary(cat, "ssrf", "fast"),
    "SSRF is not in the plugin catalog — pick another scanner",
  );
});

test("scanLaunchError: an empty or blank URL is rejected before any request", () => {
  assert.equal(scanLaunchError("", ""), "Enter a target URL before launching a scan");
  assert.equal(scanLaunchError("   ", ""), "Enter a target URL before launching a scan");
});

test("scanLaunchError: a URL without scheme names the accepted prefixes", () => {
  assert.equal(scanLaunchError("example.com/api", ""), "Target URL must start with http:// or https://");
  assert.equal(scanLaunchError("ftp://example.com", ""), "Target URL must start with http:// or https://");
});

test("scanLaunchError: the server's out-of-scope refusal is shown as-is", () => {
  const server = "Target https://third.test/ is outside the session scope";
  assert.equal(scanLaunchError("https://third.test/", server), server);
});

test("scanLaunchError: no server error and a valid URL is no error", () => {
  assert.equal(scanLaunchError("https://example.com/", ""), null);
  assert.equal(scanLaunchError("http://127.0.0.1:9443/", null), null);
});

test("DEFAULT_TARGET_URL: the form starts empty, never with an example target", () => {
  assert.equal(DEFAULT_TARGET_URL, "");
});
