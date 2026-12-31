/**
 * The Proxy page's live wiring, pinned at the source level (node --test has no
 * DOM to mount ProxyPage):
 *
 * 1. A socket connection ALWAYS catches up — the first one included. A gap
 *    between the head answer and the socket being up (slow handshake, a
 *    failed first attempt, a reconnect seconds later) would otherwise never
 *    show the flows of that interval. With `include_bodies=false` a catch-up
 *    page is a few tens of KB.
 * 2. Live bursts flush on a 100 ms `setTimeout`, not `requestAnimationFrame`
 *    (rAF is paused completely in a hidden tab).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const pageSource = readFileSync(
  new URL("../src/components/proxy/ProxyPage.tsx", import.meta.url),
  "utf8",
);

test("a socket connection always catches up, the first one included", () => {
  // The connected branch calls catchUp() directly, with no first-connection
  // gate around it.
  assert.match(pageSource, /if \(connected\) \{\s+stopPolling\(\);\s+void catchUp\(\);/);
  assert.doesNotMatch(pageSource, /firstConnectionRef/);
  assert.doesNotMatch(pageSource, /socketNeedsCatchUp/);
});

test("both live queues flush on a 100 ms timer, never requestAnimationFrame", () => {
  assert.match(pageSource, /schedule: \(callback\) => window\.setTimeout\(callback, 100\)/);
  assert.match(pageSource, /cancel: \(handle\) => window\.clearTimeout\(handle\)/);
  // The queues must not use rAF as the schedule (only the focus helpers do).
  assert.doesNotMatch(pageSource, /schedule: \(callback\) => requestAnimationFrame/);
});
