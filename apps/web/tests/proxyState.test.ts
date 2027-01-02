/**
 * Tests for the pure proxy header state (`proxyState.ts`): the state
 * word, the buttons offered and the failure reason written next to
 * them, for every answer the status endpoint and the start/stop
 * actions can give — including an older server that sends neither the
 * starting flag nor a stored reason.
 *
 * Run with `npm test` (node --test, type stripping; no extra
 * dependencies). Expected values come from the server contract, never
 * from the implementation. Invented data only.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  applyStatus,
  autoScanFailed,
  autoScanRequested,
  autoScanSucceeded,
  autoScanView,
  initialProxyUiState,
  proxyView,
  startFailed,
  startRequested,
  startSucceeded,
  stopFailed,
  stopRequested,
  stopSucceeded,
} from "../src/components/proxy/proxyState.ts";
import type { ProxyStatus } from "../src/api/proxy/types.ts";

/* ---------- fixtures (invented data) ---------- */

const PORT_IN_USE =
  "Port 28080 is already in use on 127.0.0.1. Close the program that uses it or choose another --proxy-port.";
const STOPPED_WHILE_STARTING = "The proxy was stopped while it was starting.";

function status(overrides: Partial<ProxyStatus> = {}): ProxyStatus {
  return {
    capture_enabled: true,
    running: false,
    starting: false,
    last_error: null,
    host: "127.0.0.1",
    port: 28080,
    ssl_insecure: false,
    upstream: null,
    ...overrides,
  };
}

/** A status answer from a server without the starting flag or the
 *  stored reason: the fields are simply absent. */
function legacyStatus(overrides: Partial<ProxyStatus> = {}): ProxyStatus {
  return {
    capture_enabled: true,
    running: false,
    host: "127.0.0.1",
    port: 28080,
    ssl_insecure: false,
    upstream: null,
    ...overrides,
  };
}

/* ---------- the state word and the buttons ---------- */

test("before any status answer the header only checks, with no buttons", () => {
  // Acting on an unknown state could start a proxy that is already
  // running, so neither action is offered yet.
  assert.deepEqual(proxyView(initialProxyUiState), {
    phase: "checking",
    label: "Checking...",
    address: null,
    showStart: false,
    showStop: false,
    stopDisabled: false,
    message: null,
  });
});

test("a running proxy reads Running and offers Stop only", () => {
  const state = applyStatus(initialProxyUiState, status({ running: true }), 1);
  assert.deepEqual(proxyView(state), {
    phase: "running",
    label: "Running",
    address: "127.0.0.1:28080",
    showStart: false,
    showStop: true,
    stopDisabled: false,
    message: null,
  });
});

test("a starting proxy reads Starting… and still offers Stop", () => {
  // Stop must be reachable while the proxy starts, or a start the
  // user regrets could not be called off from this page.
  const state = applyStatus(
    initialProxyUiState,
    status({ running: false, starting: true }),
    1,
  );
  assert.deepEqual(proxyView(state), {
    phase: "starting",
    label: "Starting…",
    address: "127.0.0.1:28080",
    showStart: false,
    showStop: true,
    stopDisabled: false,
    message: null,
  });
});

test("a stopped proxy reads Stopped and offers Start only", () => {
  const state = applyStatus(initialProxyUiState, status(), 1);
  assert.deepEqual(proxyView(state), {
    phase: "stopped",
    label: "Stopped",
    address: "127.0.0.1:28080",
    showStart: true,
    showStop: false,
    stopDisabled: false,
    message: null,
  });
});

test("a start request still in flight in this tab reads Starting…", () => {
  // The last status answer still says stopped, but this tab's own
  // request is the newest truth: the header follows the request, and
  // Stop stays available in case the user changes their mind.
  const stopped = applyStatus(initialProxyUiState, status(), 1);
  const state = startRequested(stopped);
  assert.deepEqual(proxyView(state), {
    phase: "starting",
    label: "Starting…",
    address: "127.0.0.1:28080",
    showStart: false,
    showStop: true,
    stopDisabled: false,
    message: null,
  });
});

test("the address shown is the host and port of the status answer", () => {
  // Never a fixed loopback address: whatever the server reports is
  // what the page paints.
  const state = applyStatus(
    initialProxyUiState,
    status({ running: true, host: "0.0.0.0", port: 28081 }),
    1,
  );
  assert.equal(proxyView(state).address, "0.0.0.0:28081");
});

/* ---------- the failure reason ---------- */

test("a failed start keeps the reason the server stores in last_error", () => {
  const state = applyStatus(
    initialProxyUiState,
    status({ last_error: PORT_IN_USE }),
    1,
  );
  assert.deepEqual(proxyView(state), {
    phase: "stopped",
    label: "Stopped",
    address: "127.0.0.1:28080",
    showStart: true,
    showStop: false,
    stopDisabled: false,
    message: PORT_IN_USE,
  });
});

test("with an older server the failed start's own sentence stays on the page", () => {
  // The older server stores no reason, so the sentence of the failed
  // action is the only copy. A later poll without the new fields must
  // not erase it: it stays until a good start or a Stop.
  let state = applyStatus(initialProxyUiState, legacyStatus(), 1);
  state = startRequested(state);
  state = startFailed(state, { status: 503, message: PORT_IN_USE });
  assert.equal(proxyView(state).message, PORT_IN_USE);
  assert.equal(proxyView(state).phase, "stopped");
  state = applyStatus(state, legacyStatus(), 2);
  assert.equal(proxyView(state).message, PORT_IN_USE);
});

test("a start stopped on purpose is not shown as a failure", () => {
  // The conflict answer means Stop won over the start: the sentence
  // that caused it must never be painted, and an older reason left
  // by a previous failure goes away with this deliberate stop.
  let state = applyStatus(initialProxyUiState, status(), 1);
  state = startFailed(state, { status: 503, message: PORT_IN_USE });
  assert.equal(proxyView(state).message, PORT_IN_USE);
  state = startRequested(state);
  state = startFailed(state, { status: 409, message: STOPPED_WHILE_STARTING });
  assert.deepEqual(proxyView(state), {
    phase: "stopped",
    label: "Stopped",
    address: "127.0.0.1:28080",
    showStart: true,
    showStop: false,
    stopDisabled: false,
    message: null,
  });
});

test("a failed stop writes its reason next to the buttons too", () => {
  let state = applyStatus(initialProxyUiState, status({ running: true }), 1);
  state = stopRequested(state);
  // While the stop is in flight its button cannot be pressed again.
  assert.equal(proxyView(state).stopDisabled, true);
  state = stopFailed(state, { status: 503, message: "Could not stop the proxy." });
  assert.deepEqual(proxyView(state), {
    phase: "running",
    label: "Running",
    address: "127.0.0.1:28080",
    showStart: false,
    showStop: true,
    stopDisabled: false,
    message: "Could not stop the proxy.",
  });
});

test("the reason disappears with a good start in this tab", () => {
  // Legacy-shaped answers on purpose: with no stored reason coming
  // back, only the successful start itself can clear the sentence.
  let state = applyStatus(initialProxyUiState, legacyStatus(), 1);
  state = startFailed(state, { status: 503, message: PORT_IN_USE });
  assert.equal(proxyView(state).message, PORT_IN_USE);
  state = startRequested(state);
  state = startSucceeded(state);
  assert.equal(proxyView(state).message, null);
  state = applyStatus(state, legacyStatus({ running: true }), 2);
  assert.deepEqual(proxyView(state), {
    phase: "running",
    label: "Running",
    address: "127.0.0.1:28080",
    showStart: false,
    showStop: true,
    stopDisabled: false,
    message: null,
  });
});

test("the reason disappears when a poll sees the proxy running", () => {
  // A good start clears the reason whoever launched it: the server
  // drops its stored reason then, and this tab's copy of the failure
  // must not outlive a proxy that is already up.
  let state = applyStatus(initialProxyUiState, status(), 1);
  state = startFailed(state, { status: 503, message: PORT_IN_USE });
  assert.equal(proxyView(state).message, PORT_IN_USE);
  state = applyStatus(state, status({ running: true }), 2);
  assert.equal(proxyView(state).message, null);
  assert.equal(proxyView(state).phase, "running");
});

test("the reason disappears with a Stop", () => {
  // This tab's own failed-action sentence is cleared by the
  // successful stop itself, before any new status answer arrives.
  let state = applyStatus(initialProxyUiState, status({ running: true }), 1);
  state = stopFailed(state, { status: 503, message: "Could not stop the proxy." });
  assert.equal(proxyView(state).message, "Could not stop the proxy.");
  state = stopRequested(state);
  state = stopSucceeded(state);
  assert.equal(proxyView(state).message, null);
  state = applyStatus(state, status(), 2);
  assert.equal(proxyView(state).phase, "stopped");
  assert.equal(proxyView(state).message, null);
});

test("a stored reason survives a Stop only until the stopped answer arrives", () => {
  // The stopped answer after the stop carries no stored reason any
  // more, so the stored sentence goes with it.
  let state = applyStatus(
    initialProxyUiState,
    status({ last_error: PORT_IN_USE }),
    1,
  );
  assert.equal(proxyView(state).message, PORT_IN_USE);
  state = stopSucceeded(state);
  state = applyStatus(state, status(), 2);
  assert.equal(proxyView(state).message, null);
});

/* ---------- late old responses ---------- */

test("a late old status answer never overwrites a newer one", () => {
  // Answers are numbered when asked for. The newer answer (running)
  // lands first; the older one (stopped, with a failure) arriving
  // afterwards must be dropped whole, state and all.
  let state = applyStatus(initialProxyUiState, status({ running: true }), 2);
  const before = state;
  state = applyStatus(state, status({ last_error: PORT_IN_USE }), 1);
  assert.equal(state, before);
  assert.deepEqual(proxyView(state), {
    phase: "running",
    label: "Running",
    address: "127.0.0.1:28080",
    showStart: false,
    showStop: true,
    stopDisabled: false,
    message: null,
  });
  // The same number twice is not newer either.
  state = applyStatus(state, status(), 2);
  assert.equal(state, before);
});

/* ---------- older server without the new fields ---------- */

test("an older server without the new fields paints as before", () => {
  // No starting flag and no stored reason: running and stopped read
  // exactly as they always did, with no reason invented.
  const running = applyStatus(
    initialProxyUiState,
    legacyStatus({ running: true }),
    1,
  );
  assert.deepEqual(proxyView(running), {
    phase: "running",
    label: "Running",
    address: "127.0.0.1:28080",
    showStart: false,
    showStop: true,
    stopDisabled: false,
    message: null,
  });
  const stopped = applyStatus(initialProxyUiState, legacyStatus(), 1);
  assert.deepEqual(proxyView(stopped), {
    phase: "stopped",
    label: "Stopped",
    address: "127.0.0.1:28080",
    showStart: true,
    showStop: false,
    stopDisabled: false,
    message: null,
  });
});

test("transitions never mutate the state they receive", () => {
  const state = applyStatus(initialProxyUiState, status(), 1);
  const snapshot = structuredClone(state);
  startRequested(state);
  startFailed(state, { status: 503, message: PORT_IN_USE });
  stopRequested(state);
  stopFailed(state, { status: 503, message: "Could not stop the proxy." });
  applyStatus(state, status({ running: true }), 2);
  autoScanRequested(state);
  autoScanFailed(state, { status: 503, message: "Could not change the auto-scan." });
  autoScanSucceeded(
    state,
    { enabled: true, allowed: true, blocked_reason: null },
    2,
  );
  autoScanView(state);
  assert.deepEqual(state, snapshot);
});

/* ---------- the auto-scan switch ---------- */

const SCOPE_BLOCKED =
  "Turn the session scope on and add at least one include rule.";

/** A status answer from a server that carries the auto-scan switch. */
function autoScanStatus(overrides: Partial<ProxyStatus> = {}): ProxyStatus {
  return status({
    auto_scan_enabled: false,
    auto_scan_allowed: false,
    auto_scan_blocked_reason: SCOPE_BLOCKED,
    ...overrides,
  });
}

test("before any status answer the auto-scan switch only checks and cannot be moved", () => {
  assert.deepEqual(autoScanView(initialProxyUiState), {
    checked: null,
    disabled: true,
    busy: false,
    tone: "neutral",
    label: "Checking...",
    reason: null,
    error: null,
  });
});

test("an older server without the switch fields reads Unavailable, never off", () => {
  // Those servers have no switch and keep scanning their flows, so
  // absent must not paint as off.
  const state = applyStatus(initialProxyUiState, legacyStatus(), 1);
  assert.deepEqual(autoScanView(state), {
    checked: null,
    disabled: true,
    busy: false,
    tone: "warning",
    label: "Unavailable",
    reason: "Restart the server to use this switch.",
    error: null,
  });
});

test("the switch off reads Off and never shows the server's pause reason", () => {
  // The server keeps sending its scope sentence while the scan is off;
  // it describes the scope, not this switch, so it is not painted.
  const state = applyStatus(
    initialProxyUiState,
    autoScanStatus({
      auto_scan_enabled: false,
      auto_scan_allowed: false,
      auto_scan_blocked_reason: SCOPE_BLOCKED,
    }),
    1,
  );
  assert.deepEqual(autoScanView(state), {
    checked: false,
    disabled: false,
    busy: false,
    tone: "neutral",
    label: "Off - captured flows are kept, not scanned",
    reason: null,
    error: null,
  });
});

test("the switch on and allowed reads On, with no reason", () => {
  const state = applyStatus(
    initialProxyUiState,
    autoScanStatus({
      auto_scan_enabled: true,
      auto_scan_allowed: true,
      auto_scan_blocked_reason: null,
    }),
    1,
  );
  assert.deepEqual(autoScanView(state), {
    checked: true,
    disabled: false,
    busy: false,
    tone: "success",
    label: "On",
    reason: null,
    error: null,
  });
});

test("the switch on but paused shows the server's sentence verbatim and stays usable", () => {
  const state = applyStatus(
    initialProxyUiState,
    autoScanStatus({
      auto_scan_enabled: true,
      auto_scan_allowed: false,
      auto_scan_blocked_reason: SCOPE_BLOCKED,
    }),
    1,
  );
  assert.deepEqual(autoScanView(state), {
    checked: true,
    disabled: false,
    busy: false,
    tone: "warning",
    label: "On, but paused",
    reason: SCOPE_BLOCKED,
    error: null,
  });
});

test("the switch on but paused with no sentence arrives reads with no reason", () => {
  const state = applyStatus(
    initialProxyUiState,
    autoScanStatus({
      auto_scan_enabled: true,
      auto_scan_allowed: false,
      auto_scan_blocked_reason: null,
    }),
    1,
  );
  assert.deepEqual(autoScanView(state), {
    checked: true,
    disabled: false,
    busy: false,
    tone: "warning",
    label: "On, but paused",
    reason: null,
    error: null,
  });
});

test("while the change is in flight the switch is locked and keeps its words", () => {
  let state = applyStatus(
    initialProxyUiState,
    autoScanStatus({
      auto_scan_enabled: false,
      auto_scan_allowed: false,
      auto_scan_blocked_reason: SCOPE_BLOCKED,
    }),
    1,
  );
  state = autoScanRequested(state);
  assert.deepEqual(autoScanView(state), {
    checked: false,
    disabled: true,
    busy: true,
    tone: "neutral",
    label: "Off - captured flows are kept, not scanned",
    reason: null,
    error: null,
  });
});

test("a failed change keeps its sentence and leaves the switch as the server said", () => {
  let state = applyStatus(
    initialProxyUiState,
    autoScanStatus({
      auto_scan_enabled: false,
      auto_scan_allowed: false,
      auto_scan_blocked_reason: SCOPE_BLOCKED,
    }),
    1,
  );
  state = autoScanRequested(state);
  state = autoScanFailed(state, {
    status: 403,
    message: "This token cannot change the auto-scan.",
  });
  assert.deepEqual(autoScanView(state), {
    checked: false,
    disabled: false,
    busy: false,
    tone: "neutral",
    label: "Off - captured flows are kept, not scanned",
    reason: null,
    error: "This token cannot change the auto-scan.",
  });
});

test("a good change paints the server's answer and clears its sentence", () => {
  let state = applyStatus(initialProxyUiState, autoScanStatus(), 1);
  state = autoScanRequested(state);
  state = autoScanFailed(state, {
    status: 503,
    message: "Could not change the auto-scan.",
  });
  state = autoScanRequested(state);
  assert.equal(autoScanView(state).error, null);
  state = autoScanSucceeded(
    state,
    { enabled: true, allowed: false, blocked_reason: SCOPE_BLOCKED },
    2,
  );
  assert.equal(state.status?.auto_scan_enabled, true);
  assert.equal(state.status?.auto_scan_allowed, false);
  assert.equal(state.status?.auto_scan_blocked_reason, SCOPE_BLOCKED);
  assert.equal(state.appliedStatusSeq, 2);
  assert.deepEqual(autoScanView(state), {
    checked: true,
    disabled: false,
    busy: false,
    tone: "warning",
    label: "On, but paused",
    reason: SCOPE_BLOCKED,
    error: null,
  });
});

test("a status read asked for before the change does not overwrite the change when it arrives late", () => {
  // Read number 2 was asked for before the switch was changed; the
  // change's answer (number 3) lands first; the old read arrives after
  // and must be dropped whole, so the switch keeps the value it changed to.
  let state = applyStatus(
    initialProxyUiState,
    autoScanStatus({
      auto_scan_enabled: false,
      auto_scan_allowed: false,
      auto_scan_blocked_reason: SCOPE_BLOCKED,
    }),
    2,
  );
  state = autoScanSucceeded(
    state,
    { enabled: true, allowed: true, blocked_reason: null },
    3,
  );
  const before = state;
  assert.equal(before.status?.auto_scan_enabled, true);
  state = applyStatus(state, autoScanStatus(), 2);
  assert.equal(state, before);
  assert.deepEqual(autoScanView(state), {
    checked: true,
    disabled: false,
    busy: false,
    tone: "success",
    label: "On",
    reason: null,
    error: null,
  });
});

test("a change already overtaken by a newer read does not paint over it", () => {
  // The answer to the change arrives with a number that is not newer
  // than the status already applied: the status stays as it is and the
  // switch is released from its pending state.
  let state = applyStatus(
    initialProxyUiState,
    autoScanStatus({
      auto_scan_enabled: true,
      auto_scan_allowed: true,
      auto_scan_blocked_reason: null,
    }),
    5,
  );
  state = autoScanRequested(state);
  state = autoScanSucceeded(
    state,
    { enabled: false, allowed: false, blocked_reason: SCOPE_BLOCKED },
    5,
  );
  assert.equal(state.status?.auto_scan_enabled, true);
  assert.equal(state.status?.auto_scan_allowed, true);
  assert.equal(state.appliedStatusSeq, 5);
  assert.deepEqual(autoScanView(state), {
    checked: true,
    disabled: false,
    busy: false,
    tone: "success",
    label: "On",
    reason: null,
    error: null,
  });
});

test("a good change with no status yet only releases the switch", () => {
  let state = autoScanRequested(initialProxyUiState);
  state = autoScanSucceeded(
    state,
    { enabled: true, allowed: true, blocked_reason: null },
    1,
  );
  assert.equal(state.status, null);
  assert.deepEqual(autoScanView(state), {
    checked: null,
    disabled: true,
    busy: false,
    tone: "neutral",
    label: "Checking...",
    reason: null,
    error: null,
  });
});
