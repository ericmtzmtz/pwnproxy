import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { canSubmit, sessionErrorMessage, sessionListPlaceholder } from "../src/ui/sessionModals.ts";

const sidebar = readFileSync(new URL("../src/ui/Sidebar.astro", import.meta.url), "utf8");

test("a session name is required and a running request blocks a second click", () => {
  assert.equal(canSubmit("alpha", false), true);
  assert.equal(canSubmit("  alpha  ", false), true);
  assert.equal(canSubmit("", false), false);
  assert.equal(canSubmit("   ", false), false);
  assert.equal(canSubmit("alpha", true), false);
});

test("an error keeps a readable sentence", () => {
  assert.equal(sessionErrorMessage(new Error("Forbidden")), "Forbidden");
  assert.equal(sessionErrorMessage(new Error("")), "The request failed");
  assert.equal(sessionErrorMessage("boom"), "The request failed");
  assert.equal(sessionErrorMessage(null), "The request failed");
});

test("the switch list says Loading first and No sessions once empty", () => {
  assert.equal(sessionListPlaceholder("loading"), "Loading sessions…");
  assert.equal(sessionListPlaceholder("empty"), "No sessions yet");
});

test("a failed switch writes nothing and does not reload", () => {
  // The modal flow: loadSession() rejects on any non-2xx; only the accepted
  // path writes session-active and reloads. Nothing may call reload(), and
  // the only commitSession call sits after the try/catch succeeded.
  const moduleStart = sidebar.indexOf("<script>", sidebar.indexOf("</aside>"));
  const body = sidebar.slice(moduleStart, sidebar.indexOf("</script>", moduleStart));
  const loadStart = body.indexOf("async function submitLoad");
  const loadEnd = body.indexOf("async function openNewModal", loadStart);
  assert.ok(loadStart > -1 && loadEnd > loadStart);
  const submitLoad = body.slice(loadStart, loadEnd);
  assert.match(submitLoad, /try \{\s*await loadSession\(trimmed\);\s*\} catch \(/);
  const catchIndex = submitLoad.indexOf("} catch");
  const commitIndex = submitLoad.indexOf("commitSession(trimmed)");
  assert.ok(catchIndex > -1 && commitIndex > catchIndex, "commitSession only after the catch returned");
  assert.match(submitLoad.slice(catchIndex, commitIndex), /return;/);
  assert.match(submitLoad.slice(catchIndex, commitIndex), /showError\(errorEl, sessionErrorMessage\(err\)\)/);
  const outside = body.replace(/function commitSession[\s\S]*?\n  \}/, "");
  assert.doesNotMatch(outside, /localStorage\.setItem\("session-active"/);
  assert.doesNotMatch(outside, /window\.location\.reload\(\)/);
});

test("a failed create writes nothing and does not reload", () => {
  const moduleStart = sidebar.indexOf("<script>", sidebar.indexOf("</aside>"));
  const body = sidebar.slice(moduleStart, sidebar.indexOf("</script>", moduleStart));
  const start = body.indexOf("async function submitCreate");
  const end = body.indexOf("// One delegated click listener", start);
  assert.ok(start > -1 && end > start, "submitCreate and the delegated handler exist");
  const submitCreate = body.slice(start, end);
  const catchIndex = submitCreate.indexOf("} catch");
  const commitIndex = submitCreate.indexOf("commitSession(name)");
  assert.ok(catchIndex > -1 && commitIndex > catchIndex);
  assert.match(submitCreate.slice(catchIndex, commitIndex), /showError\(errorEl, sessionErrorMessage\(err\)\)/);
});

test("a list failure leaves the modal open with a role=alert error and a Retry", () => {
  // Markup: the error box is role="alert" inside the switch dialog; the Retry
  // control is a sibling revealed on failure, and the id is on the <button>
  // itself (a real click's target is the button, never the wrapper div).
  assert.match(sidebar, /id="modal-switch-error" role="alert"/);
  // The id sits on the <button> (a real click's target is the button, never
  // the wrapper div); the wrapper is what gets shown/hidden.
  assert.match(sidebar, /<div id="modal-switch-retry-box" class="mt-2 hidden">\s*<button id="modal-switch-retry" type="button"/);
  assert.match(sidebar, /id="modal-new-error" role="alert"/);
  const moduleStart = sidebar.indexOf("<script>", sidebar.indexOf("</aside>"));
  const body = sidebar.slice(moduleStart, sidebar.indexOf("</script>", moduleStart));
  const refresh = body.slice(body.indexOf("async function refreshSessionList"), body.indexOf("async function openSwitchModal"));
  const catchIndex = refresh.indexOf("} catch");
  assert.ok(catchIndex > -1);
  const tail = refresh.slice(catchIndex);
  assert.match(tail, /showError\(errorEl, sessionErrorMessage\(err\)\)/);
  assert.match(tail, /retryBox\?\.classList\.remove\("hidden"\)/);
  assert.doesNotMatch(tail, /closeModal/);
});

test("the switch list shows the loading placeholder while the list is read", () => {
  const moduleStart = sidebar.indexOf("<script>", sidebar.indexOf("</aside>"));
  const body = sidebar.slice(moduleStart, sidebar.indexOf("</script>", moduleStart));
  const open = body.slice(body.indexOf("async function openSwitchModal"), body.indexOf("async function submitLoad"));
  assert.match(open, /renderListNote\(\$\("modal-switch-list"\), sessionListPlaceholder\("loading"\)\)/);
  assert.match(body.slice(body.indexOf("function renderSessionList")), /sessions\.length === 0[\s\S]*?sessionListPlaceholder\("empty"\)/);
});
