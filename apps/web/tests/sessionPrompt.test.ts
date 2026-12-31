import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const prompt = readFileSync(
  new URL("../src/components/session/SessionPrompt.tsx", import.meta.url),
  "utf8",
);

test("a failed load keeps the session list on screen", () => {
  // One shared `error` state used to replace the whole prompt (the list and
  // the create form) whenever a load failed. A load/create failure now sets
  // its own actionError, rendered inside the list view as role=alert.
  const loadHandler = prompt.slice(prompt.indexOf("const handleLoad"), prompt.indexOf("const handleCreate"));
  assert.match(loadHandler, /setActionError\(err\.message\)/);
  assert.doesNotMatch(loadHandler, /setError\(/);
  const createHandler = prompt.slice(prompt.indexOf("const handleCreate"), prompt.indexOf("if (loading)"));
  assert.match(createHandler, /setActionError\(err\.message\)/);
  assert.doesNotMatch(createHandler, /setError\(/);
});

test("the list view renders the action error as an alert above the sessions", () => {
  const listView = prompt.slice(prompt.indexOf("sessions.length > 0"));
  const alertAt = listView.indexOf("role=\"alert\"");
  const listAt = listView.indexOf("sessions.map(");
  assert.ok(alertAt > -1, "role=alert is in the list view");
  assert.ok(listAt > alertAt, "the alert sits above the session buttons, which stay rendered");
  assert.match(listView, /\{actionError && \(/);
});

test("the full-screen Connection error stays for the initial list read only", () => {
  const errorView = prompt.slice(prompt.indexOf("if (error) {"), prompt.indexOf("sessions.length > 0"));
  assert.match(errorView, /Connection error/);
  assert.match(errorView, /onClick=\{\(\) => window\.location\.reload\(\)\}/);
  assert.doesNotMatch(errorView, /actionError/);
  assert.match(prompt, /const \[actionError, setActionError\] = useState<string \| null>\(null\)/);
});

test("a failed load does not write session-active", () => {
  const loadHandler = prompt.slice(prompt.indexOf("const handleLoad"), prompt.indexOf("const handleCreate"));
  const catchAt = loadHandler.indexOf("catch");
  assert.ok(catchAt > -1);
  const catchBody = loadHandler.slice(catchAt);
  assert.doesNotMatch(catchBody, /localStorage\.setItem/);
  assert.doesNotMatch(catchBody, /onReady\(\)/);
});
