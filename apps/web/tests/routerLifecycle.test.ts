import { test } from "node:test";
import assert from "node:assert/strict";

import { createPageLifecycle } from "../src/navigation/pageLifecycle.ts";

test("init runs once per run and cleanup runs before the next init", () => {
  const events: string[] = [];
  const lifecycle = createPageLifecycle();
  lifecycle.register(() => {
    events.push("init");
    return () => events.push("cleanup");
  });

  lifecycle.run();
  assert.deepEqual(events, ["init"]);

  lifecycle.run();
  assert.deepEqual(events, ["init", "cleanup", "init"]);

  lifecycle.stop();
  assert.deepEqual(events, ["init", "cleanup", "init", "cleanup"]);

  // stop is idempotent: the last cleanup already ran, nothing runs twice.
  lifecycle.stop();
  assert.deepEqual(events, ["init", "cleanup", "init", "cleanup"]);

  // A page-load after stop starts fresh.
  lifecycle.run();
  assert.deepEqual(events, ["init", "cleanup", "init", "cleanup", "init"]);
  lifecycle.stop();
});

test("an initializer that returns no cleanup is not tracked", () => {
  const lifecycle = createPageLifecycle();
  let count = 0;
  lifecycle.register(() => {
    count += 1;
  });
  lifecycle.register(() => () => {
    count += 100;
  });
  lifecycle.run();
  assert.equal(count, 1);
  lifecycle.stop();
  assert.equal(count, 101);
  lifecycle.stop();
  assert.equal(count, 101);
});

test("every registered initializer runs in order and every cleanup runs on stop", () => {
  const events: string[] = [];
  const lifecycle = createPageLifecycle();
  lifecycle.register(() => {
    events.push("a:init");
    return () => events.push("a:cleanup");
  });
  lifecycle.register(() => {
    events.push("b:init");
    return () => events.push("b:cleanup");
  });

  lifecycle.run();
  lifecycle.stop();
  assert.deepEqual(events, ["a:init", "b:init", "a:cleanup", "b:cleanup"]);
});

test("stop then a new run executes every init exactly once", () => {
  const lifecycle = createPageLifecycle();
  const events: string[] = [];
  lifecycle.register(() => {
    events.push("first:init");
    return () => events.push("first:cleanup");
  });
  lifecycle.register(() => {
    events.push("second:init");
    return () => events.push("second:cleanup");
  });
  lifecycle.run();
  // Running again after a stop still executes every init exactly once.
  lifecycle.stop();
  lifecycle.run();
  assert.deepEqual(events, [
    "first:init",
    "second:init",
    "first:cleanup",
    "second:cleanup",
    "first:init",
    "second:init",
  ]);
});
