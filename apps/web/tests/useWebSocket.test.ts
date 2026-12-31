import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const hook = readFileSync(new URL("../src/hooks/useWebSocket.ts", import.meta.url), "utf8");

test("the hook keeps no per-message state", () => {
  // `lastMessage` was set with a state update on EVERY socket message and no
  // consumer ever read it (grep of apps/web/src: only the hook defines it).
  // Each traffic flow redrew the whole island. The socket now delivers through
  // the onMessage callback only, and the hook's state is just the connection
  // flag.
  assert.doesNotMatch(hook, /lastMessage/);
});

test("ws.onmessage parses, then calls the consumer, and touches no hook state", () => {
  const start = hook.indexOf("ws.onmessage");
  assert.ok(start > -1, "ws.onmessage exists");
  const onmessage = hook.slice(start, hook.indexOf("ws.onclose", start));
  assert.match(onmessage, /const msg: WsMessage = JSON\.parse\(event\.data\)/);
  assert.match(onmessage, /onMessageRef\.current\?\.\(msg\)/);
  assert.doesNotMatch(onmessage, /set[A-Z]\w*\(/, "no setState call inside ws.onmessage");
});

test("the only hook state is `connected`", () => {
  const decls = [...hook.matchAll(/const \[(\w+), set\w+\] = useState/g)].map((m) => m[1]);
  assert.deepEqual(decls, ["connected"]);
  assert.match(hook, /return \{ connected \};/);
});
