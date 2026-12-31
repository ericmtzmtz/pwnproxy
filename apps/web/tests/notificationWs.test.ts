import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const layer = readFileSync(
  new URL("../src/components/notification/NotificationLayer.tsx", import.meta.url),
  "utf8",
);

function onWsMessage(): string {
  const start = layer.indexOf("const onWsMessage");
  assert.ok(start > -1, "onWsMessage exists");
  const end = layer.indexOf("useWebSocket({", start);
  return layer.slice(start, end);
}

test("a flow message ends the handler before any toast or badge state", () => {
  const body = onWsMessage();
  // The flow stream is the busiest event on /ws/events (one per captured
  // request). A flow event only toasts; no toast can be added without
  // touching state, and the handler must bail out at the top so the run costs
  // one comparison per message.
  const firstCheck = body.indexOf("flow");
  assert.ok(firstCheck > -1, "the handler names flow");
  assert.match(body, /if \(msg\.type === "flow"\) return;/);
  const guard = body.indexOf('if (msg.type === "flow") return;');
  assert.ok(guard > 0, "the flow guard sits inside onWsMessage");
  assert.ok(
    guard < body.indexOf("addToast("),
    "the flow guard runs before the first addToast call",
  );
});
