/**
 * Tests for the Roles page's view switcher model (`rolesPageModel.ts`): the
 * stored preference, its fallback, and the ARIA state of the two buttons.
 *
 * Pure logic: the model never touches localStorage (the page passes the
 * stored string), so these tests pass the stored values directly.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  DEFAULT_ROLES_VIEW,
  PAGE_NOTICE_MS,
  ROLES_VIEW_STORAGE_KEY,
  ROLES_VIEWS,
  roleCardFooter,
  viewButtonPressed,
  viewFromStored,
} from "../src/components/pwnagent/rolesPageModel.ts";

test("the views are map and list, and map is the default", () => {
  assert.deepEqual([...ROLES_VIEWS], ["map", "list"]);
  assert.equal(DEFAULT_ROLES_VIEW, "map");
  assert.equal(ROLES_VIEW_STORAGE_KEY, "pwnproxy.roles.view");
});

test("a stored value is kept only when it is exactly a known view; anything else is Map", () => {
  assert.equal(viewFromStored("map"), "map");
  assert.equal(viewFromStored("list"), "list");
  // Missing storage, a cleared key, an old value, a different casing, garbage.
  for (const raw of [null, undefined, "", "LIST", "Map", "grid", " map", "map ", "0", "null"]) {
    assert.equal(viewFromStored(raw), "map", JSON.stringify(raw));
  }
});

test("exactly one of the two buttons is pressed, whichever view is shown", () => {
  assert.deepEqual(viewButtonPressed("map"), { map: "true", list: "false" });
  assert.deepEqual(viewButtonPressed("list"), { map: "false", list: "true" });
});

test("a List card's footer counts tools in the singular, and states the enabled flag", () => {
  assert.equal(roleCardFooter({ version: 7, tools_count: 1, enabled: true }), "v7 · 1 tool · Enabled");
  assert.equal(roleCardFooter({ version: 2, tools_count: 3, enabled: false }), "v2 · 3 tools · Disabled");
  assert.equal(roleCardFooter({ version: 0, tools_count: 0, enabled: true }), "v0 · 0 tools · Enabled");
  assert.equal(roleCardFooter({ version: 12, tools_count: 2, enabled: true }), "v12 · 2 tools · Enabled");
});
