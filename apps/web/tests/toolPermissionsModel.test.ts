/**
 * Tests for the pure role tool-permissions model (`toolPermissionsModel.ts`).
 *
 * Expected values come from the accepted contract
 * `openspec/changes/pwnagent-framework-gaps/contracts/tools-catalog-api.md`
 * (§1 shapes, §3 texts), never from the implementation. The catalog fixture
 * below copies §3 verbatim: two groups, one `configurable: false` tool
 * (`finish_task`), one `request` effect, the three modes with their labels.
 *
 * Run with `npm test` (node --test, type stripping; no extra dependencies).
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  acceptSavedAnswer,
  buildToolView,
  changesToSave,
  defaultOpenGroupIds,
  draftFromSaved,
  hasChanges,
  isEnabledMode,
  matchesToolQuery,
  modeLabel,
  modeOf,
  rebaseDraft,
  sameGrants,
  setDraftMode,
  visibleGroups,
  visibleUnavailable,
} from "../src/components/pwnagent/toolPermissionsModel.ts";
import type { PwnToolsCatalog } from "../src/components/pwnagent/toolPermissionsModel.ts";

/** Contract §1 verbs, §3 rows verbatim (minus the tools not needed to prove a rule). */
const CATALOG: PwnToolsCatalog = {
  default_mode: "deny",
  modes: [
    { id: "deny", label: "Off", description: "The role cannot use this tool." },
    { id: "ask", label: "Ask first", description: "Each use waits for a person's approval." },
    {
      id: "allow",
      label: "Allowed",
      description:
        "The role can use it without asking, inside the session scope, unless a policy restricts it.",
    },
  ],
  effects: [
    { id: "read", label: "Reads data", description: "Only reads data stored in pwnproxy." },
    {
      id: "write",
      label: "Saves data",
      description: "Saves or changes data in pwnproxy. Sends nothing to the target.",
    },
    {
      id: "request",
      label: "Contacts the target",
      description: "Can send traffic to the target.",
    },
  ],
  groups: [
    { id: "traffic", label: "Captured traffic" },
    { id: "map", label: "Application map" },
    { id: "scans", label: "Scans and plugins" },
    { id: "control", label: "Task control" },
  ],
  tools: [
    {
      name: "search_flows",
      label: "Search captured requests",
      description: "Finds captured requests by host, path, method or status.",
      group: "traffic",
      effect: "read",
      configurable: true,
    },
    {
      name: "get_flow",
      label: "Read a captured request",
      description: "Shows one captured request and its response.",
      group: "traffic",
      effect: "read",
      configurable: true,
    },
    {
      name: "get_app_map",
      label: "Read the application map",
      description: "Shows what the Cartographer learned: endpoints, fields and hidden routes.",
      group: "map",
      effect: "read",
      configurable: true,
    },
    {
      name: "propose_discard",
      label: "Suggest hiding a branch",
      description: "Suggests hiding part of the map. Nothing is hidden until a person confirms.",
      group: "map",
      effect: "write",
      configurable: true,
    },
    {
      name: "run_cartographer",
      label: "Update the application map",
      description: "Runs the Cartographer. It can download the application's JavaScript files.",
      group: "map",
      effect: "request",
      configurable: true,
    },
    {
      name: "trigger_scan",
      label: "Run a security scan",
      description: "Tests a URL for vulnerabilities by sending many requests.",
      group: "scans",
      effect: "request",
      configurable: true,
    },
    {
      name: "get_scan_results",
      label: "Read scan results",
      description: "Shows the status, findings and coverage of a scan.",
      group: "scans",
      effect: "read",
      configurable: true,
    },
    {
      name: "finish_task",
      label: "Finish the task",
      description: "Closes the task with its result.",
      group: "control",
      effect: "write",
      configurable: false,
    },
  ],
};

/* ----------------------------- build / shape ----------------------------- */

test("merge: every configurable tool becomes a row, grouped and in catalog order", () => {
  const view = buildToolView(CATALOG, {});
  assert.deepEqual(
    view.groups.map((g) => [g.id, g.label, g.rows.map((r) => r.name)]),
    [
      ["traffic", "Captured traffic", ["search_flows", "get_flow"]],
      ["map", "Application map", ["get_app_map", "propose_discard", "run_cartographer"]],
      ["scans", "Scans and plugins", ["trigger_scan", "get_scan_results"]],
      // `control` only had the non-configurable tool: no row to paint, so the
      // group does not appear (contract §1: a group with no tools does not appear).
    ],
  );
  assert.deepEqual(view.configurableNames, [
    "search_flows",
    "get_flow",
    "get_app_map",
    "propose_discard",
    "run_cartographer",
    "trigger_scan",
    "get_scan_results",
  ]);
  assert.equal(view.defaultMode, "deny");
});

test("configurable: false is never offered as a permission row", () => {
  const view = buildToolView(CATALOG, {});
  const names = view.groups.flatMap((g) => g.rows.map((r) => r.name));
  assert.equal(names.includes("finish_task"), false);
  assert.equal(view.configurableNames.includes("finish_task"), false);
});

test("row carries the catalog label, description, effect label and effect warning flag", () => {
  const view = buildToolView(CATALOG, {});
  const scan = view.groups[2].rows[0];
  assert.deepEqual(scan, {
    name: "trigger_scan",
    label: "Run a security scan",
    description: "Tests a URL for vulnerabilities by sending many requests.",
    effectId: "request",
    effectLabel: "Contacts the target",
    effectWarns: true,
    order: 5,
  });
  const read = view.groups[0].rows[0];
  assert.deepEqual(read, {
    name: "search_flows",
    label: "Search captured requests",
    description: "Finds captured requests by host, path, method or status.",
    effectId: "read",
    effectLabel: "Reads data",
    effectWarns: false,
    order: 0,
  });
});

test("unknown effect and unknown group paint their id instead of blowing up", () => {
  const catalog: PwnToolsCatalog = {
    default_mode: "deny",
    modes: [{ id: "deny", label: "Off", description: "" }],
    effects: [{ id: "read", label: "Reads data", description: "" }],
    groups: [{ id: "traffic", label: "Captured traffic" }],
    tools: [
      {
        name: "new_tool",
        label: "New tool",
        description: "From a newer server.",
        group: "future",
        effect: "external",
        configurable: true,
      },
    ],
  };
  const view = buildToolView(catalog, {});
  assert.deepEqual(
    view.groups.map((g) => [g.id, g.label, g.rows.map((r) => r.name)]),
    [["future", "future", ["new_tool"]]],
  );
  const row = view.groups[0].rows[0];
  assert.equal(view.groups.length, 1);
  assert.equal(view.groups[0].id, "future");
  assert.equal(row.effectId, "external");
  assert.equal(row.effectLabel, "external");
  assert.equal(row.effectWarns, false);
});

test("unknown mode in the stored map is kept as its raw id (never dropped)", () => {
  const view = buildToolView(CATALOG, { get_flow: "future-mode" });
  assert.equal(modeOf(view, draftFromSaved(view, { get_flow: "future-mode" }), "get_flow"), "future-mode");
  assert.equal(modeLabel(view, "future-mode"), "future-mode");
});

/* ----------------------------- merged state ------------------------------ */

test("a stored grant is the tool's mode; a tool with no row is default_mode", () => {
  const view = buildToolView(CATALOG, { trigger_scan: "allow", get_flow: "ask" });
  assert.equal(modeOf(view, {}, "search_flows"), "deny");
  const draft = draftFromSaved(view, { trigger_scan: "allow", get_flow: "ask" });
  assert.deepEqual(draft, { trigger_scan: "allow", get_flow: "ask" });
  assert.equal(modeOf(view, draft, "trigger_scan"), "allow");
  assert.equal(modeOf(view, draft, "get_flow"), "ask");
  assert.equal(modeOf(view, draft, "search_flows"), "deny");
});

test("a stored deny row does not enter the draft (no row stored = default)", () => {
  const view = buildToolView(CATALOG, { trigger_scan: "deny" });
  assert.deepEqual(draftFromSaved(view, { trigger_scan: "deny" }), {});
});

/* ------------------------------- save diff ------------------------------- */

test("changesToSave sends only what differs from what was saved", () => {
  const view = buildToolView(CATALOG, { trigger_scan: "allow" });
  const saved = { trigger_scan: "allow" };
  const draft = { trigger_scan: "allow", get_flow: "ask" };
  assert.deepEqual(changesToSave(view, saved, draft), [{ tool: "get_flow", mode: "ask" }]);
  assert.equal(hasChanges(view, saved, draft), true);
});

test("changesToSave is empty when the draft equals the saved grants", () => {
  const view = buildToolView(CATALOG, { trigger_scan: "allow" });
  const saved = { trigger_scan: "allow" };
  const draft = draftFromSaved(view, saved);
  assert.deepEqual(changesToSave(view, saved, draft), []);
  assert.equal(hasChanges(view, saved, draft), false);
});

test("removing a tool sends deny", () => {
  const view = buildToolView(CATALOG, { trigger_scan: "allow" });
  const saved = { trigger_scan: "allow" };
  // setDraftMode back to the catalog default deletes the draft entry
  const draft = setDraftMode(view, { trigger_scan: "allow" }, "trigger_scan", "deny");
  assert.deepEqual(draft, {});
  assert.deepEqual(changesToSave(view, saved, draft), [{ tool: "trigger_scan", mode: "deny" }]);
});

test("a tool set to a non-default mode is sent with that mode", () => {
  const view = buildToolView(CATALOG, {});
  const draft = setDraftMode(view, {}, "run_cartographer", "ask");
  assert.deepEqual(changesToSave(view, {}, draft), [
    { tool: "run_cartographer", mode: "ask" },
  ]);
});

test("a tool stored on the role but not in the catalog is never sent on save", () => {
  // `secret_tool` is stored with allow, `trigger_scan` is the only catalog tool.
  const saved = { secret_tool: "allow", trigger_scan: "ask" };
  const catalog: PwnToolsCatalog = {
    ...CATALOG,
    tools: [
      { ...CATALOG.tools[5] }, // trigger_scan (configurable)
    ],
    groups: [{ id: "scans", label: "Scans and plugins" }],
  };
  const view = buildToolView(catalog, saved);
  const draft = draftFromSaved(view, saved);
  // change trigger_scan to allow: only that goes out; tattooed `secret_tool` stays home.
  const next = setDraftMode(view, draft, "trigger_scan", "allow");
  assert.deepEqual(changesToSave(view, saved, next), [{ tool: "trigger_scan", mode: "allow" }]);
  assert.deepEqual(view.unavailable, [{ name: "secret_tool", mode: "allow" }]);
});

/* ----------------------------- unavailable ------------------------------- */

test("unavailable grants keep their stored name and mode apart from the catalog", () => {
  const view = buildToolView(CATALOG, { old_tool: "ask", newer_tool: "allow" });
  assert.deepEqual(view.unavailable, [
    { name: "old_tool", mode: "ask" },
    { name: "newer_tool", mode: "allow" },
  ]);
  // A configurable: false tool saved on the role is also "known" (no row shown),
  // never listed as unavailable.
  const withHidden = buildToolView(CATALOG, { finish_task: "allow" });
  assert.deepEqual(withHidden.unavailable, []);
});

test("unavailable grants filter by their name on search", () => {
  const view = buildToolView(CATALOG, { old_tool: "ask", newer_tool: "allow" });
  assert.deepEqual(visibleUnavailable(view, "old"), [{ name: "old_tool", mode: "ask" }]);
  assert.deepEqual(visibleUnavailable(view, "NEWER"), [{ name: "newer_tool", mode: "allow" }]);
  assert.deepEqual(visibleUnavailable(view, ""), view.unavailable);
  assert.deepEqual(visibleUnavailable(view, "zzz"), []);
});

/* ------------------------------- searching ------------------------------- */

test("matchesToolQuery looks at label, description and name, case-insensitive", () => {
  const view = buildToolView(CATALOG, {});
  const row = view.groups[2].rows[0]; // trigger_scan
  assert.equal(matchesToolQuery(row, ""), true);
  assert.equal(matchesToolQuery(row, "   "), true);
  assert.equal(matchesToolQuery(row, "security scan"), true);
  assert.equal(matchesToolQuery(row, "VULNERABILITIES"), true);
  assert.equal(matchesToolQuery(row, "trigger_scan"), true);
  assert.equal(matchesToolQuery(row, "TRIGGER"), true);
  assert.equal(matchesToolQuery(row, "cartographer"), false);
});

test("visibleGroups drops groups with no match and keeps catalog order", () => {
  const view = buildToolView(CATALOG, {});
  // "javascript" appears only in run_cartographer's description (map group);
  // the matching row of `get_app_map` also says "Cartographer", so query
  // something that only run_cartographer's description has.
  const v = visibleGroups(view, {}, "javascript", false);
  assert.deepEqual(
    v.groups.map((g) => [g.id, g.rows.map((r) => r.name)]),
    [["map", ["run_cartographer"]]],
  );
  assert.equal(v.totalVisible, 1);
});

test("visibleGroups with no query lists every non-empty group", () => {
  const view = buildToolView(CATALOG, {});
  const v = visibleGroups(view, {}, "", false);
  assert.deepEqual(
    v.groups.map((g) => [g.id, g.rows.length]),
    [
      ["traffic", 2],
      ["map", 3],
      ["scans", 2],
    ],
  );
  assert.equal(v.totalVisible, 7);
});

/* ------------------------------- counts ---------------------------------- */

test("countsByMode counts the visible rows in their draft modes, in catalog mode order", () => {
  const view = buildToolView(CATALOG, { trigger_scan: "allow" });
  const draft = draftFromSaved(view, { trigger_scan: "allow" });
  const v = visibleGroups(view, draft, "", false);
  assert.deepEqual(v.countsByMode, [
    { id: "deny", label: "Off", count: 6 },
    { id: "ask", label: "Ask first", count: 0 },
    { id: "allow", label: "Allowed", count: 1 },
  ]);
});

test("counts follow the unsaved draft and the search filter", () => {
  const view = buildToolView(CATALOG, {});
  // unsaved: get_flow -> ask and run_cartographer -> allow
  const draft = { get_flow: "ask", run_cartographer: "allow" };
  // "javascript" matches only run_cartographer's description (map group).
  const filtered = visibleGroups(view, draft, "javascript", false);
  assert.deepEqual(filtered.countsByMode, [
    { id: "deny", label: "Off", count: 0 },
    { id: "ask", label: "Ask first", count: 0 },
    { id: "allow", label: "Allowed", count: 1 },
  ]);
  const all = visibleGroups(view, draft, "", false);
  assert.deepEqual(all.countsByMode, [
    { id: "deny", label: "Off", count: 5 },
    { id: "ask", label: "Ask first", count: 1 },
    { id: "allow", label: "Allowed", count: 1 },
  ]);
});

test("an unknown draft mode is not lost from the total even if the catalog has no such mode", () => {
  const view = buildToolView(CATALOG, {});
  const draft = { get_flow: "future-mode" };
  const v = visibleGroups(view, draft, "", false);
  assert.equal(v.totalVisible, 7);
  assert.deepEqual(
    v.countsByMode.map((c) => c.count),
    [6, 0, 0],
  );
});

/* ----------------------------- enabled only ------------------------------ */

test("isEnabledMode is true for every mode different from default_mode", () => {
  const view = buildToolView(CATALOG, {});
  assert.equal(isEnabledMode(view, "deny"), false);
  assert.equal(isEnabledMode(view, "ask"), true);
  assert.equal(isEnabledMode(view, "allow"), true);
  assert.equal(isEnabledMode(view, "future-mode"), true);
});

test("visibleGroups with enabledOnly hides tools at default_mode", () => {
  const view = buildToolView(CATALOG, { trigger_scan: "allow" });
  const draft = draftFromSaved(view, { trigger_scan: "allow" });
  const v = visibleGroups(view, draft, "", true);
  assert.deepEqual(
    v.groups.map((g) => [g.id, g.rows.map((r) => r.name)]),
    [["scans", ["trigger_scan"]]],
  );
  assert.equal(v.totalVisible, 1);
});

test("enabledOnly: a tool switched ON without saving is shown, one never active is not", () => {
  const view = buildToolView(CATALOG, {});
  // Nothing saved. Draft: get_flow -> allow (just switched on, not saved).
  const draft = { get_flow: "allow" };
  const saved = {};
  // The panel passes the saved map as `base` (the fourth argument).
  const v = visibleGroups(view, draft, "", true, saved);
  assert.deepEqual(
    v.groups.map((g) => [g.id, g.rows.map((r) => r.name)]),
    [["traffic", ["get_flow"]]],
  );
  assert.equal(v.totalVisible, 1);
  // Its painted mode follows the draft; the group shows "1 of 1 on".
  assert.equal(modeOf(view, draft, "get_flow"), "allow");
  assert.equal(v.groups[0].onCount, 1);
  assert.equal(v.groups[0].total, 1);
  // Never active (not in draft, not saved): still filtered out.
  assert.equal(
    v.groups.some((g) => g.rows.some((r) => r.name === "search_flows")),
    false,
  );
});

test("enabledOnly: a row switched off AND a row switched on are both shown until saved", () => {
  const view = buildToolView(CATALOG, { trigger_scan: "allow", search_flows: "ask" });
  const saved = { trigger_scan: "allow", search_flows: "ask" };
  // Person switches trigger_scan off (pending) and get_flow on (pending).
  const draft = { search_flows: "ask", get_flow: "allow" };
  const v = visibleGroups(view, draft, "", true, saved);
  assert.deepEqual(
    v.groups.map((g) => [g.id, g.rows.map((r) => r.name)]),
    [
      ["traffic", ["search_flows", "get_flow"]],
      ["scans", ["trigger_scan"]],
    ],
  );
  assert.equal(v.totalVisible, 3);
  // Once saved (the same final map on both sides), trigger_scan is gone:
  // only what is really on stays.
  const after = visibleGroups(view, draft, "", true, draftFromSaved(view, draft));
  assert.deepEqual(
    after.groups.map((g) => [g.id, g.rows.map((r) => r.name)]),
    [["traffic", ["search_flows", "get_flow"]]],
  );
  assert.equal(after.totalVisible, 2);
});

/* --------------------------- groups open by default ---------------------- */

test("defaultOpenGroupIds opens the groups with something activated in the draft", () => {
  const view = buildToolView(CATALOG, {});
  assert.deepEqual(defaultOpenGroupIds(view, {}), []);
  assert.deepEqual(defaultOpenGroupIds(view, { get_flow: "ask" }), ["traffic"]);
  assert.deepEqual(
    defaultOpenGroupIds(view, { get_flow: "ask", run_cartographer: "allow" }),
    ["traffic", "map"],
  );
  // a tool back at deny (default) does not open its group
  assert.deepEqual(defaultOpenGroupIds(view, { get_flow: "deny" }), []);
});

/* ---------------- (2) rebase on a new saved map from another save -------- */

test("rebaseDraft keeps pending choices over a newer saved map", () => {
  const view = buildToolView(CATALOG, {});
  // Saved before: trigger_scan allow. Person flipped get_flow to ask (pending).
  const oldSaved = { trigger_scan: "allow" };
  const draft = { trigger_scan: "allow", get_flow: "ask" };
  // Another save path (role form) answers with a new grants map: it turned
  // search_flows on and moved trigger_scan to ask.
  const newSaved = { trigger_scan: "ask", search_flows: "allow" };
  assert.deepEqual(rebaseDraft(view, oldSaved, newSaved, draft), {
    // pending choice kept
    get_flow: "ask",
    // from the new saved map (untouched by the person: draft === oldSaved)
    search_flows: "allow",
    // untouched too, so the new saved value applies
    trigger_scan: "ask",
  });
});

test("rebaseDraft: a tool the person did NOT touch takes the new saved value", () => {
  const view = buildToolView(CATALOG, {});
  const oldSaved = { trigger_scan: "allow" };
  const draft = { trigger_scan: "allow", get_flow: "ask" }; // get_flow is the only choice
  const newSaved = { trigger_scan: "ask" };
  assert.deepEqual(rebaseDraft(view, oldSaved, newSaved, draft), {
    trigger_scan: "ask",
    get_flow: "ask",
  });
});

test("rebaseDraft: a tool the person set back to default stays off", () => {
  const view = buildToolView(CATALOG, {});
  // Saved told trigger_scan allow; person switched it off (draft removes it),
  // then another save answers trigger_scan still allow.
  const oldSaved = { trigger_scan: "allow" };
  const draft = {}; // trigger_scan off
  const newSaved = { trigger_scan: "allow", get_flow: "ask" };
  assert.deepEqual(rebaseDraft(view, oldSaved, newSaved, draft), {
    get_flow: "ask",
  });
});

test("rebaseDraft drops catalog tools that left the catalog", () => {
  const view = buildToolView(CATALOG, {});
  const oldSaved = { trigger_scan: "allow" };
  const draft = { trigger_scan: "allow", gone_tool: "ask" };
  const newSaved = {};
  assert.deepEqual(rebaseDraft(view, oldSaved, newSaved, draft), {});
});

/* ---------------- (3) group opening stays put; filter holds still -------- */

test("defaultOpenGroupIds with the SAVED map is the opening: turning the last active off does not fold it", () => {
  const view = buildToolView(CATALOG, { trigger_scan: "allow" });
  // What the panel computes ONCE at load, from the saved grants:
  const opening = defaultOpenGroupIds(view, { trigger_scan: "allow" });
  assert.deepEqual(opening, ["scans"]);
  // Person switches trigger_scan (the only active in `scans`) to Off.
  const draft = setDraftMode(view, { trigger_scan: "allow" }, "trigger_scan", "deny");
  // The opening does NOT depend on the draft: the group stays open.
  assert.deepEqual(opening, ["scans"]);
  // (Contrast: computed from the draft it would fold — exactly the bug.)
  assert.deepEqual(defaultOpenGroupIds(view, draft), []);
});

test("enabledOnly is decided on the saved map: a row just switched off stays visible until saved", () => {
  const view = buildToolView(CATALOG, { trigger_scan: "allow" });
  const saved = { trigger_scan: "allow" };
  // Draft: the person switched trigger_scan off (pending, not saved).
  const draft = setDraftMode(view, saved, "trigger_scan", "deny");
  assert.deepEqual(draft, {});
  const v = visibleGroups(view, draft, "", true, saved);
  assert.deepEqual(
    v.groups.map((g) => [g.id, g.rows.map((r) => r.name)]),
    [["scans", ["trigger_scan"]]],
  );
  // Its painted mode follows the draft: Off, and the group shows "0 of 1 on".
  assert.equal(modeOf(view, draft, "trigger_scan"), "deny");
  assert.equal(v.groups[0].onCount, 0);
  assert.equal(v.groups[0].total, 1);
  // Once saved, the row is gone from the filter.
  const after = visibleGroups(view, draftFromSaved(view, {}), "", true, {});
  assert.deepEqual(after.groups, []);
  assert.equal(after.totalVisible, 0);
});

/* --------------------------- (4) group on-count -------------------------- */

test("each group carries onCount of its visible rows and total, in the draft", () => {
  const view = buildToolView(CATALOG, { trigger_scan: "allow" });
  const draft = { trigger_scan: "allow", get_flow: "ask", run_cartographer: "allow" };
  const v = visibleGroups(view, draft, "", false);
  assert.deepEqual(
    v.groups.map((g) => [g.id, g.onCount, g.total]),
    [
      ["traffic", 1, 2],
      ["map", 1, 3],
      ["scans", 1, 2],
    ],
  );
});

test("group on-count follows the draft and the search filter", () => {
  const view = buildToolView(CATALOG, {});
  // Nothing active: all groups 0 of n.
  assert.deepEqual(
    visibleGroups(view, {}, "", false).groups.map((g) => [g.id, g.onCount, g.total]),
    [
      ["traffic", 0, 2],
      ["map", 0, 3],
      ["scans", 0, 2],
    ],
  );
  // Search narrows the group: only the matching row counts.
  const v = visibleGroups(view, { trigger_scan: "allow" }, "security scan", false);
  assert.deepEqual(
    v.groups.map((g) => [g.id, g.onCount, g.total]),
    [["scans", 1, 1]],
  );
  // A group whose active row is filtered out reports 0 on for what is shown.
  const v2 = visibleGroups(view, { trigger_scan: "allow" }, "captured", false);
  assert.deepEqual(
    v2.groups.map((g) => [g.id, g.onCount, g.total]),
    [["traffic", 0, 2]],
  );
});

/* ----------------- (1) a late save answer stays in its role ------------- */

test("acceptSavedAnswer applies only to the role and base the save was issued for", () => {
  const view = buildToolView(CATALOG, {});
  const savedFor = { trigger_scan: "allow" };
  const answered = { trigger_scan: "allow", get_flow: "ask" };
  // At save time the draft was dirty: get_flow ask pending over savedFor.
  const draftFor = { trigger_scan: "allow", get_flow: "ask" };
  const ok = acceptSavedAnswer(
    view,
    "orchestrator",
    "orchestrator",
    answered,
    savedFor,
    draftFor,
    { trigger_scan: "allow" },
    { trigger_scan: "allow", get_flow: "ask" },
  );
  assert.deepEqual(ok, { apply: true, draft: { trigger_scan: "allow", get_flow: "ask" } });
});

test("acceptSavedAnswer drops an answer for another role (A's grants never land on B)", () => {
  const view = buildToolView(CATALOG, {});
  const savedFor = { trigger_scan: "allow" };
  const answered = { trigger_scan: "allow", get_flow: "ask" };
  const decision = acceptSavedAnswer(
    view,
    "orchestrator", // answered key: the role the save was for
    "web-vulns", // role now open
    answered,
    savedFor,
    { trigger_scan: "allow", get_flow: "ask" }, // the draft the save left with
    {}, // B's saved grants
    {}, // B's draft
  );
  assert.deepEqual(decision, { apply: false, draft: {} });
});

test("acceptSavedAnswer drops an answer when the person chose again after the request left", () => {
  const view = buildToolView(CATALOG, {});
  const savedFor = { trigger_scan: "allow" };
  const answered = { trigger_scan: "allow", get_flow: "ask" };
  const decision = acceptSavedAnswer(
    view,
    "orchestrator",
    "orchestrator",
    answered,
    savedFor,
    { trigger_scan: "allow", get_flow: "ask" }, // the draft the request left with
    { trigger_scan: "allow" },
    // Person kept working: switched run_cartographer on while the save was in flight
    { trigger_scan: "allow", get_flow: "ask", run_cartographer: "allow" },
  );
  assert.deepEqual(decision, { apply: false, draft: {} });
});

test("acceptSavedAnswer drops an answer when the base moved to another save", () => {
  const view = buildToolView(CATALOG, {});
  const savedFor = { trigger_scan: "allow" };
  const decision = acceptSavedAnswer(
    view,
    "orchestrator",
    "orchestrator",
    { trigger_scan: "allow" },
    savedFor,
    { trigger_scan: "allow", get_flow: "ask" }, // the draft the request left with
    { trigger_scan: "ask" }, // a role-form save changed the base meanwhile
    { trigger_scan: "allow", get_flow: "ask" },
  );
  assert.deepEqual(decision, { apply: false, draft: {} });
});

test("acceptSavedAnswer applies with an UNCHANGED draft dirty over the saved base", () => {
  // The regression: at save time draft ≠ savedFor always (that is what dirty
  // means). The guard must compare the draft now against the draft the request
  // left with, not against a draft rebuilt from the saved base.
  const view = buildToolView(CATALOG, {});
  const savedFor = {};
  const draftFor = { trigger_scan: "ask" };
  const decision = acceptSavedAnswer(
    view,
    "orchestrator",
    "orchestrator",
    { trigger_scan: "ask" },
    savedFor,
    draftFor,
    {},
    { trigger_scan: "ask" },
  );
  assert.deepEqual(decision, { apply: true, draft: { trigger_scan: "ask" } });
});

test("sameGrants compares by content, not by identity", () => {
  assert.equal(sameGrants({ a: "ask" }, { a: "ask" }), true);
  assert.equal(sameGrants({}, {}), true);
  assert.equal(sameGrants({ a: "ask" }, { a: "allow" }), false);
  assert.equal(sameGrants({ a: "ask" }, { a: "ask", b: "allow" }), false);
});
