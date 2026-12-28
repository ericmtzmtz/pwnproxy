/**
 * Tests for the pure discard helpers of the node map (`discardState.ts`) and
 * the selection fall-back after a branch leaves the tree
 * (`selectionAfterBranchRemoval` in `treeState.ts`).
 *
 * Run with `npm test` (node --test, type stripping; no extra dependencies).
 * Inventive data only (acme.example hosts, made-up ids).
 *
 * Expected values come from the contract (the cartographer map design doc
 * and the `docs/api.md` "Branch discards" section), never from the
 * implementation.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  cardCarryingDiscard,
  consumeEcho,
  discardAnswersHere,
  discardButtons,
  discardNoticeText,
  echoKey,
  focusAfterAction,
  nextProposal,
  nodeDiscardTarget,
  routeDiscardTarget,
  sessionGuardVerdict,
} from "../src/components/cartographer/map/discardState.ts";
import {
  applyLevel,
  emptyTreeState,
  openNode,
  routeCardKey,
  ROOT_KEY,
  selectNode,
  selectRoute,
  selectionAfterBranchRemoval,
  sumRootChildRoutes,
} from "../src/components/cartographer/map/treeState.ts";
import type { CartographerTreeState } from "../src/components/cartographer/map/treeState.ts";
import type {
  CartographerDiscardItem,
  CartographerTreeEndpoint,
  CartographerTreeLevel,
  CartographerTreeNode,
} from "../src/api/cartographer/types.ts";

/* ---------- fixtures (invented data) ---------- */

function node(level: string, id: string, overrides: Partial<CartographerTreeNode> = {}): CartographerTreeNode {
  return {
    id,
    level,
    label: id,
    category: "in_scope",
    host: "",
    path_prefix: "",
    endpoint_count: 1,
    not_found_only_count: 0,
    kind_counts: {},
    risk_counts: {},
    expandable: true,
    discard: null,
    ...overrides,
  };
}

function row(overrides: Partial<CartographerTreeEndpoint> = {}): CartographerTreeEndpoint {
  return {
    kind: "observed",
    risk: "low",
    category: "in_scope",
    evidence: "confirmed",
    in_js: false,
    access_varies: false,
    method: "GET",
    host: "api.acme.example",
    path_template: "/api/v1/orders",
    operation_key: "",
    observed_statuses: [200],
    hit_count: 1,
    can_target: true,
    source_asset: "",
    candidate_hosts: [],
    discarded: false,
    discard: null,
    node: null,
    ...overrides,
  };
}

function discardItem(overrides: Partial<CartographerDiscardItem> = {}): CartographerDiscardItem {
  return {
    id: 7,
    host: "app.acme.example",
    path_prefix: "/static",
    node: "in_scope|app.acme.example|/static",
    reason: "static_content",
    reason_label: "Static content",
    detail: "",
    status: "proposed",
    created_by: "agent",
    created_at: "2026-12-27T00:00:00+00:00",
    decided_by: null,
    decided_at: null,
    rows_at_decision: null,
    endpoint_count: 42,
    shared_count: 5,
    risk_counts: { high: 1, medium: 41, low: 0 },
    new_since_count: null,
    can_confirm: true,
    can_reject: true,
    can_revoke: true,
    ...overrides,
  };
}

/* ---------- nodeDiscardTarget: which cards may be discarded ---------- */

test("only host and branch cards get a discard target; groups and categories never do", () => {
  assert.deepEqual(nodeDiscardTarget(node("host", "h1")), { nodeId: "h1", scope: "row" });
  assert.deepEqual(nodeDiscardTarget(node("path", "b1")), { nodeId: "b1", scope: "row" });
  // A category group is not a discard target (the server answers 400).
  assert.equal(nodeDiscardTarget(node("category", "in_scope")), null);
});

/* ---------- routeDiscardTarget: the white of a route card ---------- */

test("a route card discards the branch its rows name", () => {
  const entries = [row({ node: "in_scope|api.acme.example|/api/v1/me" })];
  assert.deepEqual(routeDiscardTarget(entries, "owner-node"), {
    nodeId: "in_scope|api.acme.example|/api/v1/me",
    scope: "row",
  });
});

test("rows all owned by the opened node: the WHOLE branch is the target", () => {
  // `node` is null on the rows owned by the opened node (and on rows without
  // a path): such a card would silently discard the entire opened branch,
  // daughters included. The target is still the owner, but marked so the
  // card itself shows no button — only the panel offers «Discard whole
  // branch» with the branch name and its route count.
  const entries = [row({ node: null }), row({ method: "POST", node: null })];
  assert.deepEqual(routeDiscardTarget(entries, "in_scope|api.acme.example|/api/v1"), {
    nodeId: "in_scope|api.acme.example|/api/v1",
    scope: "wholeBranch",
  });
});

test("mixed rows: the first row naming its branch wins", () => {
  const entries = [
    row({ node: null }),
    row({ method: "DELETE", node: "in_scope|api.acme.example|/api/v1/deep" }),
  ];
  assert.deepEqual(routeDiscardTarget(entries, "owner-node"), {
    nodeId: "in_scope|api.acme.example|/api/v1/deep",
    scope: "row",
  });
});

test("an empty card gets no target at all", () => {
  // No rows: nothing names a branch, and falling back to the owner would be
  // the misleading whole-branch case again — the card stays silent.
  assert.equal(routeDiscardTarget([], "owner-node"), null);
});

/* ---------- discardButtons: only the server flags decide ---------- */

test("buttons come from can_confirm / can_reject / can_revoke alone", () => {
  assert.deepEqual(discardButtons(discardItem()), { confirm: true, reject: true, revoke: true });
  assert.deepEqual(
    discardButtons(discardItem({ status: "active", can_confirm: false, can_reject: false })),
    { confirm: false, reject: false, revoke: true },
  );
  // An agent-scope view: decision flags false, revoke only on its own row.
  assert.deepEqual(
    discardButtons(discardItem({ can_confirm: false, can_reject: false, can_revoke: false })),
    { confirm: false, reject: false, revoke: false },
  );
});

test("an unknown item shows no buttons: permissions are never guessed", () => {
  assert.deepEqual(discardButtons(null), { confirm: false, reject: false, revoke: false });
  assert.deepEqual(discardButtons(undefined), { confirm: false, reject: false, revoke: false });
  // A row without the flag fields (older server) is not a permission.
  const legacy = { ...discardItem() } as Partial<CartographerDiscardItem>;
  delete legacy.can_confirm;
  delete legacy.can_reject;
  delete legacy.can_revoke;
  assert.deepEqual(discardButtons(legacy as CartographerDiscardItem), {
    confirm: false,
    reject: false,
    revoke: false,
  });
});

/* ---------- discardNoticeText: the undo notice numbers ---------- */

test("the notice counts the routes that left, singular and plural", () => {
  assert.equal(discardNoticeText({ endpointCount: 1, sharedCount: 0 }), "Discarded 1 route");
  assert.equal(discardNoticeText({ endpointCount: 42, sharedCount: 0 }), "Discarded 42 routes");
  assert.equal(discardNoticeText({ endpointCount: 0, sharedCount: 0 }), "Discarded 0 routes");
  // Thousands separated, like every other count on the page.
  assert.equal(discardNoticeText({ endpointCount: 1234, sharedCount: 0 }), "Discarded 1,234 routes");
});

test("the notice names the published reason label when there is one", () => {
  assert.equal(
    discardNoticeText({ endpointCount: 42, sharedCount: 0, reasonLabel: "Static content" }),
    "Discarded 42 routes (Static content)",
  );
  // An empty or absent label adds nothing (never a raw key).
  assert.equal(
    discardNoticeText({ endpointCount: 3, sharedCount: 0, reasonLabel: "" }),
    "Discarded 3 routes",
  );
  assert.equal(
    discardNoticeText({ endpointCount: 3, sharedCount: 0, reasonLabel: undefined }),
    "Discarded 3 routes",
  );
});

test("shared_count adds how many routes stay visible on another host", () => {
  assert.equal(
    discardNoticeText({ endpointCount: 42, sharedCount: 5 }),
    "Discarded 42 routes · 5 still visible because another host also serves them",
  );
  assert.equal(
    discardNoticeText({ endpointCount: 1, sharedCount: 1 }),
    "Discarded 1 route · 1 still visible because another host also serves it",
  );
  // Zero shared: the clause never appears.
  assert.equal(
    discardNoticeText({ endpointCount: 2, sharedCount: 0, reasonLabel: "Telemetry" }),
    "Discarded 2 routes (Telemetry)",
  );
});

/* ---------- nextProposal: the cycle of pending proposals (by id) ---------- */

// The list arrives by DESCENDING id (newest proposal first). The cursor is
// the id of the last shown proposal, never an index: when that id is gone
// (confirmed, rejected or revoked meanwhile) the cycle still finds the next
// one below it instead of restarting blind.

const PROPOSALS = [
  { id: 9, node: "in_scope|app.acme.example|/static" },
  { id: 7, node: "in_scope|api.acme.example|/api/v1/me" },
  { id: 5, node: null },
];

test("with nothing shown yet the first proposal comes up", () => {
  assert.deepEqual(nextProposal(null, PROPOSALS), PROPOSALS[0]);
});

test("the cycle moves down the descending list and wraps to the first", () => {
  assert.deepEqual(nextProposal(9, PROPOSALS), PROPOSALS[1]);
  assert.deepEqual(nextProposal(7, PROPOSALS), PROPOSALS[2]);
  // On the last one it goes back to the first.
  assert.deepEqual(nextProposal(5, PROPOSALS), PROPOSALS[0]);
});

test("a confirmed (gone) id still finds the next one below it", () => {
  // 7 was shown and confirmed: it left the list. The next below 7 is 5.
  const afterConfirm = [{ id: 9, node: "n9" }, { id: 5, node: null }];
  assert.deepEqual(nextProposal(7, afterConfirm), afterConfirm[1]);
  // 9 was shown and confirmed: nothing is below it any more — wrap to 5.
  const afterFirstConfirm = [{ id: 7, node: "n7" }, { id: 5, node: null }];
  assert.deepEqual(nextProposal(9, afterFirstConfirm), afterFirstConfirm[0]);
});

test("an id older than everything in the list wraps to the first", () => {
  // A new proposal (higher id) arrived above; the old cursor no longer
  // matches anything: the cycle restarts at the top, not below nothing.
  const grown = [{ id: 11, node: "n11" }, { id: 9, node: "n9" }];
  assert.deepEqual(nextProposal(5, grown), grown[0]);
});

test("a single proposal stays on itself; none means no jump", () => {
  const one = [{ id: 3, node: "n3" }];
  assert.deepEqual(nextProposal(3, one), one[0]);
  assert.deepEqual(nextProposal(null, one), one[0]);
  assert.equal(nextProposal(null, []), null);
  assert.equal(nextProposal(3, []), null);
});

test("the chosen proposal carries its node through, null included", () => {
  // `node` null means the item names no branch in the current view: the
  // page must see null and say so, never invent one.
  assert.deepEqual(nextProposal(9, PROPOSALS), { id: 7, node: "in_scope|api.acme.example|/api/v1/me" });
  const wrapped = nextProposal(5, PROPOSALS);
  assert.equal(wrapped?.node, "in_scope|app.acme.example|/static");
});

/* ---------- discardNoticeText: what the server created ---------- */

test("a proposed answer never reads «Discarded»: it proposes", () => {
  // An agent token gets a `proposed` row back: the routes are NOT gone yet,
  // so the notice must never claim they were discarded.
  assert.equal(
    discardNoticeText({ status: "proposed", endpointCount: 42, sharedCount: 5 }),
    "Discard proposed · 42 routes hide once confirmed",
  );
  assert.equal(
    discardNoticeText({ status: "proposed", endpointCount: 1, sharedCount: 0, reasonLabel: "Static content" }),
    "Discard proposed · 1 route hides once confirmed (Static content)",
  );
  // A proposal never carries the shared-routes clause: nothing hid yet.
  assert.equal(
    discardNoticeText({ status: "proposed", endpointCount: 3, sharedCount: 9 }),
    "Discard proposed · 3 routes hide once confirmed",
  );
});

test("an active (or absent-status) answer keeps the discards wording", () => {
  assert.equal(
    discardNoticeText({ status: "active", endpointCount: 42, sharedCount: 5 }),
    "Discarded 42 routes · 5 still visible because another host also serves them",
  );
  assert.equal(discardNoticeText({ endpointCount: 1, sharedCount: 0 }), "Discarded 1 route");
});

/* ---------- echoKey / consumeEcho: ignoring ONLY this page's echo ---------- */

test("the echo key pairs the item id with its status", () => {
  assert.equal(echoKey(7, "active"), "7|active");
  assert.equal(echoKey(7, "proposed"), "7|proposed");
  // Same id, different status: a DIFFERENT event, never the same echo.
  assert.notEqual(echoKey(7, "active"), echoKey(7, "revoked"));
});

test("a matching event is skipped once, then handled like any other", () => {
  const expected = [echoKey(7, "active")];
  const first = consumeEcho(expected, { id: 7, status: "active" });
  assert.equal(first.skip, true);
  assert.deepEqual(first.remaining, []);
  // The same event arriving again is NOT an echo any more: handle it.
  const second = consumeEcho(first.remaining, { id: 7, status: "active" });
  assert.equal(second.skip, false);
});

test("events that do not match stay untouched", () => {
  const expected = [echoKey(7, "active"), echoKey(8, "proposed")];
  const other = consumeEcho(expected, { id: 9, status: "active" });
  assert.equal(other.skip, false);
  assert.deepEqual(other.remaining, expected);
  // Right id, wrong status: not this page's echo either.
  const wrongStatus = consumeEcho(expected, { id: 7, status: "rejected" });
  assert.equal(wrongStatus.skip, false);
  assert.deepEqual(wrongStatus.remaining, expected);
  // One of several matches consumed, the rest kept.
  const hit = consumeEcho(expected, { id: 8, status: "proposed" });
  assert.equal(hit.skip, true);
  assert.deepEqual(hit.remaining, [echoKey(7, "active")]);
});

/* ---------- sessionGuardVerdict: refuse unless the session is proven ---- */

const SAME = "demo";

test("the guard allows only a loaded name equal to the active one", () => {
  assert.deepEqual(
    sessionGuardVerdict({ loadedSessionName: SAME, activeSessionName: SAME, listFailed: false }),
    { allow: true, message: null },
  );
});

test("a failed session list refuses: verification is impossible", () => {
  assert.deepEqual(
    sessionGuardVerdict({ loadedSessionName: SAME, activeSessionName: null, listFailed: true }),
    {
      allow: false,
      message: "Could not check which session is active; reload the page before acting.",
    },
  );
});

test("a page that never loaded its session refuses (null, never a word)", () => {
  // The not-loaded signal is `null`; the word «Session» is display-only and
  // must never double as state.
  assert.deepEqual(
    sessionGuardVerdict({ loadedSessionName: null, activeSessionName: SAME, listFailed: false }),
    {
      allow: false,
      message: "This page has not loaded its session yet; reload it before acting.",
    },
  );
});

test("no active session on the server refuses too", () => {
  assert.deepEqual(
    sessionGuardVerdict({ loadedSessionName: SAME, activeSessionName: null, listFailed: false }),
    {
      allow: false,
      message: "The server reports no active session; select one before acting.",
    },
  );
});

test("a moved session refuses with the reload sentence", () => {
  assert.deepEqual(
    sessionGuardVerdict({ loadedSessionName: "demo", activeSessionName: "other", listFailed: false }),
    {
      allow: false,
      message: "This page belongs to another session now; reload it to act on this one.",
    },
  );
});

/* ---------- selectionAfterBranchRemoval: selection follows to the mother ---- */

function treeFixture(): CartographerTreeState {
  let s = emptyTreeState();
  s = applyLevel(
    s,
    ROOT_KEY,
    {
      has_run: true,
      run_id: "run-1",
      category_counts: null,
      kind_counts: null,
      node: null,
      children: [node("category", "g1", { endpoint_count: 10 })],
      total_children: 1,
      endpoints: [],
      total_endpoints: 0,
      connections: { source_assets: [], entities: [], shared_id_keys: [], totals: { source_assets: 0, entities: 0, shared_id_keys: 0 } },
      discarded_count: 0,
      discarded_new_count: 0,
    },
  );
  s = applyLevel(
    s,
    "g1",
    {
      has_run: true,
      run_id: "run-1",
      category_counts: null,
      kind_counts: null,
      node: node("category", "g1"),
      children: [node("host", "h1", { host: "api.acme.example" })],
      total_children: 1,
      endpoints: [],
      total_endpoints: 0,
      connections: { source_assets: [], entities: [], shared_id_keys: [], totals: { source_assets: 0, entities: 0, shared_id_keys: 0 } },
      discarded_count: 0,
      discarded_new_count: 0,
    },
  );
  s = applyLevel(
    s,
    "h1",
    {
      has_run: true,
      run_id: "run-1",
      category_counts: null,
      kind_counts: null,
      node: node("host", "h1", { host: "api.acme.example" }),
      children: [node("path", "b1"), node("path", "b2")],
      total_children: 2,
      endpoints: [],
      total_endpoints: 0,
      connections: { source_assets: [], entities: [], shared_id_keys: [], totals: { source_assets: 0, entities: 0, shared_id_keys: 0 } },
      discarded_count: 0,
      discarded_new_count: 0,
    },
  );
  s = openNode(s, "h1");
  return s;
}

const TOP = "__session";

test("a removed branch hands the selection and the focus to its mother", () => {
  let s = treeFixture();
  s = selectNode(s, "b1");
  const next = selectionAfterBranchRemoval(s, "b1", TOP);
  assert.equal(next.selectedId, "h1");
  assert.equal(next.focusedId, "h1");
  // The gone branch closes so nothing of it stays painted.
  assert.equal(next.opened.has("b1"), false);
  // An unrelated selection does not move.
  const other = selectionAfterBranchRemoval(selectNode(treeFixture(), "h1"), "b1", TOP);
  assert.equal(other.selectedId, "h1");
});

test("removing an ancestor takes the selection up step by step", () => {
  let s = treeFixture();
  s = openNode(s, "b1");
  s = selectNode(s, "b1");
  // h1 leaves: b1 goes with it, the selection lands on h1's mother (g1).
  const next = selectionAfterBranchRemoval(s, "h1", TOP);
  assert.equal(next.selectedId, "g1");
  assert.equal(next.focusedId, "g1");
  assert.equal(next.opened.has("b1"), false);
  assert.equal(next.opened.has("h1"), false);
});

test("a top-level group removal selects the session card", () => {
  let s = treeFixture();
  s = selectNode(s, "g1");
  const next = selectionAfterBranchRemoval(s, "g1", TOP);
  assert.equal(next.selectedId, TOP);
  assert.equal(next.focusedId, TOP);
});

test("a route-card selection whose owner left falls back too", () => {
  let s = treeFixture();
  s = selectRoute(s, {
    ownerId: "b1",
    cardKey: routeCardKey("api.acme.example", "/api/v1/orders"),
    method: "GET",
  });
  const next = selectionAfterBranchRemoval(s, "b1", TOP);
  assert.equal(next.selectedRoute, null);
  assert.equal(next.selectedId, "h1");
  assert.equal(next.focusedId, "h1");
});

test("the removal never mutates the state it receives", () => {
  let s = treeFixture();
  s = selectNode(s, "b1");
  const before = structuredClone(s);
  selectionAfterBranchRemoval(s, "b1", TOP);
  assert.deepStrictEqual(s, before);
});

/* ---------- discardAnswersHere: which card answers for a discard ---------- */

// The server annotates EVERY covered node and row with the covering discard's
// `{id, ...}` — including rows whose branch was compressed away and nodes far
// below the discard. The buttons belong to ONE card only: the highest in its
// chain carrying that id (a mother never carries an ancestor's discard; a
// route's mother is the opened node listing it). `discards.node` is never
// compared: compression can make that node nonexistent as a card.

const ANN_STATIC = {
  id: 7,
  status: "active",
  reason: "static_content",
  node: "in_scope|app.acme.example|/static",
};
const ANN_OWN = {
  id: 9,
  status: "proposed",
  reason: "telemetry",
  node: "in_scope|app.acme.example|/static/a",
};

test("the branch its own discard covers answers for it; its mothers carry nothing", () => {
  // A discard on /static: the /static card carries the annotation, its host
  // and category mothers never do — covering starts at the branch itself.
  assert.deepEqual(discardAnswersHere(ANN_STATIC, [null, null]), {
    answers: true,
    coveredById: null,
  });
});

test("a discard covering a whole host: the highest card carrying the id answers", () => {
  // Host-wide discard: the host card AND every branch under it carry the
  // same id. A lower card does NOT answer — the higher one carrying it
  // (its mother) does; `coveredById` names who covers it.
  assert.deepEqual(discardAnswersHere(ANN_STATIC, [ANN_STATIC, null]), {
    answers: false,
    coveredById: 7,
  });
});

test("a route under an opened covered branch inherits: its mother carries the id", () => {
  // /static is opened and covered: the route rows under it carry the SAME
  // annotation id and the opened node listing them (/static) carries it too.
  // The route stays silent; the branch card above it answers.
  assert.deepEqual(discardAnswersHere(ANN_STATIC, [ANN_STATIC, null, null]), {
    answers: false,
    coveredById: 7,
  });
});

test("a nested discard with its OWN id answers for itself, even under a covered ancestor", () => {
  // /static/a got its own proposal (a different id) while /static is
  // covered: it answers for ITS discard and never inherits the outer one.
  assert.deepEqual(discardAnswersHere(ANN_OWN, [ANN_STATIC, null]), {
    answers: true,
    coveredById: null,
  });
});

test("no annotation means there is nothing to answer for", () => {
  assert.deepEqual(discardAnswersHere(null, []), { answers: false, coveredById: null });
  assert.deepEqual(discardAnswersHere(null, [ANN_STATIC]), { answers: false, coveredById: null });
});

/* ---------- sumRootChildRoutes: what the session card counts ---------- */

test("the session's visible routes sum the root children's endpoint_count", () => {
  // `category_counts` INCLUDES discarded routes (it said 8 where the tree
  // drew 5 in scope with 3 discarded). The card must count what the tree
  // draws: the sum of its children's own counts, never a category tally.
  assert.equal(sumRootChildRoutes([{ endpoint_count: 5 }, { endpoint_count: 0 }, { endpoint_count: 2 }]), 7);
  assert.equal(sumRootChildRoutes([]), 0);
  assert.equal(sumRootChildRoutes([{ endpoint_count: 1234 }]), 1234);
});

/* ---------- focusAfterAction: where the focus lands after an action ----- */

// The pressed button may leave the document while the action runs and the
// repaint lands. A LOST focus (BODY/null) always falls back to the tree; a
// CARD action whose focus still sits on the pressed button also moves to the
// tree (that button may vanish with the repaint); anything else keeps the
// focus the person chose since — it is never taken away.

test("a lost focus falls back to the tree from any of the three places", () => {
  assert.equal(focusAfterAction({ place: "card", focusLost: true, focusOnOrigin: false }), "tree");
  assert.equal(focusAfterAction({ place: "panel", focusLost: true, focusOnOrigin: false }), "tree");
  assert.equal(focusAfterAction({ place: "notice", focusLost: true, focusOnOrigin: false }), "tree");
});

test("a card action whose focus is still on the pressed button moves to the tree", () => {
  // Measured defect: the pressed button went through `disabled`/repaint and
  // the focus ended on BODY. The verdict sends it to the tree BEFORE that
  // can happen — and a card press that still holds the button is exactly
  // that case.
  assert.equal(focusAfterAction({ place: "card", focusLost: false, focusOnOrigin: true }), "tree");
});

test("focus the person moved elsewhere is kept, in all three places", () => {
  assert.equal(focusAfterAction({ place: "card", focusLost: false, focusOnOrigin: false }), "keep");
  assert.equal(focusAfterAction({ place: "panel", focusLost: false, focusOnOrigin: false }), "keep");
  assert.equal(focusAfterAction({ place: "notice", focusLost: false, focusOnOrigin: false }), "keep");
});

test("panel and notice actions never steal the focus back to the tree", () => {
  // Even with the focus still on the pressed button: those buttons stay in
  // the layout (the panel's and the bar's), so keeping the focus is safe.
  assert.equal(focusAfterAction({ place: "panel", focusLost: false, focusOnOrigin: true }), "keep");
  assert.equal(focusAfterAction({ place: "notice", focusLost: false, focusOnOrigin: true }), "keep");
});

/* ---------- cardCarryingDiscard: finding a covered card or row ---------- */

// Compression can fold the node a discard names away (a proposal over /a
// whose only card is /a/b/c): the server annotates every COVERED card and
// row with the discard's id, so a jump searching for the gone node finds
// the covering card or the covered row instead of giving up. ANN_STATIC is
// the /static annotation above (id 7): reused here as "the carried id".

function openLevel(children: CartographerTreeNode[], endpoints: CartographerTreeEndpoint[]) {
  return { children, endpoints };
}

test("a compressed branch: the CHILD carrying the discard stands in for it", () => {
  const folded = node("path", "in_scope|app.acme.example|/static/a", { discard: ANN_STATIC });
  const result = cardCarryingDiscard(openLevel([node("path", "other"), folded], []), 7);
  assert.deepEqual(result, { kind: "branch", id: "in_scope|app.acme.example|/static/a" });
});

test("a child carrying the discard wins over a row carrying it", () => {
  const kid = node("path", "b-carries", { discard: ANN_STATIC });
  const coveredRow = row({ path_template: "/static/route", discard: ANN_STATIC });
  const result = cardCarryingDiscard(openLevel([kid], [coveredRow]), 7);
  assert.deepEqual(result, { kind: "branch", id: "b-carries" });
});

test("with no child carrying it, the covered ROW does", () => {
  const plain = row();
  const covered = row({ host: "app.acme.example", path_template: "/shared/route", discard: ANN_STATIC });
  const result = cardCarryingDiscard(openLevel([node("path", "b1")], [plain, covered]), 7);
  assert.deepEqual(result, { kind: "route", row: covered });
});

test("an id nobody carries is null", () => {
  const kid = node("path", "b1", { discard: ANN_STATIC });
  const covered = row({ discard: ANN_STATIC });
  assert.equal(cardCarryingDiscard(openLevel([kid], [covered]), 8), null);
});

test("no annotations at all is null", () => {
  assert.equal(cardCarryingDiscard(openLevel([node("path", "b1")], [row()]), 7), null);
  assert.equal(cardCarryingDiscard(openLevel([], []), 7), null);
});
