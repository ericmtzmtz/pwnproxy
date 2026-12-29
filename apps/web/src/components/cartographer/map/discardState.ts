/**
 * Pure helpers for the discard actions on the map cards. Everything here is
 * decision-making only: which card may be discarded and against which node,
 * which buttons a server permission allows, how the post-action notice reads,
 * how the pending-proposal jump cycles, which bus events are this page's own
 * echo, and when the session guard refuses an action. No DOM, no network.
 */

import type {
  CartographerTreeDiscard,
  CartographerTreeEndpoint,
  CartographerTreeLevel,
  CartographerTreeNode,
} from "@/api/cartographer/types";

/** What a card discards: the opaque node id the server is asked about, and
 *  whether the card names that branch itself (`row`) or would silently take
 *  its WHOLE opened branch with it (`wholeBranch` — the card shows no button
 *  then; only the panel offers it, named). */
export interface DiscardTarget {
  nodeId: string;
  scope: "row" | "wholeBranch";
}

/** The discard target of a structural card (session excluded, categories
 *  never): host and branch cards discard their own node. Any other level
 *  gets no target — the server answers 400 for anything but a branch. */
export function nodeDiscardTarget(
  node: Pick<CartographerTreeNode, "id" | "level"> | null | undefined,
): DiscardTarget | null {
  if (!node) return null;
  if (node.level === "host" || node.level === "path") return { nodeId: node.id, scope: "row" };
  return null;
}

/** The discard target of a route card. Every row carries the opaque id of
 *  the branch that would discard it; rows owned by the opened node carry
 *  `null`. Mixed rows: the first row naming its branch wins (`row`). Rows
 *  ALL owned by the opened node (`wholeBranch`): discarding "this route"
 *  would in fact discard the entire opened branch, daughters included — the
 *  card stays silent and only the panel offers it, named. An empty card
 *  names nothing at all. */
export function routeDiscardTarget(
  entries: ReadonlyArray<{ node: string | null }>,
  ownerId: string,
): DiscardTarget | null {
  for (const entry of entries) {
    if (entry.node !== null && entry.node !== undefined && entry.node !== "") {
      return { nodeId: entry.node, scope: "row" };
    }
  }
  if (entries.length === 0) return null;
  return { nodeId: ownerId, scope: "wholeBranch" };
}

/* ---------- where the keyboard focus lands after an action -------------- */

/** Where a discard action started: on a tree CARD, in the details PANEL or
 *  in the bar notice's Undo button. */
export type DiscardActionPlace = "card" | "panel" | "notice";

/** Where the keyboard focus goes once an action finishes. The pressed button
 *  may have left the document while the repaint landed: a LOST focus
 *  (`BODY`/null) always falls back to the tree, from any of the three
 *  places; a CARD action whose focus still sits on the pressed button also
 *  moves to the tree (that button may vanish with the repaint); anything
 *  else keeps whatever focus the person has since chosen — it is never
 *  taken away. Pure: the caller reads `activeElement` and asks. */
export function focusAfterAction(input: {
  place: DiscardActionPlace;
  /** activeElement is BODY or null. */
  focusLost: boolean;
  /** activeElement is still the element the action was pressed from. */
  focusOnOrigin: boolean;
}): "tree" | "keep" {
  if (input.focusLost) return "tree";
  if (input.place === "card" && input.focusOnOrigin) return "tree";
  return "keep";
}

/* ---------- who answers for a discard: the highest card carrying it ------ */

/** The verdict of ONE card against the cards above it in its chain. The
 *  server annotates every covered node and row with the covering discard's
 *  id; the buttons belong to the HIGHEST card in the chain carrying that id
 *  (a mother never carries an ancestor's discard, and a route's mother is
 *  the opened node listing it). A lower card whose ancestor carries the same
 *  id inherits: it stays silent about the buttons and says whose proposal
 *  covers it. A nested discard with its OWN id answers for itself. The
 *  discard's `node` is never compared: compression can make that node
 *  nonexistent as a card — only the id matters. */
export function discardAnswersHere(
  annotation: CartographerTreeDiscard | null,
  ancestors: ReadonlyArray<CartographerTreeDiscard | null>,
): { answers: boolean; coveredById: number | null } {
  if (annotation === null) return { answers: false, coveredById: null };
  for (const ancestor of ancestors) {
    if (ancestor !== null && ancestor.id === annotation.id) {
      return { answers: false, coveredById: ancestor.id };
    }
  }
  return { answers: true, coveredById: null };
}

/** Which action buttons a discard item shows. ONLY the server's own flags
 *  decide (`can_confirm`, `can_reject`, `can_revoke`); an absent item or a
 *  row lacking the flag fields shows nothing — permissions are never
 *  guessed. */
export interface DiscardButtonFlags {
  confirm: boolean;
  reject: boolean;
  revoke: boolean;
}

export function discardButtons(
  item:
    | {
        can_confirm?: boolean;
        can_reject?: boolean;
        can_revoke?: boolean;
      }
    | null
    | undefined,
): DiscardButtonFlags {
  return {
    confirm: item?.can_confirm === true,
    reject: item?.can_reject === true,
    revoke: item?.can_revoke === true,
  };
}

/** Text of the post-action notice, built from the item the mutation RETURNED
 *  (`status`, `endpoint_count` routes gone, `shared_count` still visible
 *  because another host also serves them); `reasonLabel` is the published
 *  label of the reason, shown in parentheses when there is one and never a
 *  raw key. A `proposed` answer (an agent token's create) never claims the
 *  routes were discarded: they hide once a person confirms. */
export function discardNoticeText(input: {
  status?: string;
  endpointCount: number;
  sharedCount: number;
  reasonLabel?: string | null;
}): string {
  const count = input.endpointCount.toLocaleString("en-US");
  const noun = input.endpointCount === 1 ? "route" : "routes";
  const label = input.reasonLabel ?? "";
  const parenthetical = label !== "" ? ` (${label})` : "";
  if (input.status === "proposed") {
    const verb = input.endpointCount === 1 ? "hides" : "hide";
    return `Discard proposed · ${count} ${noun} ${verb} once confirmed${parenthetical}`;
  }
  let text = `Discarded ${count} ${noun}${parenthetical}`;
  if (input.sharedCount > 0) {
    const shared = input.sharedCount.toLocaleString("en-US");
    const serves = input.sharedCount === 1 ? "it" : "them";
    text += ` · ${shared} still visible because another host also serves ${serves}`;
  }
  return text;
}

/** The next pending proposal when the banner button jumps. The list arrives
 *  by DESCENDING id (newest first) and the cursor is the id of the last
 *  shown proposal — never an index: when that id is gone (confirmed,
 *  rejected or revoked meanwhile) the cycle still finds the next one below
 *  it, wrapping to the top when nothing is below. `-1`/null means "none to
 *  show". The chosen item carries its `node` through, null included. */
export function nextProposal(
  lastShownId: number | null,
  items: ReadonlyArray<{ id: number; node: string | null }>,
): { id: number; node: string | null } | null {
  if (items.length === 0) return null;
  if (lastShownId === null) return items[0];
  const index = items.findIndex((item) => item.id === lastShownId);
  if (index >= 0) return items[(index + 1) % items.length];
  // Gone: continue downward past where it was; wrap when nothing is below.
  for (const item of items) {
    if (item.id < lastShownId) return item;
  }
  return items[0];
}

/* ---------- finding a covered card or row by its discard id -------------- */

/** The part of ONE opened level carrying `discardId`, for a jump whose
 *  requested node compression folded away: a CHILD whose annotation carries
 *  the id first, then a ROW of the level, else null. The server annotates
 *  every covered card and row with the discard's id — compression can make
 *  the requested node nonexistent as a card, so the id is what finds it.
 *  Pure: reads one level, changes nothing. */
export function cardCarryingDiscard(
  level: Pick<CartographerTreeLevel, "children" | "endpoints">,
  discardId: number,
): { kind: "branch"; id: string } | { kind: "route"; row: CartographerTreeEndpoint } | null {
  for (const child of level.children) {
    if (child.discard !== null && child.discard.id === discardId) return { kind: "branch", id: child.id };
  }
  for (const row of level.endpoints) {
    if (row.discard !== null && row.discard.id === discardId) return { kind: "route", row };
  }
  return null;
}

/* ---------- this page's own echo on the events bus ---------- */

/** The identity of one bus event of a discard change: the item id paired
 *  with the status the mutation produced. Never a time window — the same
 *  event arriving twice is only an echo the first time. */
export function echoKey(id: number, status: string): string {
  return `${id}|${status}`;
}

/** Decide one incoming event against the echoes still expected: a match is
 *  skipped ONCE and consumed from the list; everything else is handled like
 *  any other event. Pure: the expected list comes back in the answer. */
export function consumeEcho(
  expected: readonly string[],
  event: { id: number; status: string },
): { skip: boolean; remaining: string[] } {
  const key = echoKey(event.id, event.status);
  const at = expected.indexOf(key);
  if (at >= 0) {
    const remaining = [...expected];
    remaining.splice(at, 1);
    return { skip: true, remaining };
  }
  return { skip: false, remaining: [...expected] };
}

/* ---------- the session guard: refuse unless the session is proven ------ */

/** The session guard of a mutation. It FAILS CLOSED: a failed session list,
 *  a page whose session name never loaded (`null` — never the word
 *  «Session», which is display-only) or a server reporting no active session
 *  all refuse with a plain sentence instead of acting blind. */
export function sessionGuardVerdict(input: {
  /** The session name this page loaded; null = never loaded. */
  loadedSessionName: string | null;
  /** The active session's name right now; null when none / unknown. */
  activeSessionName: string | null;
  /** True when the session list could not be read at all. */
  listFailed: boolean;
}): { allow: boolean; message: string | null } {
  if (input.listFailed) {
    return {
      allow: false,
      message: "Could not check which session is active; reload the page before acting.",
    };
  }
  if (input.loadedSessionName === null) {
    return {
      allow: false,
      message: "This page has not loaded its session yet; reload it before acting.",
    };
  }
  if (input.activeSessionName === null) {
    return {
      allow: false,
      message: "The server reports no active session; select one before acting.",
    };
  }
  if (input.activeSessionName !== input.loadedSessionName) {
    return {
      allow: false,
      message: "This page belongs to another session now; reload it to act on this one.",
    };
  }
  return { allow: true, message: null };
}