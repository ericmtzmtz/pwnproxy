import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import type {
  CartographerCaptureRequest,
  CartographerCaptureResponse,
  CartographerCaptureSessionResponse,
  CartographerDiscardCreateRequest,
  CartographerDiscardItem,
  CartographerDiscardListResponse,
  CartographerMapResponse,
  CartographerRunRequest,
  CartographerRunResponse,
  CartographerSection,
  CartographerTreeFullLevel,
  CartographerTreeLevel,
  CartographerTreeParams,
} from "./types";

/**
 * Start-refusal wording, same vocabulary as `api/crawler/calls.ts`: the server
 * owns it. `detail` may be a plain string (busy slot, validation), a
 * `TargetBlockedDetail` object (`{reason, message, urls}` — show `message`
 * verbatim) or a FastAPI 422 list of `{loc, msg}` items.
 */
function runErrorMessage(detail: unknown, fallback: string): string {
  if (typeof detail === "string") return detail || fallback;
  if (Array.isArray(detail)) {
    const first = detail[0];
    if (first && typeof first === "object") {
      const item = first as { loc?: unknown; msg?: unknown };
      if (typeof item.msg === "string") {
        const loc = Array.isArray(item.loc)
          ? item.loc.filter((part) => part !== "body").join(".")
          : "";
        return loc ? `${loc}: ${item.msg}` : item.msg;
      }
    }
    return fallback;
  }
  if (detail && typeof detail === "object" && typeof (detail as { message?: unknown }).message === "string") {
    return (detail as { message: string }).message;
  }
  return fallback;
}

export async function startCartographerRun(req: CartographerRunRequest): Promise<CartographerRunResponse> {
  const res = await apiFetch(`${API_BASE}/cartographer/run`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(req),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(runErrorMessage(err.detail, "Failed to start cartographer run"));
  }
  return res.json();
}

export interface CartographerMapParams {
  section?: CartographerSection;
  risk?: string;
  /** The endpoint kind filter (`shadow`, `blocked`, `observed`); empty = off. */
  kind?: string;
  host?: string;
  category?: string;
  includeHidden?: boolean;
  /** Rows covered by an active discard are shown only when this is on. */
  includeDiscarded?: boolean;
  /** Probe-record filter: `true` = tested routes, `false` = not tested yet.
   *  A falsy-check here would swallow `false`, the main filter value. */
  tested?: boolean;
  limit?: number;
  offset?: number;
}

export interface CartographerDiscardsParams {
  status?: string;
  limit?: number;
  offset?: number;
}

export async function getCartographerMap(params?: CartographerMapParams): Promise<CartographerMapResponse> {
  const search = new URLSearchParams();
  search.set("section", params?.section ?? "all");
  // Empty risk/host/category/kind are "no filter", never sent: an empty
  // category or kind would be an invalid value (the server answers 400) and
  // the host would match nothing.
  if (params?.risk && params.risk.trim()) search.set("risk", params.risk.trim());
  if (params?.kind && params.kind.trim()) search.set("kind", params.kind.trim());
  if (params?.host && params.host.trim()) search.set("host", params.host.trim());
  if (params?.category && params.category.trim()) search.set("category", params.category.trim());
  // Hidden categories are excluded by default; the flag is only sent when on.
  if (params?.includeHidden) search.set("include_hidden", "true");
  // Discarded rows are excluded by default too; the flag is only sent when on.
  if (params?.includeDiscarded) search.set("include_discarded", "true");
  // `tested` has three states: undefined never travels, false IS a filter.
  if (params?.tested !== undefined) search.set("tested", String(params.tested));
  if (params?.limit !== undefined) search.set("limit", String(params.limit));
  if (params?.offset !== undefined) search.set("offset", String(params.offset));
  const res = await apiFetch(`${API_BASE}/cartographer/map?${search}`);
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(runErrorMessage(err.detail, `Failed to load cartographer map: ${res.statusText}`));
  }
  return res.json();
}

/**
 * Branch discards of the session. Only what the page reads is used: the
 * four-status `counts` tally, published by the server (the page never counts).
 */
export async function getCartographerDiscards(
  params?: CartographerDiscardsParams,
): Promise<CartographerDiscardListResponse> {
  const search = new URLSearchParams();
  // An empty status is "no filter", never sent: the server answers 400 for it.
  if (params?.status && params.status.trim()) search.set("status", params.status.trim());
  if (params?.limit !== undefined) search.set("limit", String(params.limit));
  if (params?.offset !== undefined) search.set("offset", String(params.offset));
  const query = search.toString();
  const res = await apiFetch(`${API_BASE}/cartographer/discards${query ? `?${query}` : ""}`);
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(runErrorMessage(err.detail, `Failed to load cartographer discards: ${res.statusText}`));
  }
  return res.json();
}

/** A failed tree read. `status` lets the map tell a gone node (404) from a
 *  transient failure without parsing the message. */
export class CartographerTreeError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "CartographerTreeError";
    this.status = status;
  }
}

function treeSearch(params?: CartographerTreeParams): string {
  const search = new URLSearchParams();
  // An empty node id is the root: never sent. Empty risk/kind/host/category
  // are "no filter", never sent (an empty category or kind would be a 400).
  if (params?.node) search.set("node", params.node);
  if (params?.category && params.category.trim()) search.set("category", params.category.trim());
  if (params?.risk && params.risk.trim()) search.set("risk", params.risk.trim());
  if (params?.kind && params.kind.trim()) search.set("kind", params.kind.trim());
  if (params?.host && params.host.trim()) search.set("host", params.host.trim());
  // Hidden categories and discarded rows are excluded by default; the flags
  // are only sent when on.
  if (params?.includeHidden) search.set("include_hidden", "true");
  if (params?.includeDiscarded) search.set("include_discarded", "true");
  // `tested` has three states: undefined never travels, false IS a filter.
  if (params?.tested !== undefined) search.set("tested", String(params.tested));
  if (params?.full) search.set("full", "true");
  if (params?.limit !== undefined) search.set("limit", String(params.limit));
  if (params?.offset !== undefined) search.set("offset", String(params.offset));
  if (params?.runId) search.set("run_id", params.runId);
  return search.toString();
}

async function fetchTreeLevel<T>(params: CartographerTreeParams | undefined, signal?: AbortSignal): Promise<T> {
  const query = treeSearch(params);
  const res = await apiFetch(`${API_BASE}/cartographer/tree${query ? `?${query}` : ""}`, { signal });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new CartographerTreeError(
      runErrorMessage(err.detail, `Failed to load the application tree: ${res.statusText}`),
      res.status,
    );
  }
  return res.json() as Promise<T>;
}

/**
 * One level of the endpoint tree (compact endpoint rows). One call reads one
 * node; the root is read without a node id. Page with `limit`/`offset`.
 */
export function getCartographerTree(
  params?: CartographerTreeParams,
  signal?: AbortSignal,
): Promise<CartographerTreeLevel> {
  return fetchTreeLevel<CartographerTreeLevel>(params, signal);
}

/**
 * One level with complete endpoint rows (`full=true`): parameters,
 * permissions, snippet and notes ride along. The map asks for this only
 * when a route is selected.
 */
export function getCartographerTreeFull(
  params?: CartographerTreeParams,
  signal?: AbortSignal,
): Promise<CartographerTreeFullLevel> {
  return fetchTreeLevel<CartographerTreeFullLevel>({ ...params, full: true }, signal);
}

/* ---------- Branch-discard mutations ---------- */

/** A failed discard mutation. `status` lets the UI tell permission (403),
 *  conflict (409) and validation (422) errors apart; on a 409 the server's
 *  fixed English `message` rides in `message` verbatim (shown as-is, never
 *  translated by the client), plus the conflict `reason` and the item `id`. */
export class CartographerDiscardError extends Error {
  readonly status: number;
  readonly reason: string | null;
  readonly discardId: number | null;

  constructor(message: string, status: number, reason: string | null = null, discardId: number | null = null) {
    super(message);
    this.name = "CartographerDiscardError";
    this.status = status;
    this.reason = reason;
    this.discardId = discardId;
  }
}

async function discardMutation<T>(url: string, init: RequestInit): Promise<T> {
  const res = await apiFetch(url, init);
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    const detail = err.detail;
    let message = runErrorMessage(detail, `Request failed: ${res.statusText}`);
    let reason: string | null = null;
    let discardId: number | null = null;
    if (detail && typeof detail === "object" && !Array.isArray(detail)) {
      const obj = detail as { reason?: unknown; message?: unknown; discard_id?: unknown };
      if (typeof obj.reason === "string") reason = obj.reason;
      if (typeof obj.message === "string") message = obj.message;
      if (typeof obj.discard_id === "number") discardId = obj.discard_id;
    }
    throw new CartographerDiscardError(message, res.status, reason, discardId);
  }
  return res.json() as Promise<T>;
}

const DISCARD_JSON: HeadersInit = { "Content-Type": "application/json" };

/** Discard one branch: `POST /cartographer/discards`. An agent token gets a
 *  `proposed` row back; a full token a live one. 201 with the item. */
export function createCartographerDiscard(body: CartographerDiscardCreateRequest): Promise<CartographerDiscardItem> {
  return discardMutation<CartographerDiscardItem>(`${API_BASE}/cartographer/discards`, {
    method: "POST",
    headers: DISCARD_JSON,
    body: JSON.stringify(body),
  });
}

/** Decide a pending proposal: `POST /cartographer/discards/{id}/decision`.
 *  Full-scope tokens only (403 otherwise). */
export function decideCartographerDiscard(id: number, decision: "confirm" | "reject"): Promise<CartographerDiscardItem> {
  return discardMutation<CartographerDiscardItem>(`${API_BASE}/cartographer/discards/${id}/decision`, {
    method: "POST",
    headers: DISCARD_JSON,
    body: JSON.stringify({ decision }),
  });
}

/** Close a live discard: `POST /cartographer/discards/{id}/revoke`. The row
 *  comes back normal again (never a proposal). */
export function revokeCartographerDiscard(id: number): Promise<CartographerDiscardItem> {
  return discardMutation<CartographerDiscardItem>(`${API_BASE}/cartographer/discards/${id}/revoke`, {
    method: "POST",
  });
}

/** Capture-request error: keeps the HTTP status and the server's message so
 *  the dialog can say "a `full` token is needed" on 401/403, or the exact
 *  reason (scope, invalid header, ...) otherwise. */
export class CartographerCaptureError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "CartographerCaptureError";
    this.status = status;
  }
}

async function captureMutation<T>(url: string, init: RequestInit): Promise<T> {
  const res = await apiFetch(url, init);
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    const message = runErrorMessage(err.detail, `Request failed: ${res.statusText}`);
    throw new CartographerCaptureError(message, res.status);
  }
  return res.json() as Promise<T>;
}

const CAPTURE_JSON: HeadersInit = { "Content-Type": "application/json" };

/** Ask whether the active session has a captured flow of the SAME origin
 *  (scheme, host, port) with `Cookie`/`Authorization`. Names and date only;
 *  the values stay on the server. */
export function getCartographerCaptureSession(url: string): Promise<CartographerCaptureSessionResponse> {
  const params = new URLSearchParams({ url });
  return captureMutation<CartographerCaptureSessionResponse>(
    `${API_BASE}/cartographer/capture-session?${params.toString()}`,
    { method: "GET" },
  );
}

/** Send one request for one persisted route row, store it as a flow and
 *  recompute the row's evidence/kind/risk. `full` token only (403 otherwise). */
export function sendCartographerCapture(
  body: CartographerCaptureRequest,
): Promise<CartographerCaptureResponse> {
  return captureMutation<CartographerCaptureResponse>(`${API_BASE}/cartographer/capture`, {
    method: "POST",
    headers: CAPTURE_JSON,
    body: JSON.stringify(body),
  });
}