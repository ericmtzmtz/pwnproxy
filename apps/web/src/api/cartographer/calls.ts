import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import type {
  CartographerDiscardListResponse,
  CartographerMapResponse,
  CartographerRunRequest,
  CartographerRunResponse,
  CartographerSection,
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
 * Branch discards of the session (D19). Only what the page reads is used: the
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