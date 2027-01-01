/**
 * Pure logic of the "External tools" section in Settings.
 *
 * Contract: `docs/api.md`, "External tools" (`external` class: `web_search`
 * and `mcp.*`); the server is `pwnproxy/transport/rest/external_tools.py`.
 * The model shapes what is shown and builds the `accept` body — it never
 * decides availability; `available`, `reason`, `status` and `max_mode` come
 * from the server verbatim.
 *
 * A tool's `name` and `description` are third-party data: they are rendered as
 * text nodes only (never HTML, never a link), so nothing here builds markup.
 */

import type {
  ExternalServer,
  ExternalTool,
  ExternalToolAcceptBody,
  ExternalToolMaxMode,
  ExternalToolStatus,
  ExternalToolsResponse,
} from "../../api/externalTools/types.ts";
import { ApiRequestError } from "../../api/requestError.ts";

/** The wording of each tool status, as the contract names it. */
export const STATUS_LABELS: Record<ExternalToolStatus, string> = {
  accepted: "Accepted",
  new: "Needs review",
  changed: "Changed since you accepted it",
};

/** The wording of each max mode. */
export const MODE_LABELS: Record<ExternalToolMaxMode, string> = {
  ask: "Asks every time",
  allow: "Can run without asking",
};

/** Whether a tool still needs a person to review it (`new` or `changed`). */
export function needsReview(tool: ExternalTool): boolean {
  return tool.status === "new" || tool.status === "changed";
}

/**
 * The tools of one server in display order: those needing review first (their
 * count is what the section header and the server header report), accepted
 * ones after, each group in the server's own order.
 */
export function orderTools(tools: ExternalTool[]): ExternalTool[] {
  return [...tools.filter(needsReview), ...tools.filter((t) => !needsReview(t))];
}

/** How many tools in the whole answer still need review. */
export function pendingReviewCount(servers: ExternalServer[]): number {
  return servers.reduce(
    (total, server) => total + server.tools.filter(needsReview).length,
    0,
  );
}

/** How many tools of one server still need review. */
export function serverPendingCount(server: ExternalServer): number {
  return server.tools.filter(needsReview).length;
}

/**
 * The body `POST /accept` must carry: exactly `{tool, fingerprint}` from the
 * row shown — nothing else, so neither a different tool nor a stale one can be
 * accepted by accident.
 */
export function acceptBody(tool: ExternalTool): ExternalToolAcceptBody {
  return { tool: tool.tool, fingerprint: tool.fingerprint };
}

/** What the server says about a server that is unavailable: `starting` or why. */
export function serverStatusText(server: ExternalServer): string {
  if (server.available) return "Available";
  if (server.reason === "starting") return "Starting";
  return server.reason !== null && server.reason.length > 0 ? server.reason : "Not available";
}

/** Whether a server is still booting (the poll re-reads every 5 s while so). */
export function isStarting(server: ExternalServer): boolean {
  return !server.available && server.reason === "starting";
}

/** Whether any server is starting right now. */
export function anyStarting(servers: ExternalServer[]): boolean {
  return servers.some(isStarting);
}

/** The `web_search` line: configured or not, provider and the server's reason. */
export interface WebSearchView {
  configured: boolean;
  provider: string | null;
  reason: string | null;
  label: string;
}

export function webSearchView(web: ExternalToolsResponse["web_search"]): WebSearchView {
  const provider = web.provider !== null && web.provider.length > 0 ? web.provider : null;
  if (web.configured) {
    return {
      configured: true,
      provider,
      reason: web.reason,
      label: provider !== null ? `Configured (${provider})` : "Configured",
    };
  }
  return {
    configured: false,
    provider,
    reason: web.reason,
    label: "Not configured",
  };
}

/** `max_calls_per_task` as shown, read-only; absent = "No data", never 0. */
export function maxCallsText(value: number | null | undefined): string {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) return "No data";
  return `${value} per task`;
}

/**
 * Whether a `full` token is stored. `null` (scope not known yet) keeps the
 * controls hidden rather than showing an Accept that would answer `403`.
 */
export function canAccept(scope: "full" | "agent" | null): boolean {
  return scope === "full";
}

/** The answer of `POST /accept`, as the section acts on it. */
export type AcceptOutcome =
  /** `200`: the accepted tools element; the listing is re-read to stay true. */
  | { kind: "accepted"; tool: ExternalTool }
  /** `409`: the fingerprint moved; text shown, listing re-read, NO auto retry. */
  | { kind: "conflict"; message: string }
  /** `404`: the tool or its server is no longer available; text shown, re-read. */
  | { kind: "missing"; message: string }
  /** `403`: the stored token cannot accept. */
  | { kind: "forbidden"; message: string }
  /** Anything else: text shown, the listing already on screen stays. */
  | { kind: "failed"; message: string };

function errorMessage(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback;
}

/**
 * Classify a failed `POST /accept` from its HTTP status and message. A `409`
 * and a `404` tell the section to read the listing again; the section never
 * repeats the `accept` on its own.
 */
export function acceptOutcome(
  error: unknown,
  accepted?: ExternalTool,
): AcceptOutcome {
  if (accepted !== undefined) return { kind: "accepted", tool: accepted };
  if (error instanceof ApiRequestError) {
    const message = errorMessage(error, `Request failed (HTTP ${error.status})`);
    if (error.status === 409) return { kind: "conflict", message };
    if (error.status === 404) return { kind: "missing", message };
    if (error.status === 403) return { kind: "forbidden", message };
    return { kind: "failed", message };
  }
  return { kind: "failed", message: errorMessage(error, "Failed to accept the tool.") };
}

/**
 * Whether the outcome asks for a fresh read of the listing (`409`/`404`): the
 * screen then shows what the server holds now instead of the stale row.
 */
export function outcomeNeedsReread(outcome: AcceptOutcome): boolean {
  return outcome.kind === "conflict" || outcome.kind === "missing";
}

/** Whether the outcome must NOT be retried by the UI on its own. */
export function outcomeIsTerminal(outcome: AcceptOutcome): boolean {
  return outcome.kind === "conflict" || outcome.kind === "missing" || outcome.kind === "forbidden";
}
