/**
 * Behaviour tests for `externalToolsModel.ts`: the pure logic of the
 * "External tools" section in Settings.
 *
 * Expected values come from `docs/api.md` ("External tools") and
 * `pwnproxy/transport/rest/external_tools.py` — never from what the
 * implementation returns. Invented data only (example hosts, fake
 * fingerprints).
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  MODE_LABELS,
  STATUS_LABELS,
  acceptBody,
  acceptOutcome,
  anyStarting,
  canAccept,
  isStarting,
  maxCallsText,
  needsReview,
  orderTools,
  outcomeIsTerminal,
  outcomeNeedsReread,
  pendingReviewCount,
  serverPendingCount,
  serverStatusText,
  webSearchView,
} from "../src/components/settings/externalToolsModel.ts";
import type {
  ExternalServer,
  ExternalTool,
} from "../src/api/externalTools/types.ts";
import { ApiRequestError } from "../src/api/requestError.ts";

function tool(over: Partial<ExternalTool> = {}): ExternalTool {
  return {
    tool: "mcp.files.read",
    description: "Read a file",
    fingerprint: "fp-aaa",
    status: "accepted",
    max_mode: "ask",
    ...over,
  };
}

function server(over: Partial<ExternalServer> = {}): ExternalServer {
  return {
    name: "files",
    available: true,
    reason: null,
    trusted: false,
    tools: [],
    ...over,
  };
}

// ── labels ──────────────────────────────────────────────────────────────────

test("status and mode labels are the contract's wording, not the raw codes", () => {
  assert.deepEqual(STATUS_LABELS, {
    accepted: "Accepted",
    new: "Needs review",
    changed: "Changed since you accepted it",
  });
  assert.deepEqual(MODE_LABELS, {
    ask: "Asks every time",
    allow: "Can run without asking",
  });
});

test("only new and changed need review; accepted does not", () => {
  assert.equal(needsReview(tool({ status: "new" })), true);
  assert.equal(needsReview(tool({ status: "changed" })), true);
  assert.equal(needsReview(tool({ status: "accepted" })), false);
});

// ── ordering and counting ───────────────────────────────────────────────────

test("tools awaiting review come first, each group in the server's own order", () => {
  const tools = [
    tool({ tool: "mcp.files.a", status: "accepted" }),
    tool({ tool: "mcp.files.b", status: "new" }),
    tool({ tool: "mcp.files.c", status: "accepted" }),
    tool({ tool: "mcp.files.d", status: "changed" }),
    tool({ tool: "mcp.files.e", status: "new" }),
  ];
  assert.deepEqual(
    orderTools(tools).map((t) => t.tool),
    ["mcp.files.b", "mcp.files.d", "mcp.files.e", "mcp.files.a", "mcp.files.c"],
  );
});

test("the pending count spans servers and matches the rows awaiting review", () => {
  const servers = [
    server({
      name: "files",
      tools: [tool({ tool: "mcp.files.a", status: "new" }), tool({ tool: "mcp.files.b", status: "accepted" })],
    }),
    server({
      name: "search",
      tools: [
        tool({ tool: "mcp.search.a", status: "changed" }),
        tool({ tool: "mcp.search.b", status: "new" }),
        tool({ tool: "mcp.search.c", status: "accepted" }),
      ],
    }),
  ];
  assert.equal(pendingReviewCount(servers), 3);
  assert.equal(serverPendingCount(servers[0]), 1);
  assert.equal(serverPendingCount(servers[1]), 2);
  assert.equal(serverPendingCount(server({ tools: [] })), 0);
});

test("no servers and none pending reads zero, not an omission", () => {
  assert.equal(pendingReviewCount([]), 0);
});

// ── accept body ─────────────────────────────────────────────────────────────

test("accept body carries exactly {tool, fingerprint} from the row shown", () => {
  const row = tool({ tool: "mcp.files.read", fingerprint: "sha-256-abc" });
  const body = acceptBody(row);
  assert.deepEqual(body, { tool: "mcp.files.read", fingerprint: "sha-256-abc" });
  assert.deepEqual(Object.keys(body).sort(), ["fingerprint", "tool"]);
  // It must never smuggle a different fingerprint than the one shown.
  const other = tool({ tool: "mcp.files.write", fingerprint: "different" });
  assert.notDeepEqual(acceptBody(other), body);
});

// ── server status and `starting` ────────────────────────────────────────────

test("a server reads 'Available' when up, 'Starting' while booting, its reason otherwise", () => {
  assert.equal(serverStatusText(server({ available: true, reason: null })), "Available");
  assert.equal(serverStatusText(server({ available: false, reason: "starting" })), "Starting");
  assert.equal(
    serverStatusText(server({ available: false, reason: "mcp package is not installed" })),
    "mcp package is not installed",
  );
  // Absent reason and unavailable: a plain fallback, never an empty string.
  assert.equal(serverStatusText(server({ available: false, reason: null })), "Not available");
});

test("only a server that is unavailable with reason 'starting' is polling", () => {
  assert.equal(isStarting(server({ available: false, reason: "starting" })), true);
  assert.equal(isStarting(server({ available: true, reason: "starting" })), false);
  assert.equal(isStarting(server({ available: false, reason: "boom" })), false);
  assert.equal(isStarting(server({ available: true, reason: null })), false);
});

test("anyStarting is true only when some server is starting", () => {
  assert.equal(
    anyStarting([
      server({ available: true }),
      server({ available: false, reason: "starting" }),
    ]),
    true,
  );
  assert.equal(anyStarting([server({ available: true }), server({ available: false, reason: "boom" })]), false);
  assert.equal(anyStarting([]), false);
});

// ── web search ──────────────────────────────────────────────────────────────

test("web search reads configured or not, provider and the server's reason verbatim", () => {
  const configured = webSearchView({ configured: true, provider: "searxng", reason: null });
  assert.deepEqual(configured, {
    configured: true,
    provider: "searxng",
    reason: null,
    label: "Configured (searxng)",
  });

  const missing = webSearchView({
    configured: false,
    provider: null,
    reason: "no provider configured",
  });
  assert.deepEqual(missing, {
    configured: false,
    provider: null,
    reason: "no provider configured",
    label: "Not configured",
  });

  // The server's reason is shown as it came, never reworded.
  const down = webSearchView({ configured: false, provider: "brave", reason: "api key is not set" });
  assert.equal(down.reason, "api key is not set");
  assert.equal(down.label, "Not configured");
  assert.equal(down.provider, "brave");
});

// ── max calls per task (read-only) ──────────────────────────────────────────

test("max_calls_per_task shows the number, and absent or null reads 'No data' never 0", () => {
  assert.equal(maxCallsText(10), "10 per task");
  assert.equal(maxCallsText(0), "0 per task");
  assert.equal(maxCallsText(null), "No data");
  assert.equal(maxCallsText(undefined), "No data");
  assert.equal(maxCallsText(Number.NaN), "No data");
  assert.equal(maxCallsText(-1), "No data");
});

// ── token scope ─────────────────────────────────────────────────────────────

test("only a full token can accept; an agent or an unknown scope cannot", () => {
  assert.equal(canAccept("full"), true);
  assert.equal(canAccept("agent"), false);
  assert.equal(canAccept(null), false);
});

// ── the accept answer and its failures ──────────────────────────────────────

test("a 200 carries the accepted tool element", () => {
  const accepted = tool({ status: "accepted" });
  const outcome = acceptOutcome(null, accepted);
  assert.deepEqual(outcome, { kind: "accepted", tool: accepted });
  assert.equal(outcomeNeedsReread(outcome), false);
  assert.equal(outcomeIsTerminal(outcome), false);
});

test("a 409 keeps the server's text and asks for a re-read — never an auto retry", () => {
  const err = new ApiRequestError(
    409,
    "fingerprint is not the current one; read the tool again and review it",
  );
  const outcome = acceptOutcome(err);
  assert.deepEqual(outcome, {
    kind: "conflict",
    message: "fingerprint is not the current one; read the tool again and review it",
  });
  assert.equal(outcomeNeedsReread(outcome), true);
  // Terminal: the section must not repeat the accept by itself.
  assert.equal(outcomeIsTerminal(outcome), true);
});

test("a 404 also reads again with the server's text", () => {
  const outcome = acceptOutcome(new ApiRequestError(404, "external MCP tool not found"));
  assert.deepEqual(outcome, { kind: "missing", message: "external MCP tool not found" });
  assert.equal(outcomeNeedsReread(outcome), true);
  assert.equal(outcomeIsTerminal(outcome), true);
});

test("a 403 is forbidden: no Accept and no re-read", () => {
  const outcome = acceptOutcome(new ApiRequestError(403, "full scope required"));
  assert.deepEqual(outcome, { kind: "forbidden", message: "full scope required" });
  assert.equal(outcomeNeedsReread(outcome), false);
  assert.equal(outcomeIsTerminal(outcome), true);
});

test("any other status is a failure that keeps what is on screen (no re-read)", () => {
  const outcome = acceptOutcome(new ApiRequestError(500, "Request failed (HTTP 500)"));
  assert.deepEqual(outcome, { kind: "failed", message: "Request failed (HTTP 500)" });
  assert.equal(outcomeNeedsReread(outcome), false);
  assert.equal(outcomeIsTerminal(outcome), false);
});

test("a non-HTTP error still yields a message and a failure outcome", () => {
  const outcome = acceptOutcome(new Error("network down"));
  assert.deepEqual(outcome, { kind: "failed", message: "network down" });
  const bare = acceptOutcome(null);
  assert.equal(bare.kind, "failed");
  assert.ok(bare.message.length > 0);
});
