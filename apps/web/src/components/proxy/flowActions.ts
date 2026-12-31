/**
 * Pure helpers for the per-row actions of the Proxy page: building the raw
 * HTTP request a captured flow came from (Repeater, Intruder), the bash
 * cURL command for clipboard copy, and the Intruder seed handoff.
 *
 * The captured request is hostile content: every value that ends up in a
 * shell command goes through the shared `toCurlCommand` (single quotes,
 * control characters as ANSI-C escapes), and the Intruder seed travels in
 * `sessionStorage` under a random key, never in the URL or a cookie.
 */
import { toCurlCommand } from "../repeater/curlCommand.ts";
import { consumeSeed, stashSeed } from "../../utils/scanTargetSeed.ts";

/** The parts of a captured flow the actions need. */
export interface FlowRequestSource {
  method: string;
  url: string;
  request_headers?: Record<string, string> | null;
  request_body?: string | null;
}

/**
 * Rebuild the raw HTTP/1.1 request a captured flow came from, in the shape
 * the Repeater and the Intruder both parse (`pwnproxy/services/repeater/parser.py`):
 * absolute-form request line so the scheme survives, `Host` first, the rest
 * of the headers in their captured order, a blank line and the body.
 *
 * Throws when the URL cannot be parsed: a flow without a usable URL cannot
 * become a request.
 */
export function buildRawRequest(flow: FlowRequestSource): string {
  const url = new URL(flow.url);
  const lines: string[] = [];
  lines.push(`${flow.method} ${flow.url} HTTP/1.1`);
  lines.push(`Host: ${url.host}`);
  for (const [key, value] of Object.entries(flow.request_headers ?? {})) {
    if (key.toLowerCase() === "host") continue;
    lines.push(`${key}: ${value}`);
  }
  lines.push("");
  const body = flow.request_body ?? "";
  if (body.length > 0) lines.push(body);
  return lines.join("\n");
}

/**
 * The bash cURL command for a flow, or null when the flow cannot be turned
 * into a request. Delegates the quoting to the Repeater's tested command
 * builder so the Proxy page cannot drift from it.
 */
export function flowCurlCommand(flow: FlowRequestSource): string | null {
  let raw: string;
  try {
    raw = buildRawRequest(flow);
  } catch {
    return null;
  }
  return toCurlCommand(raw);
}

/**
 * Hand a raw request to the Intruder page without running anything: the
 * request travels in sessionStorage under a fresh id and the URL only
 * carries that id. Returns the query suffix to navigate with
 * (`seed=<id>`), or null when storage is unavailable (the caller then shows
 * an error instead of putting the request in the URL or the history).
 */
export function stashIntruderSeed(rawRequest: string): string | null {
  const id = stashSeed({ rawRequest });
  return id === null ? null : `seed=${encodeURIComponent(id)}`;
}

/**
 * Read the Intruder seed named by a URL query string, consuming it once.
 * Returns the raw request, or null when the seed is unknown, expired or
 * from another handoff shape.
 */
export function readIntruderSeed(seedId: string | null): string | null {
  if (!seedId) return null;
  const seed = consumeSeed<{ rawRequest?: unknown }>(seedId);
  return isinstanceRawRequest(seed) ? seed.rawRequest : null;
}

function isinstanceRawRequest(seed: { rawRequest?: unknown } | null): seed is { rawRequest: string } {
  return seed !== null && typeof seed.rawRequest === "string" && seed.rawRequest.length > 0;
}

/** The tab name for a flow ("POST /api/orders/10"). */
export function flowTabName(flow: FlowRequestSource): string {
  let path = flow.url;
  try {
    path = new URL(flow.url).pathname;
  } catch {
    // A malformed URL keeps the whole string; the name is only a label.
  }
  return `${flow.method} ${path.slice(0, 30)}`.trim();
}

/** The exact host the outscope endpoint adds to the scope: it registers the
 *  host and `*.host`, so the dialog must say so. */
export function outscopeHost(url: string): string | null {
  try {
    return new URL(url).hostname || null;
  } catch {
    return null;
  }
}

/** The outscope confirmation text, named after the server's real effect. */
export function outscopeMessage(url: string): string {
  const host = outscopeHost(url);
  if (host === null) return "This flow's host and its subdomains are added to the out-of-scope rules; future traffic to them is skipped.";
  return `Every flow to ${host} and its subdomains (*.${host}) is added to the out-of-scope rules; future traffic to them is skipped.`;
}
