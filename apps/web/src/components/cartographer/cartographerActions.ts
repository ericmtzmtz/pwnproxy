/**
 * One-click actions for cartographer rows: Send to Repeater / Send to Scanner.
 *
 * Ghost-field rows replay the REAL captured write when a sample flow exists
 * (real method/url/headers/body — with its session cookies and Authorization):
 * the captured JSON body is cloned and the ghost field injected into it. The
 * `sample_*_flow_id` values are used in memory only and never rendered.
 */
import { createTab } from "@/api/repeater/calls";
import { getFlow } from "@/api/traffic/calls";
import { buildScanTargetQuery } from "@/utils/scanTarget";
import type { EndpointEntry, GhostFieldEntry } from "@/api/cartographer/types";

const NO_BODY_METHODS = new Set(["GET", "HEAD"]);

export function sampleValueForType(type: string): unknown {
  switch (type) {
    case "boolean":
      return true;
    case "number":
      return 1;
    case "array":
      return [];
    case "object":
      return {};
    case "null":
      return null;
    default:
      // "string" and "unknown" (and any future value): a neutral test string.
      return "test";
  }
}

interface BuiltRequest {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: string | null;
  tabName: string;
}

function toast(severity: "success" | "error" | "info", message: string, navTo?: string): void {
  window.dispatchEvent(
    new CustomEvent("pwnproxy-toast", {
      detail: {
        title: severity === "success" ? "Done" : severity === "error" ? "Error" : "Notice",
        message,
        severity,
        ...(navTo ? { navTo } : {}),
      },
    }),
  );
}

function actionErrorMessage(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback;
}

function buildRawRequest(req: BuiltRequest): string {
  const urlObj = new URL(req.url);
  // Absolute-form target: keeps the scheme so the Repeater does not fall back to http.
  const lines: string[] = [`${req.method} ${req.url} HTTP/1.1`, `Host: ${urlObj.host}`];
  for (const [key, value] of Object.entries(req.headers)) {
    if (key.toLowerCase() !== "host") lines.push(`${key}: ${value}`);
  }
  lines.push("");
  if (req.body) lines.push(req.body);
  return lines.join("\n");
}

function tabNameFor(method: string, url: string): string {
  try {
    return `${method} ${new URL(url).pathname.slice(0, 30)}`;
  } catch {
    return `${method} ${url.slice(0, 30)}`;
  }
}

async function openRepeaterTab(req: BuiltRequest, successMessage: string): Promise<void> {
  try {
    const tab = await createTab({ name: req.tabName, raw_request: buildRawRequest(req) });
    new BroadcastChannel("pwnproxy-repeater").postMessage({ type: "new-tab", focusId: tab.id });
    toast("success", `Opened "${req.tabName}" — ${successMessage}`, "/repeater");
  } catch (err) {
    toast("error", actionErrorMessage(err, "Failed to send to Repeater"));
  }
}

/**
 * Host for a (possibly relative) endpoint: falls back to the source asset's
 * host when the entry itself carries none (relative `/api/...` calls).
 */
export function effectiveHost(host: string, sourceAsset: string): string {
  if (host) return host;
  try {
    const url = new URL(sourceAsset);
    if (url.protocol === "http:" || url.protocol === "https:") return url.host;
  } catch {
    // Not a URL: no host to derive.
  }
  return "";
}

/** https://host + path (leading slash enforced), sample query when keys exist. */
function endpointUrl(entry: EndpointEntry): string {
  let path = entry.path_template || "/";
  if (!path.startsWith("/")) path = `/${path}`;
  let url = `https://${effectiveHost(entry.host, entry.source_asset)}${path}`;
  if (entry.query_keys.length > 0 && !path.includes("?")) url += "?key=test";
  return url;
}

export function buildEndpointRequest(entry: EndpointEntry): BuiltRequest {
  // "UNKNOWN" (or missing) method: infer from the observed body keys.
  const method =
    !entry.method || entry.method.toUpperCase() === "UNKNOWN"
      ? entry.body_keys.length > 0
        ? "POST"
        : "GET"
      : entry.method.toUpperCase();
  const url = endpointUrl(entry);
  const headers: Record<string, string> = {};
  let body: string | null = null;
  if (!NO_BODY_METHODS.has(method) && entry.body_keys.length > 0) {
    const payload: Record<string, unknown> = {};
    for (const key of entry.body_keys) payload[key] = "test";
    if (entry.operation_key && url.toLowerCase().includes("graphql")) {
      payload.operationName = entry.operation_key;
    }
    body = JSON.stringify(payload, null, 2);
    headers["Content-Type"] = "application/json";
  }
  return { method, url, headers, body, tabName: tabNameFor(method, url) };
}

export async function sendEndpointToRepeater(entry: EndpointEntry): Promise<void> {
  await openRepeaterTab(buildEndpointRequest(entry), "endpoint sent to Repeater");
}

export function sendEndpointToScanner(entry: EndpointEntry): void {
  const req = buildEndpointRequest(entry);
  window.location.href = buildScanTargetQuery({
    method: req.method,
    url: req.url,
    headers: req.headers,
    body: req.body,
  });
}

function normalizedUrl(host: string, pathTemplate: string): string {
  const path = pathTemplate && pathTemplate.startsWith("/") ? pathTemplate : `/${pathTemplate || ""}`;
  const base = /^https?:\/\//i.test(host) ? host : `https://${host}`;
  return `${base}${path}`;
}

function hasHeader(headers: Record<string, string>, name: string): boolean {
  const lower = name.toLowerCase();
  return Object.keys(headers).some((key) => key.toLowerCase() === lower);
}

interface CapturedFlow {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: string | null;
}

/** The real captured request for a sample flow id; null when missing/failed. */
async function fetchCapturedFlow(flowId: number | null): Promise<CapturedFlow | null> {
  if (flowId === null || flowId === undefined) return null;
  try {
    const flow = await getFlow(flowId);
    return {
      method: flow.method,
      url: flow.url,
      headers: flow.request_headers || {},
      body: flow.request_body,
    };
  } catch {
    return null;
  }
}

/**
 * Real captured write when possible (field injected into its JSON body, real
 * cookies/Authorization); synthesized POST otherwise. Never surfaces the flow
 * id — only the request itself.
 */
export async function buildGhostWriteRequest(entry: GhostFieldEntry): Promise<BuiltRequest> {
  const captured = await fetchCapturedFlow(entry.sample_write_flow_id);
  if (captured) {
    const headers = { ...captured.headers };
    let body = captured.body;
    try {
      const parsed: unknown = JSON.parse(body ?? "");
      if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
        body = JSON.stringify(
          { ...(parsed as Record<string, unknown>), [entry.field_key]: sampleValueForType(entry.inferred_value_type) },
          null,
          2,
        );
        if (!hasHeader(headers, "content-type")) headers["Content-Type"] = "application/json";
      }
    } catch {
      // Not a JSON object body: replay the captured request untouched.
    }
    return {
      method: captured.method,
      url: captured.url,
      headers,
      body,
      tabName: tabNameFor(captured.method, captured.url),
    };
  }
  const method = (entry.write_method || "POST").toUpperCase();
  const url = normalizedUrl(entry.write_host, entry.write_path_template);
  return {
    method,
    url,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ [entry.field_key]: sampleValueForType(entry.inferred_value_type) }, null, 2),
    tabName: tabNameFor(method, url),
  };
}

export async function sendGhostWriteToRepeater(entry: GhostFieldEntry): Promise<void> {
  const req = await buildGhostWriteRequest(entry);
  await openRepeaterTab(req, "ghost-field write sent to Repeater");
}

export async function sendGhostWriteToScanner(entry: GhostFieldEntry): Promise<void> {
  const req = await buildGhostWriteRequest(entry);
  window.location.href = buildScanTargetQuery({
    method: req.method,
    url: req.url,
    headers: req.headers,
    body: req.body,
  });
}

/** Secondary "Read in Repeater": verify the Write -> Read pair in a 2nd tab. */
export async function sendGhostReadToRepeater(entry: GhostFieldEntry): Promise<void> {
  const captured = await fetchCapturedFlow(entry.sample_read_flow_id);
  let req: BuiltRequest | null = null;
  if (captured) {
    req = { ...captured, tabName: tabNameFor(captured.method, captured.url) };
  } else if (entry.read_host && entry.read_path_template) {
    const url = normalizedUrl(entry.read_host, entry.read_path_template);
    req = { method: "GET", url, headers: {}, body: null, tabName: tabNameFor("GET", url) };
  }
  if (!req) {
    toast("error", "No paired read endpoint recorded for this field");
    return;
  }
  await openRepeaterTab(req, "paired read sent to Repeater");
}