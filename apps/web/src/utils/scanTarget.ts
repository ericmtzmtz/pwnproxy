import type { DetectionDepth } from "@/api/scan/types";
import { consumeSeed, stashSeed } from "@/utils/scanTargetSeed";

interface ScanSourceHeaders {
  [key: string]: string;
}

interface ScanRequestSource {
  method: string;
  url: string;
  headers?: ScanSourceHeaders;
  body?: string | null;
}

export interface ScanTargetSource {
  method: string;
  url: string;
  headers?: ScanSourceHeaders;
  body?: string | null;
  /** Optional stored request (finding request_data) that overrides the source. */
  request_data?: ScanRequestSource | null;
  /** Optional scanner name / detection depth carried through the handoff. */
  scanners?: string;
  detection_depth?: DetectionDepth;
}

const NO_BODY_METHODS = new Set(["GET", "HEAD"]);

// Hop-by-hop / browser-noise headers never forwarded (they duplicate dedicated
// fields or are pure noise). Everything else (Authorization, X-*, API keys,
// CSRF tokens, ...) goes to the scanner.
const DROPPED_HEADERS = new Set([
  "host", "content-length", "content-type", "cookie", "connection",
  "accept-encoding", "accept-language", "transfer-encoding", "keep-alive",
  "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
  "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-user",
  "priority", "upgrade-insecure-requests", "pragma", "cache-control",
]);

function headerValue(headers: ScanSourceHeaders | undefined, name: string): string {
  if (!headers) return "";
  const lower = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === lower) return value || "";
  }
  return "";
}

/** Application/auth headers worth forwarding, minus the hop-by-hop noise above. */
function forwardedHeaders(src: ScanRequestSource): Record<string, string> {
  const result: Record<string, string> = {};
  if (!src.headers) return result;
  for (const [key, value] of Object.entries(src.headers)) {
    if (DROPPED_HEADERS.has(key.toLowerCase())) continue;
    if (!value) continue;
    result[key] = value;
  }
  return result;
}

/** Normalized handoff payload stashed for the /scanners page to pick up. */
interface ScanSeedPayload {
  url: string;
  method: string;
  content_type: string;
  cookies: string;
  headers: Record<string, string>;
  body: string;
  scanners: string;
  detection_depth: DetectionDepth | "";
}

function normalizeSeed(source: ScanTargetSource): ScanSeedPayload {
  const src = source.request_data ?? source;
  const method = (src.method || "GET").toUpperCase();
  return {
    url: src.url || "",
    method,
    content_type: headerValue(src.headers, "content-type"),
    cookies: headerValue(src.headers, "cookie"),
    headers: forwardedHeaders(src),
    body: !NO_BODY_METHODS.has(method) && src.body ? src.body : "",
    scanners: source.scanners ?? "",
    detection_depth: source.detection_depth ?? "",
  };
}

// --- Reading the handoff on /scanners ---------------------------------------

const SCAN_HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "OPTIONS", "DELETE", "HEAD"];
const SCAN_DETECTION_DEPTHS: DetectionDepth[] = ["fast", "standard", "deep", "hunt"];

export interface ReadScanTargetResult {
  url: string;
  method: string;
  body: string;
  content_type: string;
  cookies: string;
  /** `Name: value` lines, ready for the headers textarea. */
  headersText: string;
  scanners: string;
  detection_depth: DetectionDepth;
  /** True when a `?seed=` payload was found (and retired) on this read. */
  seedConsumed: boolean;
}

function headersRecordToText(headers: Record<string, string>): string {
  return Object.entries(headers)
    .filter(([, value]) => Boolean(value))
    .map(([name, value]) => `${name}: ${value}`)
    .join("\n");
}

/** Render a legacy `headers` JSON query param as `Name: value` lines.
 *  Tolerant: invalid JSON yields "". */
function headersParamToText(raw: string | null): string {
  if (!raw) return "";
  try {
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return "";
    const lines: string[] = [];
    for (const [key, value] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
        lines.push(`${key}: ${String(value)}`);
      }
    }
    return lines.join("\n");
  } catch {
    return "";
  }
}

function emptyResult(): ReadScanTargetResult {
  return {
    url: "", method: "GET", body: "", content_type: "", cookies: "",
    headersText: "", scanners: "", detection_depth: "fast", seedConsumed: false,
  };
}

function readDetectionDepth(raw: string | null, fallback: DetectionDepth | ""): DetectionDepth {
  if (raw !== null && SCAN_DETECTION_DEPTHS.includes(raw as DetectionDepth)) {
    return raw as DetectionDepth;
  }
  if (fallback && SCAN_DETECTION_DEPTHS.includes(fallback)) return fallback;
  return "fast";
}

/**
 * Unified reader for the /scanners New Scan form. Supports both handoff
 * formats: `?seed=<id>` (full payload via utils/scanTargetSeed, so cookies /
 * headers / body never leak through the URL) and the legacy
 * `?url=&method=&content_type=&cookies=&headers=&body=` inline params (manual
 * links and tests). Query `scanners` / `detection_depth` win over the stashed
 * payload values.
 */
export function readScanTargetFromLocation(search: string): ReadScanTargetResult {
  if (typeof window === "undefined" || !search) return emptyResult();
  const p = new URLSearchParams(search);
  const seedId = p.get("seed");
  const result = emptyResult();

  if (seedId) {
    const payload = consumeSeed<ScanSeedPayload>(seedId);
    if (payload) {
      result.seedConsumed = true;
      result.url = payload.url;
      result.method = SCAN_HTTP_METHODS.includes(payload.method) ? payload.method : "GET";
      result.content_type = payload.content_type;
      result.cookies = payload.cookies;
      result.headersText = headersRecordToText(payload.headers);
      result.body = payload.body;
      result.scanners = payload.scanners;
      result.detection_depth = readDetectionDepth(null, payload.detection_depth);
    }
  } else {
    const method = (p.get("method") ?? "GET").toUpperCase();
    result.url = p.get("url") ?? "";
    result.method = SCAN_HTTP_METHODS.includes(method) ? method : "GET";
    result.body = p.get("body") ?? "";
    result.content_type = p.get("content_type") ?? "";
    result.cookies = p.get("cookies") ?? "";
    result.headersText = headersParamToText(p.get("headers"));
    // Not validated against a name list: the catalog decides what exists (it
    // arrives after mount) and the server rejects an unknown name with a clear error.
    result.scanners = p.get("scanners") ?? "";
    result.detection_depth = readDetectionDepth(p.get("detection_depth"), "");
  }

  // Query params always override the stashed values (whichever the caller
  // passed explicitly wins).
  const qsScanners = p.get("scanners");
  if (qsScanners !== null) result.scanners = qsScanners;
  const qsDepth = p.get("detection_depth");
  if (qsDepth !== null) result.detection_depth = readDetectionDepth(qsDepth, "");
  return result;
}

/** Read the current location and strip a consumed `?seed=` from the address
 *  bar (one-shot handoff; refresh shows a clean form). SSR-safe. */
export function readScanTargetFromCurrentLocation(): ReadScanTargetResult {
  const search = typeof window !== "undefined" ? window.location.search : "";
  const result = readScanTargetFromLocation(search);
  if (result.seedConsumed && typeof window !== "undefined" && typeof window.history !== "undefined") {
    try {
      const p = new URLSearchParams(search);
      p.delete("seed");
      const qs = p.toString();
      const clean = `${window.location.pathname}${qs ? `?${qs}` : ""}${window.location.hash}`;
      // Keep the ClientRouter's history state (index, sequence, scroll) so
      // back/forward still sees this entry as the router's own.
      window.history.replaceState(window.history.state, "", clean);
    } catch {
      // Never block rendering over URL cosmetics.
    }
  }
  return result;
}

/** Build a `/scanners?...` URL preloading the New Scan form with a request
 *  target (`request_data` wins when present). The full payload is stashed via
 *  utils/scanTargetSeed and referenced by `?seed=<id>` so large bodies /
 *  cookies cannot trip the dev server's request-header limit (HTTP 431) or
 *  leak secrets into the URL. Without sessionStorage (SSR, tests) it falls
 *  back to the legacy inline query params. */
export function buildScanTargetQuery(source: ScanTargetSource): string {
  const seedId = stashSeed(normalizeSeed(source));
  if (seedId) {
    const params = new URLSearchParams();
    params.set("seed", seedId);
    if (source.scanners) params.set("scanners", source.scanners);
    if (source.detection_depth) params.set("detection_depth", source.detection_depth);
    return `/scanners?${params.toString()}`;
  }
  const src = source.request_data ?? source;
  const method = (src.method || "GET").toUpperCase();
  const params = new URLSearchParams();
  if (src.url) params.set("url", src.url);
  params.set("method", method);
  const content_type = headerValue(src.headers, "content-type");
  if (content_type) params.set("content_type", content_type);
  const cookies = headerValue(src.headers, "cookie");
  if (cookies) params.set("cookies", cookies);
  const headers = forwardedHeaders(src);
  if (Object.keys(headers).length > 0) params.set("headers", JSON.stringify(headers));
  if (!NO_BODY_METHODS.has(method) && src.body) params.set("body", src.body);
  return `/scanners?${params.toString()}`;
}