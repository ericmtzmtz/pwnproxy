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
}

const NO_BODY_METHODS = new Set(["GET", "HEAD"]);

// Hop-by-hop / browser-noise headers that must not bloat the /scanners query
// URL or duplicate data already carried by dedicated params (content_type,
// cookies). Everything else (Authorization, Origin, Referer, Accept, X-*,
// API keys, CSRF tokens, ...) is forwarded to the scanner.
const DROPPED_HEADERS = new Set([
  "host",
  "content-length",
  "content-type",
  "cookie",
  "connection",
  "accept-encoding",
  "accept-language",
  "transfer-encoding",
  "keep-alive",
  "sec-ch-ua",
  "sec-ch-ua-mobile",
  "sec-ch-ua-platform",
  "sec-fetch-site",
  "sec-fetch-mode",
  "sec-fetch-dest",
  "sec-fetch-user",
  "priority",
  "upgrade-insecure-requests",
  "pragma",
  "cache-control",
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

/**
 * Build a `/scanners?...` URL preloading the New Scan form with a request
 * target. Uses `request_data` (finding payload-exact request) when present,
 * otherwise falls back to the source request's method/url/headers/body.
 */
export function buildScanTargetQuery(source: ScanTargetSource): string {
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
