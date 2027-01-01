import { API_BASE } from "@/core";
import { apiFetch } from "@/api/client";
import { ApiRequestError } from "../requestError";
import type {
  ExternalTool,
  ExternalToolAcceptBody,
  ExternalToolsResponse,
} from "./types";

/**
 * Routes of the external tools (`docs/api.md`, section "External tools").
 *
 * `GET` takes any token and reads what is in memory only (never starts or
 * queries a server). `POST /accept` needs a `full` token and answers `200`
 * with the accepted `tools` element, `404` when the tool or its server is not
 * available, and `409` when the fingerprint is no longer the current one.
 *
 * Every failure throws {@link ApiRequestError} carrying the HTTP status and
 * the server's own `detail` text when the body has one; a body of another
 * shape still carries the status so the message says `Request failed (HTTP N)`.
 */

const BASE = "/pwnagent/external-tools";

/** Text of a failed response: the server's string `detail`, or the status. */
function detailText(body: unknown, status: number): string {
  if (typeof body === "object" && body !== null) {
    const detail = (body as Record<string, unknown>)["detail"];
    if (typeof detail === "string" && detail.length > 0) return detail;
    if (Array.isArray(detail)) {
      const messages = detail
        .map((item) => {
          if (typeof item !== "object" || item === null) return "";
          const record = item as Record<string, unknown>;
          return typeof record["msg"] === "string" ? record["msg"] : "";
        })
        .filter(Boolean);
      if (messages.length > 0) return messages.join("; ");
    }
  }
  return `Request failed (HTTP ${status})`;
}

async function failureFromResponse(res: Response): Promise<ApiRequestError> {
  const body: unknown = await res.json().catch(() => null);
  return new ApiRequestError(res.status, detailText(body, res.status));
}

/** The external surface as the server holds it in memory. Any token. */
export async function getExternalTools(): Promise<ExternalToolsResponse> {
  const res = await apiFetch(`${API_BASE}${BASE}`);
  if (!res.ok) throw await failureFromResponse(res);
  return res.json() as Promise<ExternalToolsResponse>;
}

/**
 * Accepts one tool's current fingerprint (`full` token only).
 *
 * The body is exactly `{tool, fingerprint}`: the two values of the row the
 * person is looking at. A `409` means the listing moved and must be read again
 * before anything is accepted.
 */
export async function acceptExternalTool(body: ExternalToolAcceptBody): Promise<ExternalTool> {
  const res = await apiFetch(`${API_BASE}${BASE}/accept`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ tool: body.tool, fingerprint: body.fingerprint }),
  });
  if (!res.ok) throw await failureFromResponse(res);
  return res.json() as Promise<ExternalTool>;
}
