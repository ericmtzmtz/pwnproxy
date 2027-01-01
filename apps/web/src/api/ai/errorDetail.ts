import { ApiRequestError } from "../requestError.ts";

/**
 * Reading the failed response of `/ai/*` and `/agents/*`.
 *
 * The API answers a failed call with one of three `detail` shapes:
 *
 * - a string (fixed messages, e.g. the `401` body),
 * - a list (`422` from FastAPI: wrong type, unknown field, bad enum),
 * - an object `{reason, field, message}` (`422` from the role/llm rules of
 *   the contract, section 3).
 *
 * A body that matches none of them (an empty body, an HTML error page, a
 * `404` from a server that does not have the route yet) still carries its
 * HTTP status, so the message says `Request failed (HTTP 404)` and the
 * status stays on the thrown error for the caller to tell the cases apart.
 */

/** The `422` object shape: a rule the API rejected, ready to show. */
export interface LlmRejection {
  /** Contract reason (`incomplete_model`, `unsupported_value`, ...). */
  reason: string | null;
  /** Dotted field the answer points at; `null` when it names none. */
  field: string | null;
  /** Message to show next to the field or as-is. */
  message: string;
}

/** Thrown by the role and model routes. `status` is the HTTP status. */
export class LlmRequestError extends ApiRequestError {
  /** The field a `422` names, when the body is the contract's object shape. */
  readonly field: string | null;
  readonly reason: string | null;

  constructor(status: number, message: string, field: string | null = null, reason: string | null = null) {
    super(status, message);
    this.name = "LlmRequestError";
    this.field = field;
    this.reason = reason;
  }
}

function stringOrNull(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

/**
 * Pull `{reason, field, message}` out of a response body, when the body has the
 * contract's object shape. Anything else returns `null` so the other formats
 * (string, FastAPI list, empty body) keep their own reading.
 */
export function parseLlmRejection(body: unknown): LlmRejection | null {
  if (typeof body !== "object" || body === null) return null;
  const detail = (body as Record<string, unknown>)["detail"];
  if (typeof detail !== "object" || detail === null || Array.isArray(detail)) return null;
  const record = detail as Record<string, unknown>;
  const message = stringOrNull(record["message"]);
  const field = stringOrNull(record["field"]);
  const reason = stringOrNull(record["reason"]);
  if (message === null && field === null && reason === null) return null;
  return { reason, field, message: message ?? reason ?? "Invalid value" };
}

/** Text of a failed response body, in any of the three `detail` shapes. */
export function detailText(body: unknown, status: number): string {
  const rejection = parseLlmRejection(body);
  if (rejection) return rejection.message;
  if (typeof body === "object" && body !== null) {
    const detail = (body as Record<string, unknown>)["detail"];
    if (typeof detail === "string" && detail.length > 0) return detail;
    if (Array.isArray(detail)) {
      const messages = detail
        .map((item) => {
          if (typeof item !== "object" || item === null) return "";
          const record = item as Record<string, unknown>;
          if (typeof record["msg"] === "string") return record["msg"];
          const nested = record["detail"];
          if (typeof nested === "object" && nested !== null) {
            const message = (nested as Record<string, unknown>)["message"];
            if (typeof message === "string" && message.length > 0) return message;
          }
          return "";
        })
        .filter(Boolean);
      if (messages.length > 0) return messages.join("; ");
    }
  }
  return `Request failed (${status})`;
}

/** Build the error for a non-ok response; reads the body once. */
export async function llmErrorFromResponse(res: Response): Promise<LlmRequestError> {
  const body: unknown = await res.json().catch(() => null);
  const rejection = parseLlmRejection(body);
  return new LlmRequestError(
    res.status,
    detailText(body, res.status),
    rejection?.field ?? null,
    rejection?.reason ?? null,
  );
}
