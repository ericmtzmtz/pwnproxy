import { ApiRequestError } from "../requestError.ts";

/**
 * Reading the failed response of the notification routes (`docs/api.md`,
 * "Notifications (outbound alerts)").
 *
 * A failed call answers one of these `detail` shapes:
 *
 * - `{reason, field, message}` — the contract's field rejection, e.g. `field`
 *   `channels.telegram.bot_token`. The message never repeats the sent value.
 * - a list — FastAPI's own `422` (`{type, loc, msg}`, with `input` already
 *   removed by the server).
 * - a string — fixed messages (`401`, `403`, the `429` text).
 *
 * A body matching none of them still carries its HTTP status, so the message
 * says `Request failed (HTTP <status>)` and the status stays on the error.
 */

/** The `422` object shape: a rule the API rejected, ready to show. */
export interface NotificationRejection {
  /** Contract reason (`invalid_format`, `insecure_url`, ...). */
  reason: string | null;
  /** Full path of the offending field, e.g. `channels.telegram.bot_token`. */
  field: string | null;
  /** Message to show next to the field; never repeats a sent value. */
  message: string;
}

/** Thrown by the notification routes. `status` is the HTTP status. */
export class NotificationRequestError extends ApiRequestError {
  /** The field a `422` names, when the body is the contract's object shape. */
  readonly field: string | null;
  readonly reason: string | null;
  /** Seconds to wait on a `429`, read from `Retry-After`; `null` otherwise. */
  readonly retryAfterSeconds: number | null;

  constructor(
    status: number,
    message: string,
    field: string | null = null,
    reason: string | null = null,
    retryAfterSeconds: number | null = null,
  ) {
    super(status, message);
    this.name = "NotificationRequestError";
    this.field = field;
    this.reason = reason;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

function stringOrNull(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

/**
 * Pull `{reason, field, message}` out of a `422` body, when the body has the
 * contract's object shape. Anything else returns `null` so the other formats
 * (string, FastAPI list, empty body) keep their own reading.
 */
export function parseNotificationRejection(body: unknown): NotificationRejection | null {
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
export function notificationDetailText(body: unknown, status: number): string {
  const rejection = parseNotificationRejection(body);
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
          return "";
        })
        .filter(Boolean);
      if (messages.length > 0) return messages.join("; ");
    }
  }
  return `Request failed (${status})`;
}

/** Seconds from a `Retry-After` header; `null` when absent or unparsable. */
export function parseRetryAfter(value: string | null): number | null {
  if (value === null) return null;
  const trimmed = value.trim();
  if (!/^\d+$/.test(trimmed)) return null;
  const seconds = Number(trimmed);
  return Number.isFinite(seconds) && seconds >= 0 ? seconds : null;
}

/** Build the error for a non-ok response; reads the body once. */
export async function notificationErrorFromResponse(res: Response): Promise<NotificationRequestError> {
  const body: unknown = await res.json().catch(() => null);
  const rejection = parseNotificationRejection(body);
  return new NotificationRequestError(
    res.status,
    notificationDetailText(body, res.status),
    rejection?.field ?? null,
    rejection?.reason ?? null,
    res.status === 429 ? parseRetryAfter(res.headers.get("Retry-After")) : null,
  );
}
