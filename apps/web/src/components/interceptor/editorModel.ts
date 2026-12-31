/**
 * Pure model of the Interceptor editor: what the form holds, how header
 * lines are read and written, what counts as a change, and how a poll
 * answer is reconciled with an edit in progress.
 *
 * Kept out of the Preact component so `node --test` can cover the rules the
 * page depends on (a poll must never overwrite text the person is typing,
 * "Forward" vs "Forward edited" is decided by a real comparison, duplicate
 * headers survive as separate lines).
 */
import type { ForwardEditedBody, HeaderPair, InterceptPhase, PendingFlowDetail } from "@/api/interceptor/types";

/** Everything the editor form can change, as the form holds it. */
export interface EditorDraft {
  method: string;
  url: string;
  statusCode: string;
  /** Headers as the textarea shows them: one `Name: value` per line. */
  headers: string;
  body: string;
}

export interface ParsedHeaders {
  pairs: HeaderPair[];
  /** Line number (1-based) and why it could not be read, or null when clean. */
  error: { line: number; message: string } | null;
}

/**
 * Reads the header block: one `Name: value` per line, blank lines ignored.
 * A line without a colon, an empty name or a line that would smuggle CR/LF
 * is an error at that line (the caller refuses to send and says which line).
 * Duplicates and their order are kept: two `Set-Cookie` lines stay two lines.
 */
export function parseHeaders(text: string): ParsedHeaders {
  const pairs: HeaderPair[] = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const line = raw.trim();
    if (line === "") continue;
    const colon = line.indexOf(":");
    if (colon <= 0) {
      return { pairs, error: { line: i + 1, message: "Write each header as Name: value" } };
    }
    const name = line.slice(0, colon).trim();
    const value = line.slice(colon + 1).trim();
    if (name === "" || /\s/.test(name)) {
      return { pairs, error: { line: i + 1, message: `"${name}" is not a valid header name` } };
    }
    if (/[\r\n\0]/.test(raw)) {
      return { pairs, error: { line: i + 1, message: "Header lines cannot contain CR, LF or NUL" } };
    }
    pairs.push([name, value]);
  }
  return { pairs, error: null };
}

/** Header pairs as the textarea shows them: one `Name: value` per line. */
export function formatHeaders(pairs: HeaderPair[]): string {
  return pairs.map(([name, value]) => `${name}: ${value}`).join("\n");
}

/** The draft a fresh detail starts from: the current phase's editable fields. */
export function draftFromDetail(detail: PendingFlowDetail): EditorDraft {
  const headers = detail.phase === "request" ? detail.request_headers : (detail.response_headers ?? []);
  const body = detail.phase === "request" ? detail.request_body : detail.response_body;
  return {
    method: detail.method,
    url: detail.url,
    statusCode: detail.status_code === null ? "" : String(detail.status_code),
    headers: formatHeaders(headers),
    body: body ?? "",
  };
}

/** The original values a draft is compared against (same shape as the draft). */
export function baselineFromDetail(detail: PendingFlowDetail): EditorDraft {
  return draftFromDetail(detail);
}

/**
 * True when the draft differs from the detail it was loaded from in anything
 * the current phase lets the person change. The body only counts when the
 * server said it is editable (an uneditable body has no field to type in).
 */
export function isChanged(draft: EditorDraft, detail: PendingFlowDetail): boolean {
  const base = draftFromDetail(detail);
  if (detail.phase === "request") {
    if (draft.method !== base.method) return true;
    if (draft.url !== base.url) return true;
  } else if (draft.statusCode.trim() !== base.statusCode) {
    return true;
  }
  if (draft.headers !== base.headers) return true;
  if (detail.body_editable && draft.body !== base.body) return true;
  return false;
}

export interface BuildEditResult {
  body: ForwardEditedBody | null;
  /** Why the draft could not be turned into a payload, or null when it could. */
  error: string | null;
}

/**
 * Turns the draft into the request body of `.../forward/{id}/edited`: only
 * the fields that actually changed, so an untouched header block is never
 * rewritten (and a duplicate header line is not collapsed by a no-op edit).
 */
export function buildEditBody(detail: PendingFlowDetail, draft: EditorDraft): BuildEditResult {
  const base = draftFromDetail(detail);
  const body: ForwardEditedBody = { phase: detail.phase };
  if (detail.phase === "request") {
    if (draft.method !== base.method) body.method = draft.method;
    if (draft.url !== base.url) body.url = draft.url;
  } else if (draft.statusCode.trim() !== base.statusCode) {
    const n = Number(draft.statusCode.trim());
    if (!Number.isInteger(n)) return { body: null, error: "Status code must be a whole number" };
    body.status_code = n;
  }
  if (draft.headers !== base.headers) {
    const parsed = parseHeaders(draft.headers);
    if (parsed.error) {
      return { body: null, error: `Header line ${parsed.error.line}: ${parsed.error.message}` };
    }
    if (detail.phase === "request") body.request_headers = parsed.pairs;
    else body.response_headers = parsed.pairs;
  }
  if (detail.body_editable && draft.body !== base.body) {
    if (detail.phase === "request") body.request_body = draft.body;
    else body.response_body = draft.body;
  }
  return { body, error: null };
}

/** What the poll knows about the selected flow and what it is compared with. */
export interface SelectionState {
  selectedId: string | null;
  /** The detail last loaded (or polled while clean) for the selected flow. */
  detail: PendingFlowDetail | null;
  /** True while the person has edits that differ from `detail`. */
  dirty: boolean;
}

export interface PollOutcome {
  selectedId: string | null;
  detail: PendingFlowDetail | null;
  /** True when the person's text must be kept (edit in progress). */
  keepDraft: boolean;
  /** The flow left the queue while its detail was open. */
  gone: boolean;
}

/**
 * Decides what a poll answer (`pending` rows + an optional fresh detail of
 * the selected flow) means for the editor:
 *
 * - nothing selected: pick the first row, never nothing while rows exist;
 * - the selected flow left the queue: `gone` (the caller keeps the text the
 *   person typed and disables sending);
 * - still queued and the person has no edits: take the fresh detail (the
 *   phase may have moved from request to response);
 * - still queued and the person is editing: keep the draft, but the caller
 *   is told the flow is the same one so the selection does not move.
 */
export function reconcilePoll(
  rows: { id: string }[],
  state: SelectionState,
  freshDetail: PendingFlowDetail | null,
): PollOutcome {
  if (state.selectedId !== null && !rows.some((r) => r.id === state.selectedId)) {
    return { selectedId: state.selectedId, detail: state.detail, keepDraft: true, gone: true };
  }
  const id = state.selectedId ?? (rows.length > 0 ? rows[0].id : null);
  if (id === null) {
    return { selectedId: null, detail: null, keepDraft: false, gone: false };
  }
  if (state.dirty) {
    return { selectedId: id, detail: state.detail, keepDraft: true, gone: false };
  }
  return {
    selectedId: id,
    detail: freshDetail ?? (id === state.selectedId ? state.detail : null),
    keepDraft: false,
    gone: false,
  };
}

/** The badge wording for a row: Request or Response, with the status on responses. */
export function phaseLabel(phase: InterceptPhase, statusCode: number | null): string {
  return phase === "request" ? "Request" : statusCode === null ? "Response" : `Response ${statusCode}`;
}

/** Host and path of a URL for the queue row, without throwing on a malformed one. */
export function splitUrl(url: string): { host: string; path: string } {
  try {
    const u = new URL(url);
    return { host: u.host, path: `${u.pathname}${u.search}` };
  } catch {
    return { host: url, path: "" };
  }
}

/** Human size for the uneditable-body notice. */
export function formatBodySize(bytes: number): string {
  if (bytes < 1024) return `${bytes} bytes`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

/**
 * The raw request to hand to Repeater ("Send to Repeater" never forwards):
 * built from the loaded detail with the person's edits applied, so what
 * lands in Repeater is what the editor shows.
 */
export function rawRequestFromDraft(detail: PendingFlowDetail, draft: EditorDraft): string {
  const headers = draft.headers !== formatHeaders(
    detail.phase === "request" ? detail.request_headers : (detail.response_headers ?? []),
  )
    ? (parseHeaders(draft.headers).pairs)
    : (detail.phase === "request" ? detail.request_headers : (detail.response_headers ?? []));
  const method = draft.method || detail.method;
  const url = draft.url || detail.url;
  const lines = [`${method} ${url} HTTP/1.1`];
  for (const [name, value] of headers) lines.push(`${name}: ${value}`);
  lines.push("");
  const body = detail.body_editable ? draft.body : (detail.request_body ?? "");
  if (body.length > 0) lines.push(body);
  return lines.join("\n");
}
