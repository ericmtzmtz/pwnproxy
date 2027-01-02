/**
 * Actions the orchestrator refused during a turn, read out of the run's
 * `hunt.event` stream. Pure: no DOM, no network, every returned string is
 * interpolated by the component as JSX text.
 *
 * The server publishes one `progress` event per refusal, with `role`
 * "orchestrator" and a payload whose `detail` reads
 * `orchestrator_rejected: <action>: <reason>`. A sibling detail with the
 * prefix `orchestrator_ignored_field: ` is informational only and is never
 * shown here.
 */

/** Prefix of the detail of a refused action (`orchestrator_rejected: …`). */
const REJECTED_PREFIX = "orchestrator_rejected: ";

/** One refused action, tied to the turn that asked for it. */
export interface TurnRejection {
  /** Id of the event it came from; also the React key. */
  id: number;
  /** Turn the server attributed it to (always a whole number). */
  turnId: number;
  /** Action as the server names it (`create_task`), never empty. */
  action: string;
  /** Why it was refused, as the server wrote it (may hold colons, even none). */
  reason: string;
}

/** The fields `parseRejection` reads; anything else on the row is ignored. */
export interface RejectionEventInput {
  id?: unknown;
  run_id?: unknown;
  role?: unknown;
  event_type?: unknown;
  payload?: unknown;
}

function isWholeNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value);
}

/**
 * The refusal a hunt event carries, or `null` when the event is not one.
 *
 * - another run, another role or another event type: `null`;
 * - a detail without the refusal prefix (`orchestrator_ignored_field: …`
 *   included): `null`;
 * - a `turn_id` that is absent, `null` or not a whole number: `null` — an old
 *   event is never guessed onto a turn.
 *
 * The split happens on the FIRST ": " after the action: the action never
 * holds one, the reason may hold several and is kept as written. A refusal
 * with no reason left to split is all reason, never an empty string.
 */
export function parseRejection(
  event: RejectionEventInput | null | undefined,
  runId: string,
): TurnRejection | null {
  if (!event || typeof event !== "object") return null;
  if (typeof event.id !== "number" || !Number.isFinite(event.id)) return null;
  if (typeof event.run_id !== "string" || event.run_id !== runId) return null;
  if (event.role !== "orchestrator") return null;
  if (event.event_type !== "progress") return null;
  const payload = event.payload;
  if (!payload || typeof payload !== "object") return null;
  const detail = (payload as Record<string, unknown>).detail;
  if (typeof detail !== "string" || !detail.startsWith(REJECTED_PREFIX)) return null;
  const turnId = (payload as Record<string, unknown>).turn_id;
  if (!isWholeNumber(turnId)) return null;
  const body = detail.slice(REJECTED_PREFIX.length);
  const at = body.indexOf(": ");
  // No separator at all: the whole text is the reason (there is no action to
  // tell apart), so it is never read as an action with an empty reason.
  const action = at === -1 ? "" : body.slice(0, at).trim().toLowerCase();
  const reason = (at === -1 ? body : body.slice(at + 2)).trim();
  return {
    id: event.id,
    turnId,
    action: action === "" ? "unknown" : action,
    reason: reason === "" ? "No reason given" : reason,
  };
}

/**
 * Refusals already parsed, grouped by turn, ascending by event id, each id
 * kept once, in the order `parseRejection` produced them.
 */
export function groupByTurn(
  rejections: ReadonlyArray<TurnRejection> | null | undefined,
): Map<number, TurnRejection[]> {
  const grouped = new Map<number, TurnRejection[]>();
  if (!Array.isArray(rejections)) return grouped;
  const seen = new Set<number>();
  for (const rejection of rejections) {
    if (seen.has(rejection.id)) continue;
    seen.add(rejection.id);
    const bucket = grouped.get(rejection.turnId);
    if (bucket === undefined) grouped.set(rejection.turnId, [rejection]);
    else bucket.push(rejection);
  }
  for (const bucket of grouped.values()) bucket.sort((a, b) => a.id - b.id);
  return grouped;
}

/**
 * Add `next` to `prev`, dropping a repeated id and keeping the result
 * ascending by event id. Returns `prev` itself (same reference) when nothing
 * was new, so a re-read or a notice that repeats what is on screen changes no
 * state and causes no render.
 */
export function mergeRejections(
  prev: ReadonlyArray<TurnRejection>,
  next: ReadonlyArray<TurnRejection>,
): TurnRejection[] {
  const seen = new Set<number>();
  for (const item of prev) seen.add(item.id);
  const added = next.filter((item) => !seen.has(item.id));
  if (added.length === 0) return prev as TurnRejection[];
  const merged = [...prev, ...added];
  merged.sort((a, b) => a.id - b.id);
  return merged;
}

/**
 * Action name in words: `create_task` -> «Create task», `unknown` ->
 * «Unknown action». A name that is already in words (no separator) is not
 * machine-guessed: it keeps its first letter capitalized and the rest as is.
 */
export function rejectionActionLabel(action: string | null | undefined): string {
  const raw = (action ?? "").trim();
  if (raw === "" || raw === "unknown") return "Unknown action";
  if (!/[_-]/.test(raw)) return raw.charAt(0).toUpperCase() + raw.slice(1);
  const words = raw.replace(/[_-]+/g, " ").replace(/\s+/g, " ").trim().split(" ");
  const head = words[0].charAt(0).toUpperCase() + words[0].slice(1).toLowerCase();
  return [head, ...words.slice(1).map((word) => word.toLowerCase())].join(" ");
}

/** Summary of the closed disclosure: «1 action rejected» / «3 actions rejected». */
export function rejectionSummary(count: number): string {
  if (!Number.isFinite(count) || count <= 1) return `${count} action rejected`;
  return `${count} actions rejected`;
}
