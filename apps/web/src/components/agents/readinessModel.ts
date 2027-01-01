/**
 * Pure logic behind the roles-readiness notice of «New run»: what the server
 * answer means for the dialog. No DOM and no network: the component
 * interpolates every returned string as JSX text.
 *
 * The server decides the status and the consequence sentence; this module
 * only shapes the answer. A status the published contract does not know is
 * shown with the server's own sentence when there is one, never invented.
 */
import { roleLabel } from "./agentsState.ts";
import type { RoleReadiness } from "../../api/pwnagent/readiness/types.ts";

/** One row of the warning block: the role name and the server's sentence. */
export interface ReadinessRow {
  key: string;
  name: string;
  status: string;
  text: string | null;
}

/** What «New run» shows about the roles, once the server answered. */
export type ReadinessNotice =
  /** Every role the server listed is `ok` (or the list is empty): say nothing. */
  | { kind: "none" }
  /** At least one role needs attention: show the block with these rows, in order. */
  | { kind: "notice"; roles: ReadinessRow[] }
  /** The answer did not have the published shape: the dialog says it could not check. */
  | { kind: "invalid" };

/**
 * Read the `roles` list of an answer. Returns `null` when the answer does
 * not have the published shape (not an object, no `roles` array, or a row
 * that is not an object with a string `key` and `status`).
 */
export function extractRoles(input: unknown): RoleReadiness[] | null {
  if (input === null || typeof input !== "object") return null;
  const roles = (input as { roles?: unknown }).roles;
  if (!Array.isArray(roles)) return null;
  const rows: RoleReadiness[] = [];
  for (const role of roles) {
    if (role === null || typeof role !== "object") return null;
    const { key, status, text } = role as { key?: unknown; status?: unknown; text?: unknown };
    if (typeof key !== "string" || typeof status !== "string") return null;
    if (text !== undefined && text !== null && typeof text !== "string") return null;
    rows.push({ key, status, text: typeof text === "string" ? text : null });
  }
  return rows;
}

/**
 * The rows to show in the warning block: the roles that need attention, in
 * the server's order. `ok` rows are not shown. A row with an unknown status
 * is shown only when the server gave its sentence (never an invented alarm);
 * a row with no key cannot be named and is skipped.
 */
export function readinessRows(roles: RoleReadiness[]): ReadinessRow[] {
  const rows: ReadinessRow[] = [];
  for (const role of roles) {
    if (role.status === "ok") continue;
    const key = role.key.trim();
    if (!key) continue;
    const text = (role.text ?? "").trim() || null;
    const known = role.status === "missing" || role.status === "disabled";
    if (!known && text === null) continue;
    rows.push({ key, name: roleLabel(key), status: role.status, text });
  }
  return rows;
}

/** The notice for a server answer (or any value, to validate its shape). */
export function readinessNotice(input: unknown): ReadinessNotice {
  const roles = extractRoles(input);
  if (roles === null) return { kind: "invalid" };
  const rows = readinessRows(roles);
  if (rows.length === 0) return { kind: "none" };
  return { kind: "notice", roles: rows };
}

/** What the dialog holds until the next open: still loading, or an answer. */
export type ReadinessState = { kind: "loading" } | ReadinessNotice;

/**
 * Fold a settled fetch into the dialog state: an answer with the wrong
 * shape reads as `invalid` (the discreet "could not check" line), like a
 * failed request does.
 */
export function settleReadiness(answer: { ok: true; body: unknown } | { ok: false }): ReadinessState {
  if (!answer.ok) return { kind: "invalid" };
  return readinessNotice(answer.body);
}
