/**
 * Shapes of `GET /api/v1/pwnagent/readiness` (contract v1, "Roles
 * readiness"; verified against `pwnproxy/transport/rest/pwnagent.py` and
 * `pwnproxy/services/pwnagent/readiness.py`).
 *
 * The server decides the status of each role and writes the consequence
 * sentence; the page never derives either one. `text` is the server's own
 * wording and is shown as text, never as HTML.
 */

/** A status the published contract knows; anything else is still shown as sent. */
export type RoleReadinessStatus = "ok" | "missing" | "disabled";

/** One role a run expects, as the server reports it. */
export interface RoleReadiness {
  /** Role key (`orchestrator`, `reviewer`), in the server's fixed order. */
  key: string;
  /** `ok`, `missing` or `disabled`; unknown values are kept as sent. */
  status: RoleReadinessStatus | string;
  /** Consequence sentence for a non-`ok` status; `null` when `ok`. */
  text: string | null;
}

/** `GET /readiness` answer: the roles a run expects, in the server's order. */
export interface RolesReadinessResponse {
  roles: RoleReadiness[];
}
