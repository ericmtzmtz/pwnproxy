/**
 * Shapes of the run-insights reads of pwnagent (contract v1, board contract
 * sections 4 and 5; verified against `pwnproxy/transport/rest/pwnagent.py` and
 * the builders in `pwnproxy/services/pwnagent/{coverage,metrics}.py`).
 *
 * Every value the server could not compute is `null`, never `0` and never
 * `""`: the UI shows "No data" for it and never invents a zero.
 */

/** `hosts` of the coverage answer: covered, total and the server's own percent. */
export interface CoverageHosts {
  covered: number | null;
  total: number | null;
  /** The server's percentage (one decimal); `null` when it could not compute one. */
  percent: number | null;
}

/** One gap: a host in the map, in scope, without a finished work task. */
export interface CoverageGap {
  host: string;
  /** The server's own wording (e.g. "No finished task"), shown verbatim. */
  reason: string;
}

/**
 * `GET /api/v1/pwnagent/coverage?run_id=` answer.
 *
 * Without a map (or with no in-scope host) `available` is `false`, `reason`
 * says why, and `hosts`, `gaps` and `gaps_total` are `null` — "no data", never
 * `0 %`.
 */
export interface RunCoverage {
  run_id: string;
  available: boolean;
  reason: string | null;
  hosts: CoverageHosts | null;
  /** Up to the server's own limit (10) of gap examples; `null` when unavailable. */
  gaps: CoverageGap[] | null;
  /** All gaps the server counted, not just the ones listed. */
  gaps_total: number | null;
}

/** The eight task counters of one role: exclusive, they sum to `total`. */
export interface RoleCounters {
  total: number;
  open: number;
  candidate: number;
  clean: number;
  partial: number;
  blocked: number;
  discarded: number;
  unknown: number;
}

/** The five proposal counters of one role; always the object, never `null`. */
export interface RoleProposalCounters {
  proposed: number;
  approved: number;
  discarded: number;
  pending: number;
  useful: number;
}

/** One role's row of the metrics answer. */
export interface RoleMetrics {
  /** The role key (catalog key when known), e.g. `api-audit`. */
  role: string;
  /** Counts by the role that WORKS the task; review rows excluded. */
  tasks: RoleCounters;
  /** USD of this run's priced calls; `null` (never `0`) when there is no ledger row. */
  cost: number | null;
  /** Calls that answered without a price; `null` (never `0`) when there is no ledger row. */
  cost_unknown_calls: number | null;
  /** Closed reviews of the tasks this role authored (never the reviewer role's). */
  reviewed: number;
  refuted: number;
  /** The server's ratio; `null` (never `0`) when `reviewed` is 0. */
  refuted_percent: number | null;
  /** The role's proposed leads; zeros when it proposed none. */
  proposals: RoleProposalCounters;
}

/** `GET /api/v1/pwnagent/metrics?run_id=` answer: one entry per role, sorted by key. */
export interface RunMetrics {
  run_id: string;
  roles: RoleMetrics[];
}
