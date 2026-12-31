/**
 * Shapes of `GET /api/v1/pwnagent/reports*` (contract v1, D13 "Informes
 * guardados"; verified against `pwnproxy/transport/rest/pwnagent_reports.py`
 * and the item builders in `pwnproxy/services/pwnagent/reports.py`).
 *
 * The wording of `validation_label` is the server's own and is shown as is;
 * the `validation` value is only a stable key for paint.
 */

/** Where the body came from: the `save_report` tool, or a closed task's summary. */
export type SavedReportSource = "tool" | "task_summary";

/** Computed on read from the real triage state of the cited findings. */
export type SavedReportValidation = "confirmed" | "rejected" | "unvalidated";

/** The contract's "Resumen": one row of the list and the prefix of the detail. */
export interface SavedReportSummary {
  id: number;
  version: number;
  title: string;
  run_id: string;
  task_id: string;
  agent: string;
  created_at: string;
  finding_ids: number[];
  source: SavedReportSource | string;
  validation: SavedReportValidation | string;
  /** Human text chosen by the server (`Confirmed`, `Rejected`, `Not validated`). */
  validation_label: string;
  /** True when the text may be incomplete; false is NOT a completeness promise. */
  may_be_truncated: boolean;
}

export interface SavedReportVersion {
  id: number;
  version: number;
  created_at: string;
}

/** The detail answer: the Resumen plus the body and the other versions of the series. */
export interface SavedReportDetail extends SavedReportSummary {
  markdown: string;
  versions: SavedReportVersion[];
}

/** `GET /reports` answer: newest first, only the latest version of each series. */
export interface SavedReportListResponse {
  items: SavedReportSummary[];
  /** Number of series that match the filter, not of rows returned. */
  total: number;
}
