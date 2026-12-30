/**
 * Types for `GET /api/v1/stats/summary` (see `pwnproxy/transport/rest/stats.py`).
 *
 * Every figure is a whole-session `COUNT(*)` computed by the server. The client
 * renders these numbers as sent — it never derives a total from the length of
 * a page it fetched.
 */

/** One scanner's share of the stored findings. */
export interface ScannerCount {
  scanner: string;
  count: number;
}

export interface StatsSummary {
  flow_count: number;
  finding_count: number;
  /**
   * Findings per stored severity, keyed by the value in the database. The
   * server includes values the UI has never heard of (`none`, `unknown`, ...)
   * so the parts always add up to `finding_count`.
   */
  findings_by_severity: Record<string, number>;
  /** Server order: most findings first, then scanner name ascending. */
  findings_by_scanner: ScannerCount[];
}
