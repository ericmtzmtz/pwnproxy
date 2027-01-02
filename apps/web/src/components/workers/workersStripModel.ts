/**
 * Pure model for the Workers strip: what it says about the auto-scan.
 *
 * The server decides whether the auto-scan receives flows and which
 * sentence to show; the strip only paints that verdict. A server that
 * predates the auto-scan switch sends no `auto_scan_*` fields, so the
 * verdict falls back to the older `active_scan_*` pair, which those
 * servers also publish for the same purpose. Absent fields are never
 * read as "paused": an older server scans its flows as it always did.
 */
import type { WorkersResponse } from "../../api/workers/calls.ts";

/** What the strip shows for the auto-scan: whether it is paused, and the
 *  server's sentence (empty when it sent none). */
export interface AutoScanPause {
  paused: boolean;
  reason: string;
}

/** The fields of the workers answer this model reads. */
export type AutoScanFields = Pick<
  WorkersResponse,
  | "auto_scan_allowed"
  | "auto_scan_blocked_reason"
  | "active_scan_allowed"
  | "active_scan_blocked_reason"
>;

export function autoScanPause(data: AutoScanFields): AutoScanPause {
  const usesAutoScan = typeof data.auto_scan_allowed === "boolean";
  const allowed = usesAutoScan ? data.auto_scan_allowed : data.active_scan_allowed;
  const reason = usesAutoScan
    ? (data.auto_scan_blocked_reason ?? "")
    : (data.active_scan_blocked_reason ?? "");
  return { paused: allowed === false, reason };
}
