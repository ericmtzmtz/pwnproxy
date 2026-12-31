/**
 * Live progress detail of a task running in this process (never persisted):
 * the current phase name plus whatever that phase can really count. Null on
 * any task that already ended, and on a task owned by another process.
 */
export interface TaskProgressDetail {
  phase: string;
  current: number | null;
  total: number | null;
  cached: number | null;
}

export interface TaskSummary {
  id: string;
  type: string;
  status: string;
  progress: number;
  total: number;
  progress_detail?: TaskProgressDetail | null;
  created_at: string;
  completed_at: string | null;
}

export interface TaskStatus {
  id: string;
  type: string;
  status: string;
  progress: number;
  total: number;
  progress_detail?: TaskProgressDetail | null;
  config: Record<string, unknown>;
  result: Record<string, unknown> | null;
  error: string | null;
  created_at: string;
  completed_at: string | null;
}

/** One finding inside a `scan` task result (`ExportEngine.to_dicts()`). */
export interface ScanFinding {
  scanner: string;
  url: string;
  method: string;
  param_name: string;
  param_location: string;
  technique: string;
  severity: string;
  confidence: string;
  payload: string;
  evidence: string;
}

/**
 * Per-scanner coverage of a `scan` task (`task.result.coverage`), added by
 * `glass-box-hunt-mode`: what ran, what was skipped or failed, and what the
 * time/request budget cut.
 */
export type ScannerCoverageStatus = "ran" | "skipped" | "failed";

export interface ScanPointCoverage {
  name: string;
  location: string;
  truncated: boolean;
}

export interface ScannerCoverageEntry {
  scanner: string;
  status: ScannerCoverageStatus;
  points_total: number;
  points_truncated: number;
  requests_sent: number;
  /**
   * Requests that got no response (network error, timeout, unbuildable).
   * Absent on reports persisted before this field existed — never defaulted
   * to 0 here, so the UI can tell "none failed" from "unknown".
   */
  requests_failed?: number;
  points: ScanPointCoverage[];
  capped: boolean;
  skip_reason: string | null;
  error: string | null;
}

function coverageRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function coverageCount(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 ? value : 0;
}

/** Like {@link coverageCount} but keeps absence: `undefined` when the field is missing. */
function coverageOptionalCount(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 ? value : undefined;
}

function coverageText(value: unknown): string {
  return typeof value === "string" ? value : "";
}

/** A `ran` scanner that reported an error text did not complete cleanly. */
export function isCoverageIncomplete(entry: ScannerCoverageEntry): boolean {
  return entry.status === "ran" && typeof entry.error === "string" && entry.error.trim() !== "";
}

/** True when a coverage row demands attention: failed, incomplete, or budget-cut. */
export function coverageNeedsAttention(entry: ScannerCoverageEntry): boolean {
  return entry.status === "failed" || isCoverageIncomplete(entry) || entry.points_truncated > 0 || entry.capped;
}

/** Worst-first ordering for the coverage table: failed, incomplete/budget-cut runs, clean runs, skipped. */
function coverageRank(entry: ScannerCoverageEntry): number {
  if (entry.status === "failed") return 0;
  if (isCoverageIncomplete(entry) || entry.capped || entry.points_truncated > 0) return 1;
  if (entry.status === "skipped") return 3;
  return 2;
}

/**
 * Reads `task.result.coverage` from a `scan` task, one row per scanner.
 *
 * Defensive on purpose: tasks persisted before `glass-box-hunt-mode` have no
 * `status` (inferred as `"ran"`) and any field may be missing or of the wrong
 * type. Rows come back sorted failed first, then incomplete/budget-cut runs,
 * then clean runs, then skipped; ties are alphabetical by scanner name.
 */
export function scanCoverage(result: Record<string, unknown> | null): ScannerCoverageEntry[] {
  if (!result) return [];
  const coverage = result["coverage"];
  if (typeof coverage !== "object" || coverage === null || Array.isArray(coverage)) return [];
  const entries: ScannerCoverageEntry[] = [];
  for (const value of Object.values(coverage as Record<string, unknown>)) {
    const entry = coverageRecord(value);
    if (!entry) continue;
    const rawStatus = entry["status"];
    const status: ScannerCoverageStatus =
      rawStatus === "ran" || rawStatus === "skipped" || rawStatus === "failed" ? rawStatus : "ran";
    const rawPoints: unknown = entry["points"];
    const points: ScanPointCoverage[] = [];
    if (Array.isArray(rawPoints)) {
      for (const raw of rawPoints as unknown[]) {
        const point = coverageRecord(raw);
        if (!point) continue;
        const name = typeof point["name"] === "string" ? point["name"] : "";
        const location = typeof point["location"] === "string" ? point["location"] : "";
        if (!name || !location) continue;
        points.push({ name, location, truncated: point["truncated"] === true });
      }
    }
    const requestsFailed = coverageOptionalCount(entry["requests_failed"]);
    entries.push({
      scanner: coverageText(entry["scanner"]),
      status,
      points_total: coverageCount(entry["points_total"]),
      points_truncated: coverageCount(entry["points_truncated"]),
      requests_sent: coverageCount(entry["requests_sent"]),
      ...(requestsFailed !== undefined ? { requests_failed: requestsFailed } : {}),
      points,
      capped: entry["capped"] === true,
      skip_reason: typeof entry["skip_reason"] === "string" ? entry["skip_reason"] : null,
      error: typeof entry["error"] === "string" ? entry["error"] : null,
    });
  }
  return entries.sort((a, b) => coverageRank(a) - coverageRank(b) || a.scanner.localeCompare(b.scanner));
}

export type ScanVerdictKind = "failed" | "cancelled" | "findings" | "incomplete" | "unknown" | "untested" | "clean";

export interface ScanVerdict {
  kind: ScanVerdictKind;
  label: string;
}

/**
 * Single verdict for a finished scan task: what the row badge and the
 * completion toast show. Only finished tasks (completed/failed/cancelled)
 * reach it; coverage is read from the same `result` the panel uses.
 */
export function scanVerdict(task: Pick<TaskStatus, "status" | "result">): ScanVerdict {
  if (task.status === "failed") return { kind: "failed", label: "Failed" };
  if (task.status === "cancelled") return { kind: "cancelled", label: "Cancelled" };
  const rawFindings = task.result?.["findings"];
  const findingsCount = Array.isArray(rawFindings) ? rawFindings.length : 0;
  if (findingsCount > 0) {
    return { kind: "findings", label: `${findingsCount} finding${findingsCount !== 1 ? "s" : ""}` };
  }
  const coverage = scanCoverage(task.result ?? null);
  if (coverage.some(coverageNeedsAttention)) return { kind: "incomplete", label: "Incomplete" };
  // Tasks persisted before glass-box coverage exist: we know nothing ran clean.
  if (coverage.length === 0) return { kind: "unknown", label: "No findings" };
  if (!coverage.some((entry) => entry.status === "ran")) return { kind: "untested", label: "Not tested" };
  return { kind: "clean", label: "Clean" };
}

/** Result payload stored by `POST /repeater/send` (type `repeater`). */
export interface RepeaterTaskResult {
  status_code: number;
  headers: Record<string, string>;
  body: string;
  duration_ms: number;
  error?: string;
}

export interface TaskListResponse {
  tasks: TaskSummary[];
  total: number;
}

/** Item of `GET /tasks?detail=true`: a summary plus `config` and `result`. */
export interface TaskSummaryDetail extends TaskSummary {
  config: Record<string, unknown>;
  result: Record<string, unknown> | null;
}

export interface TaskListDetailResponse {
  tasks: TaskSummaryDetail[];
  total: number;
}
