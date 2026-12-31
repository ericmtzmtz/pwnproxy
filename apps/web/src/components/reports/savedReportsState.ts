/**
 * Pure rules of the saved-reports section of `/reports`.
 *
 * Everything the screen decides without a DOM lives here so the tests can pin
 * it: how the query string is read and written (`?report=<id>`, `?run_id=`),
 * what the validation badge looks like, when a version is not the newest, and
 * the exact copy the empty / 409 / 404 states show.
 *
 * The values come from the contract in `docs/api.md` ("Saved reports", v1) and
 * from `pwnproxy/services/pwnagent/reports.py`: `source` is `tool` or
 * `task_summary`; `validation` is `confirmed` / `rejected` / `unvalidated` and
 * `validation_label` is the server's own words (`Confirmed`, `Rejected`,
 * `Not validated`), shown verbatim.
 */
import type {
  SavedReportDetail,
  SavedReportSummary,
  SavedReportValidation,
  SavedReportVersion,
} from "../../api/pwnagent/reports/types.ts";

/** How many the list asks for per page (the server default and its usual page). */
export const SAVED_REPORT_PAGE_SIZE = 50;

/* ------------------------------------------------------------------------- */
/* Query string                                                              */
/* ------------------------------------------------------------------------- */

export interface SavedReportsQuery {
  /** The report open in the reader (`?report=<id>`), or null when none is open. */
  report: number | null;
  /** The run the list is filtered by (`?run_id=`), or null when unfiltered. */
  runId: string | null;
}

/**
 * Parse `?report=<id>&run_id=<id>`; anything unparseable is ignored, never guessed.
 *
 * `report` must be a positive integer (a stray `?report=abc` opens nothing
 * instead of asking the server for a report named `abc`). `run_id` is kept
 * verbatim: it is the server's own string and only ever sent back to it.
 */
export function parseSavedReportsQuery(search: string): SavedReportsQuery {
  const params = new URLSearchParams(search.startsWith("?") ? search.slice(1) : search);
  const rawReport = (params.get("report") ?? "").trim();
  let report: number | null = null;
  if (/^\d+$/.test(rawReport)) {
    const parsed = Number(rawReport);
    if (Number.isSafeInteger(parsed) && parsed > 0) report = parsed;
  }
  const rawRun = (params.get("run_id") ?? "").trim();
  return { report, runId: rawRun === "" ? null : rawRun };
}

/**
 * Write the query string of the section, keeping only the keys it owns.
 *
 * A change of the open report is a history step (`push`), so Back/Forward walk
 * the reports the reader opened; dropping a filter is one too. The router's
 * history state is spread in, never replaced: the ClientRouter depends on it
 * to tell a Back into this entry from another page apart.
 */
export function buildSavedReportsQuery(state: SavedReportsQuery): string {
  const params = new URLSearchParams();
  if (state.runId !== null && state.runId.trim() !== "") params.set("run_id", state.runId.trim());
  if (state.report !== null) params.set("report", String(state.report));
  const qs = params.toString();
  return qs === "" ? "" : `?${qs}`;
}

/* ------------------------------------------------------------------------- */
/* Validation badge                                                          */
/* ------------------------------------------------------------------------- */

export interface ValidationBadge {
  /** The server's `validation_label`, untouched. */
  label: string;
  /** Tailwind classes of the badge; always paired with a glyph, never colour alone. */
  className: string;
  /** Glyph printed before the label so the state reads without colour too. */
  glyph: string;
}

/**
 * Paint one validation value, by its stable key; the TEXT is always the server's.
 *
 * - `confirmed` is a quiet green mark (a check), never shouting.
 * - `rejected` is NOT a system failure: it reads as a settled "not a real
 *   finding" in plain neutral grey with a stop glyph, so it looks like a
 *   verdict the person took, not an error.
 * - `unvalidated` is amber with an open dot: clearly "not confirmed yet".
 * - An unknown value keeps the server's label in neutral grey (no guess).
 */
export function validationBadge(
  validation: SavedReportValidation | string,
  label: string,
): ValidationBadge {
  switch (validation) {
    case "confirmed":
      return {
        label,
        className: "border border-success-700 bg-success-900/20 text-success-300",
        glyph: "✓",
      };
    case "rejected":
      return {
        label,
        className: "border border-neutral-700 bg-neutral-800 text-neutral-300",
        glyph: "✕",
      };
    case "unvalidated":
      return {
        label,
        className: "border border-warning-700 bg-warning-900/20 text-warning-300",
        glyph: "○",
      };
    default:
      return {
        label,
        className: "border border-neutral-700 bg-neutral-800 text-neutral-300",
        glyph: "•",
      };
  }
}

/* ------------------------------------------------------------------------- */
/* Versions                                                                  */
/* ------------------------------------------------------------------------- */

/** The newest version of a series is the largest `version` in `versions`. */
export function latestVersion(versions: SavedReportVersion[]): number | null {
  let best: number | null = null;
  for (const entry of versions) {
    if (best === null || entry.version > best) best = entry.version;
  }
  return best;
}

/**
 * True when the report on screen is NOT the newest version of its series.
 *
 * With a single version (or an empty list) there is nothing newer to offer,
 * so the notice is off; the check compares the open report's own `version`
 * against the largest in `versions` rather than assuming list order.
 */
export function isOlderVersion(detail: Pick<SavedReportDetail, "version" | "versions">): boolean {
  const latest = latestVersion(detail.versions);
  if (latest === null) return false;
  return detail.version < latest;
}

/** The id of the newest version of the series, for "View latest". */
export function latestVersionId(versions: SavedReportVersion[]): number | null {
  let best: SavedReportVersion | null = null;
  for (const entry of versions) {
    if (best === null || entry.version > best.version) best = entry;
  }
  return best?.id ?? null;
}

/**
 * Whether a list row belongs to the report open in the reader.
 *
 * The list shows the newest version of each series, so opening an older
 * version (`?report=<old id>`) would otherwise leave no row marked: the id on
 * screen matches none. The detail carries the ids of every version of its
 * series in `versions`, so the row is the one whose id is in that list (or the
 * open id itself when the series list has not arrived yet).
 */
export function rowMatchesOpenReport(
  rowId: number,
  openId: number | null,
  detail: Pick<SavedReportDetail, "versions"> | null,
): boolean {
  if (openId === null) return false;
  if (rowId === openId) return true;
  if (detail === null) return false;
  return detail.versions.some((entry) => entry.id === rowId);
}

/* ------------------------------------------------------------------------- */
/* List merging                                                              */
/* ------------------------------------------------------------------------- */

/** A list page as the screen holds it: rows plus the server's total. */
export interface SavedReportsPage {
  items: SavedReportSummary[];
  total: number;
}

/** Whether another page exists after the rows already loaded. */
export function hasMoreReports(loaded: number, total: number): boolean {
  return loaded < total;
}

/**
 * Append one page to what is already shown, skipping ids already listed.
 *
 * "Load more" asks for the next `offset`; a report saved meanwhile shifts the
 * server's window by one, which would duplicate the last row. Ids already on
 * screen are skipped so the click never shows the same report twice.
 */
export function appendReportsPage(
  existing: SavedReportSummary[],
  next: SavedReportSummary[],
): SavedReportSummary[] {
  const seen = new Set(existing.map((item) => item.id));
  const merged = [...existing];
  for (const item of next) {
    if (seen.has(item.id)) continue;
    seen.add(item.id);
    merged.push(item);
  }
  return merged;
}

/* ------------------------------------------------------------------------- */
/* Copy                                                                      */
/* ------------------------------------------------------------------------- */

/** The empty state explains how a report appears, never a bare "No data". */
export const EMPTY_REPORTS_COPY = {
  title: "No agent reports saved yet",
  detail:
    "Specialists save one with the `save_report` tool while they work, and a closed " +
    "`pentest-report` task keeps its summary as a report. They appear here as soon as " +
    "one is saved in this session.",
  filteredTitle: "No agent reports for this run",
  filteredDetail: "Remove the run filter to see every report of the session.",
} as const;

/** `409` from the reports routes: there is no active session. */
export const NO_SESSION_COPY = {
  title: "No active session",
  detail: "Reports are stored per session. Pick or create one from the sidebar first.",
} as const;

/** The exact text of the truncation warning (contract wording). */
export const TRUNCATED_NOTICE = "This report may be incomplete.";

/** The `source` field in words; `tool` is the normal case and needs no note. */
export function sourceNotice(source: string): string | null {
  if (source === "task_summary") return "Recovered from the task summary";
  return null;
}

/** The message when a report id is not in the active session (`404`). */
export function missingReportMessage(id: number): string {
  return `Report #${id} is not in this session. It may belong to another session or have been removed.`;
}

/** The `version` phrase shown next to the title ("Version 2"). */
export function versionLabel(version: number): string {
  return `Version ${version}`;
}

/** The label of a version option in the selector: "v2 · 3 Jan, 10:00". */
export function versionOptionLabel(entry: SavedReportVersion, formattedDate: string): string {
  return `v${entry.version} · ${formattedDate}`;
}
