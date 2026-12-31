/** @jsxImportSource preact */
/**
 * Saved agent reports on `/reports` (contract v1, D13).
 *
 * Two panes: the list of reports the active session holds and, beside it, the
 * reader of the one open. The list is the first thing to find on this page, so
 * this section sits above the existing report generator, which keeps working
 * exactly as before.
 *
 * State lives in the query string: `?report=<id>` is the report open in the
 * reader and `?run_id=<id>` filters the list to one run (only set when the
 * page is reached with it, visible, and removable in one click). Back and
 * Forward walk the reports opened, because each change is one history step.
 *
 * Every request takes a ticket from a {@link LatestGuard}; an answer that
 * arrives after the reader moved to another report or another version is
 * dropped instead of overwriting what is on screen. Errors are classified by
 * HTTP status, never by message text: `409` means "no active session", `404`
 * means "this report is not in this session".
 */
import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import { ApiRequestError } from "@/api/requestError";
import { listAgents } from "@/api/agents/calls";
import {
  fetchSavedReportMarkdown,
  getSavedReport,
  listSavedReports,
  savedReportFilename,
} from "@/api/pwnagent/reports/calls";
import type {
  SavedReportDetail,
  SavedReportSummary,
  SavedReportVersion,
} from "@/api/pwnagent/reports/types";
import { formatDateTimeShort, formatTimestamp } from "@/utils/formatTimestamp";
import { neutralizeBidi } from "@/utils/markdown/markdownModel";
import { specialistName, type RoleNameMap } from "@/components/agents/boardModel";
import { useCopyText } from "@/components/proxy/useCopyText";
import { MarkdownView } from "./MarkdownView";
import {
  EMPTY_REPORTS_COPY,
  NO_SESSION_COPY,
  SAVED_REPORT_PAGE_SIZE,
  TRUNCATED_NOTICE,
  appendReportsPage,
  buildSavedReportsQuery,
  hasMoreReports,
  isOlderVersion,
  latestVersionId,
  missingReportMessage,
  parseSavedReportsQuery,
  rowMatchesOpenReport,
  sourceNotice,
  validationBadge,
  versionLabel,
  versionOptionLabel,
} from "./savedReportsState";

const BTN =
  "rounded-md border border-neutral-700 px-3 py-1.5 text-xs font-medium text-neutral-200 transition-colors hover:bg-neutral-800 disabled:opacity-50";
const BTN_PRIMARY =
  "rounded-md bg-solid px-3 py-1.5 text-xs font-medium text-white transition-colors hover:bg-solid-hover disabled:opacity-50";
const LINK_BTN = "rounded text-xs font-medium text-primary-300 hover:underline";

function errorStatus(err: unknown): number | null {
  if (err instanceof ApiRequestError) return err.status;
  if (typeof err === "object" && err !== null && "status" in err) {
    const status = (err as { status: unknown }).status;
    if (typeof status === "number") return status;
  }
  return null;
}

function errorText(err: unknown): string {
  if (err instanceof Error && err.message) return err.message;
  return "Request failed";
}

/** Announce a failure or a copy through the shared toast layer. */
function toast(severity: "success" | "error", message: string): void {
  // The event must be built by the window's own constructor: a browser makes
  // them the same thing, a test window does not.
  window.dispatchEvent(
    new window.CustomEvent("pwnproxy-toast", {
      detail: { title: severity === "success" ? "Done" : "Error", message, severity },
    }),
  );
}

/** Write the section's query string without a reload; `push` is a history step. */
function writeQuery(state: { report: number | null; runId: string | null }, mode: "push" | "replace"): void {
  const next = `${window.location.pathname}${buildSavedReportsQuery(state)}${window.location.hash}`;
  if (next === `${window.location.pathname}${window.location.search}${window.location.hash}`) return;
  // Spread the router's history state (index, scroll) rather than replacing it:
  // the ClientRouter relies on it to tell a Back into this entry from an
  // in-page move.
  const historyState = { ...(window.history.state ?? {}) };
  if (mode === "replace") window.history.replaceState(historyState, "", next);
  else window.history.pushState(historyState, "", next);
}

/** The Word of the badge, plus its glyph: state is never colour alone. */
function ValidationBadge({ validation, label }: { validation: string; label: string }) {
  const badge = validationBadge(validation, label);
  return (
    <span
      class={`inline-flex flex-none items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium ${badge.className}`}
      data-validation={validation}
    >
      <span aria-hidden="true">{badge.glyph}</span>
      {badge.label}
    </span>
  );
}

/**
 * How long an object URL stays alive after the click that started a download.
 *
 * A browser begins reading the blob asynchronously, so revoking the URL on the
 * very next line can cancel the save in some engines; a short grace period
 * keeps it alive long enough without leaking it.
 */
const DOWNLOAD_REVOKE_DELAY_MS = 100;

/** The download never uses an `<a href>`: the token must travel in the header. */
function useDownload(): { downloading: boolean; download: (report: SavedReportSummary) => Promise<void> } {
  const [downloading, setDownloading] = useState(false);
  // Object URLs already clicked but not yet released, each with its timer id.
  // On unmount they are revoked right away: with no click left to complete,
  // the grace period buys nothing and the URL would outlive the component.
  const pending = useRef<Map<number, string>>(new Map());
  useEffect(() => {
    const live = pending.current;
    return () => {
      for (const [timer, url] of live) {
        window.clearTimeout(timer);
        URL.revokeObjectURL(url);
      }
      live.clear();
    };
  }, []);
  const download = useCallback(async (report: SavedReportSummary) => {
    setDownloading(true);
    try {
      const blob = await fetchSavedReportMarkdown(report.id);
      const objectUrl = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = objectUrl;
      anchor.download = savedReportFilename(report);
      anchor.rel = "noopener";
      anchor.click();
      // Revoke after a short delay, never on the next line: the browser may
      // still be starting the save.
      const timer = window.setTimeout(() => {
        pending.current.delete(timer);
        URL.revokeObjectURL(objectUrl);
      }, DOWNLOAD_REVOKE_DELAY_MS);
      pending.current.set(timer, objectUrl);
    } catch (err) {
      toast("error", `Download failed: ${errorText(err)}`);
    } finally {
      setDownloading(false);
    }
  }, []);
  return { downloading, download };
}

/** The list row: title, validation label, agent, date and version. */
function ReportRow({
  item,
  selected,
  nameOf,
  onSelect,
}: {
  item: SavedReportSummary;
  selected: boolean;
  nameOf: (role: string) => string;
  onSelect: (id: number) => void;
}) {
  return (
    <li>
      <button
        type="button"
        onClick={() => onSelect(item.id)}
        aria-pressed={selected ? "true" : "false"}
        class={`flex w-full flex-col gap-1 rounded-md border px-3 py-2 text-left transition-colors ${
          selected
            ? "border-primary-500 bg-primary-900/20"
            : "border-neutral-800 bg-neutral-900 hover:bg-neutral-800"
        }`}
      >
        <span class="flex items-start gap-2">
          <span class="min-w-0 flex-1 break-words text-sm font-medium text-neutral-50">
            {neutralizeBidi(item.title)}
          </span>
          <span class="flex-none rounded bg-neutral-800 px-1.5 py-0.5 text-[11px] text-neutral-300">
            v{item.version}
          </span>
        </span>
        <span class="flex flex-wrap items-center gap-x-1.5 gap-y-1 text-[11px] text-muted-500" data-row-meta="true">
          <ValidationBadge validation={item.validation} label={item.validation_label} />
          {/* Agent and date are ONE unit: the date wraps as a whole with its
              separator, so a narrow column never leaves a "·" dangling at the
              end of a line on its own. */}
          <span class="flex min-w-0 max-w-full items-center gap-1.5" data-row-date-unit="true">
            <span class="min-w-0 break-words text-neutral-300">{neutralizeBidi(nameOf(item.agent))}</span>
            <span aria-hidden="true" data-row-sep="true">·</span>
            <span class="whitespace-nowrap" data-row-date="true">{formatDateTimeShort(item.created_at)}</span>
          </span>
        </span>
      </button>
    </li>
  );
}

/**
 * The `?run_id=` filter, visible and removable in one click.
 *
 * The run's id is an internal UUID and is never printed: the chip says the list
 * is filtered to one run and offers to clear it, and the id only travels back
 * to the server as the query parameter.
 */
function RunFilterChip({ onClear }: { onClear: () => void }) {
  return (
    <div
      class="mb-3 flex flex-wrap items-center gap-2 rounded-md border border-neutral-700 bg-neutral-900 px-3 py-2 text-xs"
      data-run-filter="true"
    >
      <span class="text-neutral-300">Showing reports from one run</span>
      <button type="button" class={BTN} onClick={onClear} aria-label="Remove run filter">
        Clear filter
      </button>
    </div>
  );
}

export function SavedReports() {
  const [query, setQuery] = useState<{ report: number | null; runId: string | null }>({
    report: null,
    runId: null,
  });
  // The URL is read right after mount: the first client render must match the
  // static HTML (hydrate does not diff props on the first pass).
  const [hydrated, setHydrated] = useState(false);

  const [items, setItems] = useState<SavedReportSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [listPhase, setListPhase] = useState<"loading" | "ready" | "error" | "no-session">("loading");
  const [listError, setListError] = useState<string | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  // Error of the last "Load more" attempt: the rows already visible stay and
  // the message with Retry sits next to the button.
  const [loadMoreError, setLoadMoreError] = useState<string | null>(null);
  // A Refresh is in flight: the list and the reader stay put meanwhile.
  const [refreshing, setRefreshing] = useState(false);
  // A failed Refresh: the rows already on screen stay and the message with
  // Retry shows above them, instead of wiping the list to an empty error panel.
  const [refreshError, setRefreshError] = useState<string | null>(null);

  const [detail, setDetail] = useState<SavedReportDetail | null>(null);
  const [detailPhase, setDetailPhase] = useState<"idle" | "loading" | "ready" | "error" | "missing" | "no-session">("idle");
  const [detailError, setDetailError] = useState<string | null>(null);

  const [roleNames, setRoleNames] = useState<RoleNameMap>({});
  const { downloading, download } = useDownload();
  const copyText = useCopyText();

  // Tickets: an answer that arrives after the reader moved on is dropped.
  const listTicket = useRef(0);
  const detailTicket = useRef(0);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const nameOf = useCallback(
    (role: string) => specialistName(role, roleNames),
    [roleNames],
  );

  // Read the query string once, after mount, and keep it in sync with the URL.
  useEffect(() => {
    setQuery(parseSavedReportsQuery(window.location.search));
    setHydrated(true);
    const onPop = (): void => {
      setQuery(parseSavedReportsQuery(window.location.search));
    };
    window.addEventListener("pwnproxy:sameview-popstate", onPop);
    window.addEventListener("popstate", onPop);
    return () => {
      window.removeEventListener("pwnproxy:sameview-popstate", onPop);
      window.removeEventListener("popstate", onPop);
    };
  }, []);

  // Role display names for the agent column; a failure keeps the raw key.
  useEffect(() => {
    let cancelled = false;
    listAgents()
      .then((res) => {
        if (cancelled) return;
        const names: Record<string, string> = {};
        for (const agent of res.data) {
          const name = (agent.name ?? "").trim();
          if (agent.key && name) names[agent.key] = name;
        }
        setRoleNames(names);
      })
      .catch(() => {
        if (!cancelled) setRoleNames({});
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const loadList = useCallback(
    async (first: boolean, mode: "replace" | "refresh" = "replace"): Promise<void> => {
      const ticket = ++listTicket.current;
      const runId = query.runId;
      const offset = first ? 0 : items.length;
      if (first) {
        // A refresh (or a retry of the first page) reloads without emptying the
        // list: the rows already on screen stay until the answer arrives, so
        // the reader keeps its place and the user never sees a blank flash.
        if (mode === "replace") {
          setListPhase("loading");
        }
        setListError(null);
        setLoadMoreError(null);
        setRefreshError(null);
      } else {
        setLoadingMore(true);
        setLoadMoreError(null);
      }
      try {
        const data = await listSavedReports({
          runId,
          limit: SAVED_REPORT_PAGE_SIZE,
          offset,
        });
        if (!mounted.current || ticket !== listTicket.current) return;
        setItems((prev) =>
          first ? data.items : appendReportsPage(prev, data.items),
        );
        setTotal(data.total);
        setListPhase("ready");
      } catch (err) {
        if (!mounted.current || ticket !== listTicket.current) return;
        if (errorStatus(err) === 409) {
          setListPhase("no-session");
          setItems([]);
          setTotal(0);
        } else if (mode === "refresh" && items.length > 0) {
          // A failed Refresh must not wipe the rows already visible: keep them
          // and show the error with Retry above the list.
          setRefreshError(errorText(err));
        } else if (!first && items.length > 0) {
          // A failed "Load more" must not wipe the rows already visible: keep
          // them and show the error with Retry next to the button.
          setLoadMoreError(errorText(err));
        } else {
          setListPhase("error");
          setListError(errorText(err));
        }
      } finally {
        // Clear the loading state for THIS request even if a filter change
        // already moved to a newer ticket: otherwise the button stays stuck on
        // "Loading…" forever after a cancelled "Load more".
        if (mounted.current) setLoadingMore(false);
      }
    },
    // `items.length` is read at call time (the offset of the next page).
    [query.runId, items.length],
  );

  const loadDetail = useCallback(async (id: number): Promise<void> => {
    const ticket = ++detailTicket.current;
    setDetailPhase("loading");
    setDetailError(null);
    try {
      const data = await getSavedReport(id);
      if (!mounted.current || ticket !== detailTicket.current) return;
      setDetail(data);
      setDetailPhase("ready");
    } catch (err) {
      if (!mounted.current || ticket !== detailTicket.current) return;
      const status = errorStatus(err);
      if (status === 409) {
        setDetail(null);
        setDetailPhase("no-session");
      } else if (status === 404) {
        setDetail(null);
        setDetailPhase("missing");
      } else {
        setDetail(null);
        setDetailPhase("error");
        setDetailError(errorText(err));
      }
    }
  }, []);

  // The list loads once per run filter change.
  useEffect(() => {
    if (!hydrated) return;
    void loadList(true);
    // A change of filter starts a fresh list; `loadList` reads `items.length` at call time.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hydrated, query.runId]);

  // The reader follows `?report=`; a null id closes it.
  useEffect(() => {
    if (!hydrated) return;
    if (query.report === null) {
      // Invalidate in-flight huge answers so a late one cannot reopen the reader.
      detailTicket.current += 1;
      setDetail(null);
      setDetailPhase("idle");
      return;
    }
    void loadDetail(query.report);
  }, [hydrated, query.report, loadDetail]);

  const selectReport = useCallback(
    (id: number) => {
      const next = { report: id, runId: query.runId };
      setQuery(next);
      writeQuery(next, "push");
    },
    [query.runId],
  );

  const clearRunFilter = useCallback(() => {
    const next = { report: query.report, runId: null };
    setQuery(next);
    writeQuery(next, "push");
  }, [query.report]);

  const viewLatest = useCallback(() => {
    if (detail === null) return;
    const latestId = latestVersionId(detail.versions);
    if (latestId === null) return;
    selectReport(latestId);
  }, [detail, selectReport]);

  const openVersion = useCallback(
    (entry: SavedReportVersion) => {
      selectReport(entry.id);
    },
    [selectReport],
  );

  const loadMore = useCallback(() => {
    void loadList(false);
  }, [loadList]);

  /**
   * Reload the first page without clearing the list or closing the reader.
   *
   * New reports may have been saved while the page was open; the list would
   * otherwise never learn about them until a reload. The rows on screen stay
   * during the request, and the query string is untouched.
   */
  const refreshList = useCallback(async () => {
    setRefreshing(true);
    try {
      await loadList(true, "refresh");
    } finally {
      if (mounted.current) setRefreshing(false);
    }
  }, [loadList]);

  const loadingList = listPhase === "loading";
  const showMore = hasMoreReports(items.length, total);

  const selectedDetail = detail;
  const olderVersion = selectedDetail !== null && isOlderVersion(selectedDetail);
  const sourceNote = selectedDetail !== null ? sourceNotice(selectedDetail.source) : null;

  return (
    <section aria-label="Agent reports" class="space-y-3">
      {query.runId !== null ? <RunFilterChip onClear={clearRunFilter} /> : null}

      {listPhase === "no-session" ? (
        <div class="rounded-lg border border-neutral-800 bg-neutral-900 p-4">
          <h2 class="text-sm font-semibold text-neutral-50">{NO_SESSION_COPY.title}</h2>
          <p class="mt-1 text-sm text-neutral-400">{NO_SESSION_COPY.detail}</p>
        </div>
      ) : (
        // Two panes, each its own scroll: the list is long (up to 200 rows) and
        // the page's scroller is outside this section. Giving the list a capped
        // height with its own scrollbar keeps the reader header on screen while
        // the user walks the list.
        <div class="grid gap-4 lg:grid-cols-[minmax(0,20rem)_minmax(0,1fr)] lg:items-start">
          {/* List */}
          <div class="min-w-0 lg:sticky lg:-top-6 lg:max-h-[calc(100dvh-9rem)] lg:overflow-y-auto lg:pr-1 lg:pt-6">
            <div class="mb-2 flex flex-wrap items-baseline justify-between gap-2">
              <h3 class="text-xs font-semibold uppercase tracking-wider text-neutral-300">
                Agent reports
              </h3>
              <span class="flex items-center gap-2">
                <button
                  type="button"
                  class={BTN}
                  disabled={refreshing}
                  onClick={() => void refreshList()}
                  aria-label="Refresh reports"
                >
                  {refreshing ? "Refreshing…" : "Refresh"}
                </button>
                <span class="text-[11px] text-muted-500" aria-live="polite">
                  {listPhase === "ready"
                    ? items.length === total
                      ? `${total} saved`
                      : `${items.length} of ${total}`
                    : listPhase === "loading"
                      ? "Loading…"
                      : ""}
                </span>
              </span>
            </div>

            {refreshError !== null ? (
              <p
                role="alert"
                data-refresh-error="true"
                class="mb-2 flex flex-wrap items-center gap-1.5 rounded-md border border-warning-700 bg-warning-900/20 px-2 py-1.5 text-[11px] text-warning-200"
              >
                <span>Could not refresh: {refreshError}</span>
                <button type="button" class={LINK_BTN} onClick={() => void refreshList()}>
                  Retry
                </button>
              </p>
            ) : null}

            {listPhase === "error" ? (
              <div role="alert" class="rounded-md border border-neutral-800 bg-neutral-950 p-3">
                <p class="text-sm font-semibold text-neutral-300">Reports unavailable</p>
                <p class="mt-1 text-xs text-muted-500">{listError}</p>
                <button
                  type="button"
                  class={`${BTN} mt-2`}
                  onClick={() => void loadList(true)}
                >
                  Retry
                </button>
              </div>
            ) : loadingList ? (
              <p class="rounded-md border border-neutral-800 bg-neutral-900 px-3 py-6 text-center text-xs text-muted-500">
                Loading reports…
              </p>
            ) : items.length === 0 ? (
              <div class="rounded-md border border-neutral-800 bg-neutral-900 p-4">
                <p class="text-sm font-semibold text-neutral-200">
                  {query.runId !== null ? EMPTY_REPORTS_COPY.filteredTitle : EMPTY_REPORTS_COPY.title}
                </p>
                <p class="mt-1 text-xs leading-relaxed text-neutral-400">
                  {query.runId !== null ? EMPTY_REPORTS_COPY.filteredDetail : EMPTY_REPORTS_COPY.detail}
                </p>
              </div>
            ) : (
              <>
                <ul class="space-y-1.5">
                  {items.map((item) => (
                    <ReportRow
                      key={item.id}
                      item={item}
                      selected={rowMatchesOpenReport(item.id, query.report, detail)}
                      nameOf={nameOf}
                      onSelect={selectReport}
                    />
                  ))}
                </ul>
                {showMore ? (
                  <div class="mt-2 flex flex-col items-center gap-1.5">
                    <button type="button" class={BTN} disabled={loadingMore} onClick={loadMore}>
                      {loadingMore ? "Loading…" : `Load more (${items.length} of ${total})`}
                    </button>
                    {loadMoreError !== null ? (
                      <p role="alert" class="flex flex-wrap items-center gap-1.5 text-xs text-warning-300">
                        <span>Could not load more: {loadMoreError}</span>
                        <button type="button" class={LINK_BTN} onClick={loadMore}>
                          Retry
                        </button>
                      </p>
                    ) : null}
                  </div>
                ) : null}
              </>
            )}
          </div>

          {/* Reader */}
          <div class="min-w-0 rounded-lg border border-neutral-800 bg-neutral-900">
            {detailPhase === "idle" ? (
              <div class="p-6 text-sm text-muted-500">
                Select a report from the list to read it here.
              </div>
            ) : detailPhase === "loading" ? (
              <div class="p-6 text-sm text-muted-500">Loading report…</div>
            ) : detailPhase === "no-session" ? (
              <div class="p-4">
                <h2 class="text-sm font-semibold text-neutral-50">{NO_SESSION_COPY.title}</h2>
                <p class="mt-1 text-sm text-neutral-400">{NO_SESSION_COPY.detail}</p>
              </div>
            ) : detailPhase === "missing" ? (
              <div role="alert" class="p-4">
                <h2 class="text-sm font-semibold text-neutral-50">Report not found</h2>
                <p class="mt-1 text-sm text-neutral-400">
                  {missingReportMessage(query.report ?? 0)}
                </p>
              </div>
            ) : detailPhase === "error" ? (
              <div role="alert" class="p-4">
                <h2 class="text-sm font-semibold text-neutral-300">Report unavailable</h2>
                <p class="mt-1 text-xs text-muted-500">{detailError}</p>
                {query.report !== null ? (
                  <button
                    type="button"
                    class={`${BTN} mt-3`}
                    onClick={() => void loadDetail(query.report as number)}
                  >
                    Retry
                  </button>
                ) : null}
              </div>
            ) : selectedDetail !== null ? (
              <article class="flex min-h-0 flex-col">
                {/* Sticky inside the page's scroller: a long report scrolls
                    under this header, so the title, version and actions stay in
                    reach instead of leaving the screen. The page scroller has
                    1.5rem of top padding, so the sticky box starts that far up
                    and re-pads itself: otherwise body text shows in the gap. */}
                <header class="sticky -top-6 z-10 flex flex-col gap-2 border-b border-neutral-800 bg-neutral-900 px-4 pb-3 pt-6">
                  <div class="flex flex-wrap items-start gap-2">
                    <h2 class="min-w-0 flex-1 break-words text-base font-semibold text-neutral-50">
                      {neutralizeBidi(selectedDetail.title)}
                    </h2>
                    <ValidationBadge
                      validation={selectedDetail.validation}
                      label={selectedDetail.validation_label}
                    />
                  </div>
                  <dl class="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-500">
                    <div class="flex items-center gap-1">
                      <dt>Agent</dt>
                      <dd class="text-neutral-300">{neutralizeBidi(nameOf(selectedDetail.agent))}</dd>
                    </div>
                    <div class="flex items-center gap-1">
                      <dt>Saved</dt>
                      <dd class="text-neutral-300">{formatTimestamp(selectedDetail.created_at)}</dd>
                    </div>
                    <div class="flex items-center gap-1">
                      <dt class="sr-only">Version</dt>
                      <dd class="text-neutral-300">{versionLabel(selectedDetail.version)}</dd>
                    </div>
                  </dl>

                  <div class="flex flex-wrap items-center gap-2" data-header-actions="true">
                    {/* The selector is only a choice when there ARE versions to
                        choose from: one version is already named by "Version N",
                        so the dropdown would only repeat it. */}
                    {selectedDetail.versions.length > 1 ? (
                      <label class="flex items-center gap-1.5 text-[11px] text-muted-500">
                        Version
                        <select
                          class="rounded-md border border-neutral-700 bg-neutral-900 px-2 py-1 text-xs text-neutral-200"
                          value={String(selectedDetail.id)}
                          onChange={(event) => {
                            const id = Number(event.currentTarget.value);
                            const entry = selectedDetail.versions.find((v) => v.id === id);
                            if (entry) openVersion(entry);
                          }}
                          aria-label="Report version"
                        >
                          {selectedDetail.versions.map((entry) => (
                            <option key={entry.id} value={String(entry.id)}>
                              {versionOptionLabel(entry, formatDateTimeShort(entry.created_at))}
                            </option>
                          ))}
                        </select>
                      </label>
                    ) : null}
                    <button
                      type="button"
                      class={BTN_PRIMARY}
                      disabled={downloading}
                      onClick={() => void download(selectedDetail)}
                    >
                      {downloading ? "Downloading…" : "Download .md"}
                    </button>
                    <button
                      type="button"
                      class={BTN}
                      onClick={() => void copyText(selectedDetail.markdown, "Markdown")}
                    >
                      Copy Markdown
                    </button>
                    {/* The Agents page already opens a run from `?run=<id>`: the
                        id travels in the href and is never printed (it is an
                        internal UUID). A task has no route of its own and no
                        route opens a finding either, so findings are listed as
                        `#12` and tasks by nothing at all — the run link covers
                        the only page that exists. */}
                    <a
                      class={LINK_BTN}
                      data-view-run="true"
                      href={`/agents?run=${encodeURIComponent(selectedDetail.run_id)}`}
                    >
                      View run
                    </a>
                    {selectedDetail.finding_ids.length > 0 ? (
                      <span class="text-[11px] text-muted-500">
                        Findings:{" "}
                        <span class="font-mono text-neutral-300">
                          {selectedDetail.finding_ids.map((id) => `#${id}`).join(", ")}
                        </span>
                      </span>
                    ) : null}
                  </div>

                  {olderVersion ? (
                    <div
                      role="status"
                      class="flex flex-wrap items-center gap-2 rounded-md border border-warning-700 bg-warning-900/20 px-3 py-2 text-xs text-warning-200"
                    >
                      <span>
                        You are reading version {selectedDetail.version}; a newer version exists.
                      </span>
                      <button type="button" class={LINK_BTN} onClick={viewLatest}>
                        View latest
                      </button>
                    </div>
                  ) : null}
                  {selectedDetail.may_be_truncated ? (
                    <p
                      role="status"
                      class="rounded-md border border-warning-700 bg-warning-900/20 px-3 py-2 text-xs text-warning-200"
                    >
                      {TRUNCATED_NOTICE}
                    </p>
                  ) : null}
                  {sourceNote !== null ? (
                    <p class="text-xs text-muted-500">{sourceNote}</p>
                  ) : null}
                </header>

                <div class="min-w-0 overflow-x-auto p-4">
                  <MarkdownView markdown={selectedDetail.markdown} />
                </div>
              </article>
            ) : null}
          </div>
        </div>
      )}
    </section>
  );
}
