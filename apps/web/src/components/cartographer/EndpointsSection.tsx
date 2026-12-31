import { useState } from "preact/hooks";
import type { CartographerCaptureResponse, EndpointEntry } from "@/api/cartographer/types";
import {
  NO_HOST_MESSAGE,
  NOT_TARGETABLE_MESSAGE,
  effectiveHost,
  sendEndpointToRepeater,
  sendEndpointToScanner,
  targetUnavailableMessage,
} from "./cartographerActions";
import { CaptureFlowDialog } from "./CaptureFlowDialog";
import {
  accessVariesLabel,
  accessVariesTitle,
  endpointKindLabel,
  endpointKindTitle,
  evidenceLabel,
  evidenceTitle,
  formatCount,
  shortAsset,
} from "./cartographerLabels";
import { DiscardedBadge, discardedRowClass } from "./cartographerDiscards";
import { CategoryBadge, DataTable, EmptySection, Notes, RiskBadge, Snippet, TestedMark } from "./cartographerBits";
import { testedBadgeText, testedDetailText, emptyHostText, emptyTestedText } from "./testedText";
import { formatTimestamp } from "../../utils/formatTimestamp";
import { methodChipKind, methodLabel, methodUnknownHint } from "./map/methodLabel";

type EndpointAction = "repeater" | "scanner";

function keyList(label: string, keys: string[]): preact.JSX.Element {
  return (
    <span class="block">
      <span class="text-muted-500">{label}: </span>
      {keys.length > 0 ? (
        <span class="font-mono text-[11px] text-neutral-300">{keys.join(", ")}</span>
      ) : (
        <span class="text-muted-600">—</span>
      )}
    </span>
  );
}

export interface EndpointsSectionProps {
  entries: EndpointEntry[];
  /**
   * Pagination line under the table: how many rows are loaded (`shown`) out of
   * the server's published total (`total`). `total` null/absent (older server,
   * or no counts for this read) shows neither the line nor a Load more button:
   * the client never guesses a total from the rows it holds.
   */
  shown?: number;
  total?: number | null;
  loadingMore?: boolean;
  onLoadMore?: () => void;
  /** The applied tested filter (`undefined` = off), by prop: the section
   *  never reads page state itself. */
  testedFilter?: boolean;
  /** The server's count of tested routes for THIS request without the tested
   *  filter applied (`null`/absent = no data); never a session-wide guess. */
  testedCount?: number | null;
  /** True when NO risk, host, kind nor category filter is applied: the
   *  tested filter alone explains an empty view. */
  testedOnlyFilter?: boolean;
  /** The applied host filter (`undefined` = off): the server matches it
   *  exactly, so an empty view under a partial host names that rule. */
  hostFilter?: string;
  /** A capture landed: the page refreshes the view keeping the applied
   *  filters and the reader's place. */
  onCaptured?: (result: CartographerCaptureResponse) => void;
}

/**
 * Endpoint rows of every kind (`shadow`, `blocked`, `observed`): keys/gates/
 * sinks render as readable words, each badge carries its explanation in the
 * `title`, the raw slice stays behind a details toggle, and the pagination
 * line (how many of the total rows are loaded, plus «Load more») rides at
 * both ends of the table so keyboard users reach it before the rows.
 */
export function EndpointsSection({
  entries,
  shown,
  total,
  loadingMore,
  onLoadMore,
  testedFilter,
  testedCount,
  testedOnlyFilter = false,
  hostFilter,
  onCaptured,
}: EndpointsSectionProps) {
  const [busyKey, setBusyKey] = useState<string | null>(null);
  // The row whose Capture flow dialog is open, keyed by the same row identity
  // the table uses (the dialog names the row by its published values).
  const [captureEntry, setCaptureEntry] = useState<EndpointEntry | null>(null);

  if (entries.length === 0) {
    return (
      <EmptySection
        text={
          emptyHostText(hostFilter) ??
          emptyTestedText({ tested: testedFilter, onlyFilter: Boolean(testedOnlyFilter), testedCount }) ??
          "No endpoints recorded for these filters."
        }
      />
    );
  }

  async function send(entry: EndpointEntry, action: EndpointAction, key: string) {
    setBusyKey(key);
    try {
      if (action === "repeater") await sendEndpointToRepeater(entry);
      else sendEndpointToScanner(entry);
    } finally {
      setBusyKey(null);
    }
  }

  // The pagination line rides at BOTH ends of the table: the copy on top is
  // reached by keyboard right after the filters (tabbing through up to 200
  // rows just to append the next page is the barrier this removes), the copy
  // at the bottom is where a scrolling reader lands. Same line, same button.
  const paginationBar = (announce: boolean) =>
    typeof total === "number" && typeof shown === "number" ? (
      <div
        class={`flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2 text-xs text-neutral-400 ${
          announce ? "border-t border-neutral-800" : "border-b border-neutral-800"
        }`}
        aria-live={announce ? "polite" : undefined}
      >
        <span>
          Showing {formatCount(shown)} of {formatCount(total)}
        </span>
        {shown < total && onLoadMore && (
          <button
            type="button"
            disabled={loadingMore === true}
            onClick={onLoadMore}
            class="rounded-md border border-neutral-700 px-3 py-1 text-xs font-medium text-neutral-300 transition-colors hover:bg-neutral-800 hover:text-neutral-100 disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-primary-200"
          >
            {loadingMore ? "Loading…" : "Load more"}
          </button>
        )}
      </div>
    ) : null;

  return (
    <>
      {paginationBar(false)}
      <DataTable
        headers={["Risk", "Category", "Kind", "Route", "Keys / gates / sinks", "Traffic and tests", "Notes", "Actions"]}
      >
        {entries.map((entry, index) => {
          const rowKey = `${entry.host}${entry.path_template}:${index}`;
          const host = effectiveHost(entry);
          // Server rule (`can_target`): rows without a concrete host stay readable
          // but never build a URL nor trigger active actions.
          const unavailable = targetUnavailableMessage(entry);
          const candidates = Array.isArray(entry.candidate_hosts)
            ? entry.candidate_hosts.filter((candidate) => Boolean(candidate))
            : [];
          const otherCandidates = candidates.filter((candidate) => candidate !== host);
          // The default view hides this row; it is only listed when `Show
          // discarded` is on. The badge carries the word, never color alone.
          const discarded = entry.discarded === true;
          // What the traffic proves about the route, in words; `confirmed`
          // carries no word (the statuses already say it) and a missing field
          // (older server) shows nothing rather than a guess.
          const evidence = evidenceLabel(entry.evidence);
          const buttonCls =
            "rounded border border-primary-700 px-2 py-1 text-[11px] font-medium text-primary-300 transition-colors hover:bg-primary-900/30 hover:text-primary-200 disabled:cursor-not-allowed disabled:opacity-50";
          return (
            <tr key={rowKey} class={`border-t border-neutral-800 align-top${discardedRowClass(discarded)}`}>
              <td class="px-3 py-2">
                <RiskBadge risk={entry.risk} />
              </td>
              <td class="px-3 py-2">
                <CategoryBadge category={entry.category} />
              </td>
              <td class="px-3 py-2">
                <span class="flex flex-col items-start gap-1">
                  <span
                    class={`inline-block whitespace-nowrap rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                      entry.kind === "blocked"
                        ? "bg-red-900/40 text-red-400"
                        : entry.kind === "observed"
                          ? "bg-neutral-800 text-neutral-300"
                          : "bg-blue-900/40 text-blue-400"
                    }`}
                    title={endpointKindTitle(entry.kind)}
                  >
                    {endpointKindLabel(entry.kind)}
                  </span>
                  {entry.access_varies === true && (
                    <span
                      class="inline-block whitespace-nowrap rounded-full border border-warning-700 bg-warning-900/30 px-2 py-0.5 text-[10px] font-semibold text-warning-300"
                      title={accessVariesTitle()}
                    >
                      {accessVariesLabel()}
                    </span>
                  )}
                  {discarded && <DiscardedBadge />}
                </span>
              </td>
              <td class="break-all px-3 py-2">
                <span class={`block font-mono text-[11px] ${discarded ? "text-neutral-300" : "text-neutral-200"}`}>
                  {/* UNKNOWN is not a method word: it reads as discreet text,
                      never a method chip, and the value itself stays untouched
                      (filters and actions still send `entry.method`). */}
                  {methodChipKind(entry.method) === "method" ? (
                    `${methodLabel(entry.method)} `
                  ) : (
                    <span class="text-neutral-400" title={methodUnknownHint()}>
                      {methodLabel(entry.method)}{" "}
                    </span>
                  )}
                  {host}
                  {entry.path_template}
                </span>
                {!host && (
                  <span class="mt-0.5 block text-[10px] text-warning-300" title={NO_HOST_MESSAGE}>
                    No host resolved — cannot build a URL
                  </span>
                )}
                {host && unavailable !== null && (
                  <span
                    class="mt-0.5 block text-[10px] text-warning-300"
                    title={NOT_TARGETABLE_MESSAGE}
                  >
                    Not a concrete destination
                  </span>
                )}
                {otherCandidates.length > 0 && (
                  <span
                    class="mt-0.5 block font-mono text-[10px] text-muted-500"
                    title={`Candidate hosts: ${candidates.join(", ")}`}
                  >
                    candidates: {otherCandidates.join(", ")}
                  </span>
                )}
                {entry.operation_key && (
                  <span class="block font-mono text-[10px] text-muted-500" title={entry.operation_key}>
                    operation: {entry.operation_key}
                  </span>
                )}
                <span class="mt-0.5 block font-mono text-[10px] text-muted-600" title={entry.source_asset}>
                  {shortAsset(entry.source_asset)}
                </span>
              </td>
              <td class="max-w-[220px] px-3 py-2">
                {keyList("Body", entry.body_keys)}
                {keyList("Query", entry.query_keys)}
                {keyList("Gates", entry.required_gates)}
                {keyList("Sinks", entry.sink_tags)}
              </td>
              <td class="px-3 py-2 text-[11px] text-neutral-400">
                {entry.hit_count > 0 ? (
                  <>
                    Seen {entry.hit_count}×
                    {entry.observed_statuses.length > 0 && (
                      <span class="block font-mono text-[10px] text-muted-500">
                        {entry.observed_statuses.join(", ")}
                      </span>
                    )}
                    {evidence && (
                      <span
                        class="mt-1 inline-block rounded bg-neutral-800 px-1.5 py-0.5 text-[10px] text-neutral-300"
                        title={evidenceTitle(entry.evidence)}
                      >
                        {evidence}
                      </span>
                    )}
                  </>
                ) : (
                  <span class="text-neutral-400">
                    {evidence || evidenceLabel("none")}
                  </span>
                )}
                {/* The tested record, when the server has one for this row:
                    the published badge under the traffic, then its readable
                    detail (tools, last answer, date). Never a fake zero. */}
                {entry.tested && (
                  <>
                    <span class="mt-1 flex items-center gap-1 whitespace-nowrap text-[11px] font-medium text-success-300">
                      <TestedMark size={10} />
                      {testedBadgeText(entry.tested, formatCount)}
                    </span>
                    {testedDetailText(entry.tested, formatTimestamp) && (
                      <span class="mt-0.5 block text-[11px] text-neutral-400">
                        {testedDetailText(entry.tested, formatTimestamp)}
                      </span>
                    )}
                  </>
                )}
              </td>
              <td class="max-w-[240px] px-3 py-2">
                <Notes text={entry.semantic_notes} />
                <Snippet text={entry.slice_snippet} />
              </td>
              <td class="px-3 py-2">
                <span class="flex flex-wrap gap-1.5">
                  <button
                    type="button"
                    class={buttonCls}
                    title={unavailable ?? undefined}
                    disabled={unavailable !== null || busyKey === `${rowKey}:repeater`}
                    onClick={() => send(entry, "repeater", `${rowKey}:repeater`)}
                  >
                    Repeater
                  </button>
                  <button
                    type="button"
                    class={buttonCls}
                    title={unavailable ?? undefined}
                    disabled={unavailable !== null || busyKey === `${rowKey}:scanner`}
                    onClick={() => send(entry, "scanner", `${rowKey}:scanner`)}
                  >
                    Scan
                  </button>
                  <button
                    type="button"
                    class={buttonCls}
                    title={unavailable ?? "Send one request and capture the answer"}
                    disabled={unavailable !== null}
                    onClick={() => setCaptureEntry(entry)}
                  >
                    Capture flow
                  </button>
                </span>
              </td>
            </tr>
          );
        })}
      </DataTable>
      {paginationBar(true)}
      {captureEntry && (
        <CaptureFlowDialog
          entry={captureEntry}
          onCaptured={onCaptured}
          onClose={() => setCaptureEntry(null)}
        />
      )}
    </>
  );
}