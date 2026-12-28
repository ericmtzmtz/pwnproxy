/**
 * The discard pieces of the cartographer page: the "N discarded endpoints" line with
 * the single `Show discarded` switch (it drives the whole map read, so the
 * Endpoints and Ghost Fields tabs share the same state), the per-row
 * `Discarded` badge and the banner for agent proposals waiting for a person's
 * decision. Presentation only: what is discarded and how many comes from the
 * server, and a missing field or `null` is never painted as a zero.
 */
import type { CartographerMapResponse } from "@/api/cartographer/types";
import { HiddenEndpointsNotice } from "./cartographerBits";
import { testedNotes } from "./testedText";
import { formatTimestamp } from "../../utils/formatTimestamp";

export interface DiscardedNoticeProps {
  /** Rows of this tab the server marks as discarded; `null`/absent means no data. */
  count?: number | null;
  /**
   * Endpoints only: of `count`, how many are new since the decision. `null`
   * is "unknown" (never a 0); absent on an older server renders nothing.
   */
  newCount?: number | null;
  /** Noun phrase after the number: "discarded endpoint" / "discarded endpoints". */
  singular: string;
  plural: string;
  includeDiscarded: boolean;
  onToggle: (next: boolean) => void;
  busy?: boolean;
}

/** "3 new since the decision" or "new since the decision: unknown"; nothing otherwise. */
function newSinceText(newCount: number | null | undefined): string | null {
  if (newCount === null) return "new since the decision: unknown";
  if (typeof newCount !== "number" || newCount <= 0) return null;
  return `${newCount} new since the decision`;
}

/**
 * "How many rows are left out" line plus the `Show discarded` switch. Nothing
 * renders without data, nor with 0 and the switch off; with the switch on the
 * line stays so the switch can be turned off again.
 */
export function DiscardedNotice({
  count,
  newCount,
  singular,
  plural,
  includeDiscarded,
  onToggle,
  busy = false,
}: DiscardedNoticeProps) {
  if (typeof count !== "number") return null;
  if (count === 0 && !includeDiscarded) return null;
  const headline = count === 0 ? `No ${plural}` : `${count} ${count === 1 ? singular : plural}`;
  const since = count > 0 ? newSinceText(newCount) : null;
  return (
    <div class="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-neutral-800 px-3 py-2 text-xs text-neutral-400">
      <span>
        {headline}
        {since && <span class="ml-1.5">· {since}</span>}
      </span>
      <label class="ml-auto flex cursor-pointer items-center gap-1.5 whitespace-nowrap text-neutral-300">
        <input
          type="checkbox"
          class="h-3.5 w-3.5 cursor-pointer accent-primary-500"
          checked={includeDiscarded}
          disabled={busy}
          onChange={(event) => onToggle((event.target as HTMLInputElement).checked)}
        />
        Show discarded
      </label>
    </div>
  );
}

export interface MapNoticesProps {
  /** Only the Endpoints and Ghost Fields tabs hide anything; others get nothing. */
  tab: string;
  map: CartographerMapResponse;
  /** The applied tested filter (`undefined` = off): the recording-window
   *  note only speaks under a filter. */
  tested?: boolean;
  includeHidden: boolean;
  includeDiscarded: boolean;
  onToggleHidden: (next: boolean) => void;
  onToggleDiscarded: (next: boolean) => void;
  busy?: boolean;
}

/** The same look as the neighbouring notice lines: one line per caveat. */
function TestedNotesNotice({ notes }: { notes: string[] }) {
  if (notes.length === 0) return null;
  return (
    <div class="border-b border-neutral-800 px-3 py-2 text-xs text-neutral-400">
      {notes.map((note) => (
        <p key={note}>{note}</p>
      ))}
    </div>
  );
}

/** The notices under the filter bar, per tab, wired to the two switches. */
export function MapNotices({
  tab,
  map,
  tested,
  includeHidden,
  includeDiscarded,
  onToggleHidden,
  onToggleDiscarded,
  busy = false,
}: MapNoticesProps) {
  if (tab === "endpoints") {
    return (
      <>
        <HiddenEndpointsNotice
          counts={map.category_counts}
          includeHidden={includeHidden}
          onToggle={onToggleHidden}
          busy={busy}
        />
        <DiscardedNotice
          count={map.discarded_count}
          newCount={map.discarded_new_count}
          singular="discarded endpoint"
          plural="discarded endpoints"
          includeDiscarded={includeDiscarded}
          onToggle={onToggleDiscarded}
          busy={busy}
        />
        <TestedNotesNotice
          notes={testedNotes(
            { tested, testedSince: map.tested_since, truncated: map.tested_truncated },
            formatTimestamp,
          )}
        />
      </>
    );
  }
  if (tab === "ghost_fields") {
    return (
      <DiscardedNotice
        count={map.discarded_ghost_fields_count}
        singular="discarded ghost field"
        plural="discarded ghost fields"
        includeDiscarded={includeDiscarded}
        onToggle={onToggleDiscarded}
        busy={busy}
      />
    );
  }
  return null;
}

/** Row classes for a discarded row: a darker row, never dimmer text (keeps AA). */
export function discardedRowClass(discarded: boolean): string {
  return discarded ? " bg-neutral-950/40" : "";
}

/** Text badge (never color alone) for a row an active discard hides. */
export function DiscardedBadge() {
  return (
    <span
      class="inline-block whitespace-nowrap rounded-full border border-neutral-600 bg-neutral-800 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-neutral-300"
      title="Hidden by an active discard branch"
    >
      Discarded
    </span>
  );
}

/**
 * Proposals an agent left waiting for a person's decision. `count` is
 * `counts.proposed` from `GET /cartographer/discards`; nothing renders at 0 or
 * without data, and the caller drops it when the request fails. `onJump`
 * (when given) adds the button that opens the next pending proposal on the
 * map; the CLI command line stays beside it.
 */
export function PendingDiscardsNotice({ count, onJump }: { count: number | null; onJump?: () => void }) {
  if (count === null || count <= 0) return null;
  const one = count === 1;
  return (
    <div
      class="rounded-md border border-warning-800 bg-warning-900/20 px-3 py-2 text-xs text-warning-300"
      role="status"
    >
      <p>
        {count} discard{one ? "" : "s"} proposed by an agent {one ? "is" : "are"} waiting for your decision
      </p>
      {onJump && (
        <p class="mt-1">
          <button
            type="button"
            class="rounded border border-warning-700 bg-neutral-950 px-2 py-1 text-[11px] font-semibold text-warning-200 hover:bg-warning-900/40 focus-visible:outline-2 focus-visible:outline-primary-200"
            onClick={onJump}
          >
            Show next proposal
          </button>
        </p>
      )}
      <p class="mt-1">
        <code class="rounded bg-neutral-950 px-1.5 py-0.5 font-mono text-[11px] text-neutral-200">
          pwnproxy cartographer discards list --status proposed
        </code>
      </p>
    </div>
  );
}
