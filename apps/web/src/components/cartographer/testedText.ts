/**
 * Pure text rules for the session's tested-route signal: every visible line
 * about "what was probed" comes from here, so cards, panels and notices all
 * say the same thing. The server owns the numbers (`tested_count`, the row's
 * `tested` record); this module only words them. Formatters are parameters
 * (number, date) so the module stays dependency-free and testable under
 * `node --test` (type-only imports allowed).
 */
import type { CartographerTestedInfo } from "../../api/cartographer/types";

/** The applied filter value when one is on: true = tested, false = not tested yet. */
export type TestedFilter = boolean;

/** Counts a card or panel shows: the rows in view plus, optionally, the
 *  server's count of tested routes for THAT SAME node/request — the request
 *  WITHOUT the tested filter applied (never a session-wide guess). */
export interface TestedCounts {
  endpoint_count: number;
  tested_count?: number | null;
}

/** The three pieces of a group/host/branch/route count line. `percent` is an
 *  integer 0-100 or null (divisor zero / no data): never rounded to 0 while
 *  something IS tested, never 100 while something is missing. */
export interface TestedLine {
  lead: string;
  tail: string | null;
  percent: number | null;
}

/** Integer percentage that obeys the boundary rule above. Null on divisor 0. */
function testedPercent(tested: number, total: number): number | null {
  if (total <= 0) return null;
  let pct = Math.round((tested / total) * 100);
  if (pct > 100) pct = 100;
  if (pct < 0) pct = 0;
  if (tested > 0 && pct < 1) pct = 1;
  if (tested < total && pct === 100) pct = 99;
  return pct;
}

/** Pluralized noun phrase through the caller's number formatter: every
 *  printed number goes through `format`, so none escapes as a raw digit run. */
function plural(count: number, word: string, format: (value: number) => string): string {
  return `${format(count)} ${word}${count === 1 ? "" : "s"}`;
}

/**
 * The count line of one card. Without a filter: «71 routes · 11 tested» with
 * the overall percent. With `tested=false`: «60 not tested · 11 tested» with
 * the percent of the whole (not-tested + tested). With `tested=true` the
 * visible rows ARE the tested ones: «11 tested», no tail, no bar. A missing
 * or null `tested_count` (older server) never paints a fake zero: only the
 * plain route count.
 */
export function testedLine(
  counts: TestedCounts,
  tested: TestedFilter | undefined,
  format: (value: number) => string,
): TestedLine {
  const total = counts.endpoint_count;
  const testedCount = typeof counts.tested_count === "number" ? counts.tested_count : null;
  if (testedCount === null) {
    return { lead: plural(total, "route", format), tail: null, percent: null };
  }
  if (tested === false) {
    return {
      lead: `${format(total)} not tested`,
      tail: `${format(testedCount)} tested`,
      percent: testedPercent(testedCount, total + testedCount),
    };
  }
  if (tested === true) {
    return { lead: `${format(total)} tested`, tail: null, percent: null };
  }
  return {
    lead: plural(total, "route", format),
    tail: `${format(testedCount)} tested`,
    percent: testedPercent(testedCount, total),
  };
}

/** The two pieces of the session card's line: `tail` is null when there is no
 *  tested data or the `tested=true` filter shows only the tested routes. */
export interface SessionLine {
  lead: string;
  tail: string | null;
}

/**
 * The session card's line. Singular with 1 everywhere. A null/absent
 * `testedCount` means an older server that ignored the filter too: what is on
 * screen is then simply every visible route, and the line never mentions
 * testing under ANY filter.
 */
export function sessionLine(
  visible: number,
  testedCount: number | null | undefined,
  tested: TestedFilter | undefined,
  format: (value: number) => string,
): SessionLine {
  const known = typeof testedCount === "number";
  if (!known) {
    return { lead: plural(visible, "visible route", format), tail: null };
  }
  const count = testedCount as number;
  if (tested === true) {
    return { lead: `${format(visible)} tested ${visible === 1 ? "route" : "routes"}`, tail: null };
  }
  if (tested === false) {
    return {
      lead: `${format(visible)} ${visible === 1 ? "route" : "routes"} not tested yet`,
      tail: `${format(count)} tested`,
    };
  }
  return { lead: plural(visible, "visible route", format), tail: `${format(count)} tested` };
}

/**
 * The badge text of one tested row: «Tested × 7». Never the word "sends" —
 * the record says what was answered, nothing about how it was sent. Null
 * when there is no record.
 */
export function testedBadgeText(info: CartographerTestedInfo | null | undefined, format: (value: number) => string): string | null {
  if (!info) return null;
  return `Tested × ${format(info.count)}`;
}

/**
 * The readable detail under a tested badge: tools, last answer status and
 * date, joined with dots; each missing piece drops out («scan, repeater ·
 * last 500 · <date>»). Null when nothing remains.
 */
export function testedDetailText(
  info: CartographerTestedInfo | null | undefined,
  formatDate: (ts: string) => string,
): string | null {
  if (!info) return null;
  const parts: string[] = [];
  if (Array.isArray(info.tools) && info.tools.length > 0) parts.push(info.tools.join(", "));
  if (typeof info.last_status === "number" && info.last_status !== 0) parts.push(`last ${info.last_status}`);
  if (info.last_at) parts.push(formatDate(info.last_at));
  return parts.length > 0 ? parts.join(" · ") : null;
}

/**
 * The gone-view notice: it appears when the branch or the route being looked
 * at (or opened) is no longer in the view after a reload. Under a tested
 * filter the second sentence quotes which setting drops exactly those rows —
 * it explains THIS disappearance, it does not claim the filter emptied the
 * whole view.
 */
export function goneText(what: "branch" | "route", tested: TestedFilter | undefined): string {
  const branch = what === "branch";
  const base = branch ? "That branch is no longer in the view." : "This route is no longer in the view.";
  if (tested === false) {
    return branch
      ? `${base} “Not tested yet” hides the branches where every route is already tested.`
      : `${base} “Not tested yet” hides the routes that are already tested.`;
  }
  if (tested === true) {
    return branch
      ? `${base} “Tested” hides the branches where no route has been tested yet.`
      : `${base} “Tested” hides the routes that have not been tested yet.`;
  }
  return base;
}

/** What the empty-state needs to know: the filter, whether it is the ONLY
 *  filter applied, and the server's tested-route count for the SAME request
 *  without the tested filter (never a session-wide guess). */
export interface EmptyTestedContext {
  tested: TestedFilter | undefined;
  /** True when NO risk, host, kind nor category filter is applied: the
   *  tested filter alone explains the emptiness. */
  onlyFilter: boolean;
  testedCount?: number | null;
}

/**
 * The empty-view sentence the tested filter earns, or null to keep the plain
 * «No routes match the current filters.» `false` needs proof: at least one
 * tested route exists (otherwise there really are none anywhere).
 */
/**
 * The empty-view sentence a host filter earns, or null when no host filter
 * is applied. The server matches the host filter exactly (the row's `host`
 * or one of its `candidate_hosts`), so a partial host matches nothing and
 * an unexplained empty list reads as missing data: name the value and say
 * why it matched nothing.
 */
export function emptyHostText(host: string | undefined | null): string | null {
  if (!host) return null;
  return `No endpoints match the host filter “${host}”. The host filter matches a full host exactly — a partial host matches nothing.`;
}

export function emptyTestedText(context: EmptyTestedContext): string | null {
  const { tested, onlyFilter, testedCount } = context;
  if (tested === false && onlyFilter && typeof testedCount === "number" && testedCount > 0) {
    return "Every visible route has already been tested.";
  }
  if (tested === true && onlyFilter) {
    return "No visible route has been tested yet.";
  }
  return null;
}

/** What the notes need: the filter and the envelope's two fields. */
export interface TestedNotesInput {
  tested: TestedFilter | undefined;
  testedSince?: string | null;
  truncated?: boolean | null;
}

/**
 * Caveats printed beside the tested marks. The recording window matters only
 * under a filter (it tells why a route looks untested); a truncated tally
 * always warns, filter or not.
 */
export function testedNotes(
  input: TestedNotesInput,
  formatDate: (ts: string) => string,
): string[] {
  const notes: string[] = [];
  if (input.tested !== undefined && input.testedSince) {
    notes.push(`Tests are recorded since ${formatDate(input.testedSince)}, so anything sent before that is not marked.`);
  }
  if (input.truncated === true) {
    notes.push("Some tests could not be recorded, so a route without the mark may have been tested.");
  }
  return notes;
}
