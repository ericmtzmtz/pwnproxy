/** @jsxImportSource preact */
import type { RunNextAttemptView, RunUsageRow } from "./runUsageModel";
import type { RunUsageData } from "./runState";
import { countdownText } from "./runUsageModel";
import { useNow } from "./useNow";

/**
 * Where a usage bar turns from the neutral fill to the warning one: four
 * fifths of the limit. Reaching the limit itself is still a warning, never an
 * error: hitting a limit PAUSES the run, it did not fail (no red here).
 */
export const USAGE_WARNING_RATIO = 0.8;

const METER_NEUTRAL = "bg-primary-500";
const METER_WARNING = "bg-warning-500";

/** The fill class of a usage bar: warning from `USAGE_WARNING_RATIO` up, neutral below. */
export function usageMeterClass(ratio: number): string {
  return ratio >= USAGE_WARNING_RATIO ? METER_WARNING : METER_NEUTRAL;
}

/**
 * The measured figure and its limit as one line: "$1.25 of $5.00", "$1.25"
 * with no limit, and "Not measured · limit $5.00" when the server published a
 * limit but no figure (reading "Not measured of $5.00" would be wrong: there
 * is no measurement to compare).
 */
export function usageRowText(row: Pick<RunUsageRow, "usedText" | "limitText">): string {
  if (row.limitText === null) return row.usedText;
  if (row.usedText === "Not measured") return `Not measured · limit ${row.limitText}`;
  return `${row.usedText} of ${row.limitText}`;
}

export interface RunUsagePanelProps {
  usage: RunUsageData;
  /** The run's own mode in words ("Ask me", "YOLO"…), shown next to the title; null hides it. */
  modeLabel: string | null;
  /** The next attempt as data (`runUsageModel.nextAttemptView`); null prints nothing. */
  nextAttempt: RunNextAttemptView | null;
}

/**
 * Body of the run state dialog's "Usage and limits" panel: the five rows read
 * off `run.autonomy` (`runUsageModel.usageRows`), each with its figure and,
 * only when the server published both a figure and a limit, a bar whose
 * `aria-valuetext` IS that figure's text. "Not measured" prints in grey and
 * gets no bar — a missing figure is never a zero.
 *
 * Tokens only (`style.css`); the bar is neutral until 80 % of the limit, and
 * from there (the limit itself included) it turns to the warning token — a
 * reached limit pauses the run, so it is never painted as a failure.
 */
export function RunUsagePanel({ usage, modeLabel, nextAttempt }: RunUsagePanelProps) {
  return (
    <section class="mt-4 border-t border-neutral-800 pt-3" data-run-usage="true" aria-label="Usage and limits">
      <div class="flex flex-wrap items-baseline gap-x-2">
        <h3 class="text-xs font-semibold text-neutral-100">Usage and limits</h3>
        {modeLabel !== null && (
          <span class="text-xs text-muted-500" data-run-usage-mode="true">
            {modeLabel}
          </span>
        )}
      </div>
      <ul class="mt-2 flex flex-col gap-2 text-xs">
        {usage.rows.map((row) => (
          <li key={row.key} data-run-usage-row={row.key}>
            <div class="flex items-baseline justify-between gap-3">
              <span class="text-muted-500">{row.label}</span>
              <span
                class={row.usedText === "Not measured" ? "text-neutral-400" : "text-neutral-100"}
                data-run-usage-figure={row.key}
              >
                {usageRowText(row)}
              </span>
            </div>
            {row.ratio !== null && (
              <div
                class="mt-1 h-1.5 overflow-hidden rounded bg-neutral-800"
                role="progressbar"
                aria-label={`${row.label} used`}
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={Math.round(row.ratio * 100)}
                aria-valuetext={usageRowText(row)}
                data-run-usage-meter={row.key}
                data-run-usage-tone={row.ratio >= USAGE_WARNING_RATIO ? "warning" : "neutral"}
              >
                <div
                  class={`h-full rounded ${usageMeterClass(row.ratio)}`}
                  style={{ width: `${row.ratio * 100}%` }}
                />
              </div>
            )}
            {row.key === "cost_usd" && usage.unknownCostNote !== null && (
              <p class="mt-1 break-words text-[11px] text-neutral-400" data-run-usage-cost-note="true">
                {usage.unknownCostNote}
              </p>
            )}
            {row.key === "requests_per_host" && (row.hosts?.length ?? 0) > 1 && (
              <details class="mt-1" data-run-usage-hosts="true">
                <summary class="cursor-pointer text-[11px] text-muted-500">
                  {`${(row.hosts ?? []).length} hosts`}
                </summary>
                <ul class="mt-1 flex flex-col gap-1 text-[11px]">
                  {(row.hosts ?? []).map((entry) => (
                    <li
                      key={entry.host}
                      class="flex items-baseline justify-between gap-2"
                      data-run-usage-host={entry.host}
                    >
                      <span class="min-w-0 break-words text-neutral-300 [overflow-wrap:anywhere]">
                        {entry.host}
                      </span>
                      <span class="flex flex-none items-baseline gap-1.5">
                        <span class="text-neutral-300">{entry.sent === null ? "Not measured" : entry.sent}</span>
                        {entry.exhausted && (
                          <span class="text-warning-300" data-run-usage-host-exhausted="true">
                            Exhausted
                          </span>
                        )}
                      </span>
                    </li>
                  ))}
                </ul>
              </details>
            )}
          </li>
        ))}
      </ul>
      {nextAttempt !== null && <NextAttemptLine nextAttempt={nextAttempt} />}
    </section>
  );
}

/**
 * The next attempt inside the dialog: the title and its countdown with the
 * attempt number ("Retrying in 45s · Attempt 2 of 5") and the server's own
 * reason verbatim underneath (plain text, even when it carries HTML).
 *
 * This LEAF is the only one that reads the clock (`useNow`), and only while
 * there is an instant to count down to: a tick re-renders this line alone,
 * never the dialog or the page. The countdown is NOT a live region: a screen
 * reader is not told a new number every second.
 */
function NextAttemptLine({ nextAttempt }: { nextAttempt: RunNextAttemptView }) {
  const ticking = nextAttempt.at !== null;
  const nowMs = useNow(ticking);
  const countdown = ticking ? countdownText(nextAttempt.at, nowMs) : null;
  // "Retrying in 45s" — the countdown text already starts with "in".
  const head = countdown === null ? nextAttempt.title : `${nextAttempt.title} ${countdown}`;
  const parts = nextAttempt.attemptText === null ? [head] : [head, nextAttempt.attemptText];
  return (
    <div class="mt-3 border-t border-neutral-800 pt-3 text-xs" data-run-next-attempt="true">
      <p class="text-neutral-100">{parts.join(" · ")}</p>
      {nextAttempt.reason !== null && (
        <p class="mt-1 break-words text-[11px] text-neutral-400" data-run-next-attempt-reason="true">
          {nextAttempt.reason}
        </p>
      )}
    </div>
  );
}
