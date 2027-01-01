/** @jsxImportSource preact */
import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import { getRunCoverage, getRunMetrics } from "@/api/pwnagent/insights/calls";
import type { RoleMetrics, RunCoverage, RunMetrics } from "@/api/pwnagent/insights/types";
import { BTN } from "./agentsUi";
import { errorMessage } from "./agentsState";
import { specialistName, type RoleNameMap } from "./boardModel";
import {
  NO_DATA,
  PROPOSAL_COLUMNS,
  costText,
  costUnknownNote,
  costUnknownNoteTitle,
  coverageHeadline,
  gapRows,
  gapsShowingNote,
  proposalCells,
  reviewCells,
  sortedRoles,
  visibleTaskCells,
  visibleTaskColumns,
  type TaskColumn,
} from "./insightsModel";

export interface RunInsightsProps {
  /** Run whose coverage and metrics are shown; changing it discards the previous answer. */
  runId: string;
  /** Catalog display names by role key (`listAgents`), like `specialistName`. */
  roleNames?: RoleNameMap;
}

/** One read's own state: the answer, whether it is in flight and the failure. */
interface ReadState<T> {
  data: T | null;
  loading: boolean;
  error: string | null;
}

const EMPTY = { data: null, loading: true, error: null };

/**
 * Coverage tab of the Agents bottom drawer: the run's host coverage and its
 * per-role metrics, both computed by the server (`GET /pwnagent/coverage` and
 * `GET /pwnagent/metrics`, board contract sections 4 and 5).
 *
 * The two reads are independent: each has its own state and its own Retry, so
 * a refusal of one never hides the answer of the other, and a failed reload
 * keeps the last answer on screen. A late answer from a previous run (or an
 * unmounted component) is dropped, never painted over the current one.
 *
 * Mounted only while the tab is open: nothing is requested with the tab closed,
 * and there is no polling — opening the tab and the Refresh button are the
 * only triggers.
 */
export function RunInsights({ runId, roleNames }: RunInsightsProps) {
  const [coverage, setCoverage] = useState<ReadState<RunCoverage>>(EMPTY);
  const [metrics, setMetrics] = useState<ReadState<RunMetrics>>(EMPTY);
  const coverageSeq = useRef(0);
  const metricsSeq = useRef(0);
  const alive = useRef(true);

  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
      coverageSeq.current += 1;
      metricsSeq.current += 1;
    };
  }, []);

  const loadCoverage = useCallback((): void => {
    const seq = ++coverageSeq.current;
    setCoverage((prev) => ({ ...prev, loading: true, error: null }));
    getRunCoverage(runId)
      .then((data) => {
        if (!alive.current || seq !== coverageSeq.current) return;
        setCoverage({ data, loading: false, error: null });
      })
      .catch((err: unknown) => {
        if (!alive.current || seq !== coverageSeq.current) return;
        // Keep the last good answer; only say the reload failed.
        setCoverage((prev) => ({
          data: prev.data,
          loading: false,
          error: errorMessage(err, "Failed to load coverage."),
        }));
      });
  }, [runId]);

  const loadMetrics = useCallback((): void => {
    const seq = ++metricsSeq.current;
    setMetrics((prev) => ({ ...prev, loading: true, error: null }));
    getRunMetrics(runId)
      .then((data) => {
        if (!alive.current || seq !== metricsSeq.current) return;
        setMetrics({ data, loading: false, error: null });
      })
      .catch((err: unknown) => {
        if (!alive.current || seq !== metricsSeq.current) return;
        setMetrics((prev) => ({
          data: prev.data,
          loading: false,
          error: errorMessage(err, "Failed to load metrics."),
        }));
      });
  }, [runId]);

  // Open the tab (mount) and a change of run: discard what came from the
  // previous run and read both blocks again, each on its own.
  useEffect(() => {
    coverageSeq.current += 1;
    metricsSeq.current += 1;
    setCoverage(EMPTY);
    setMetrics(EMPTY);
    loadCoverage();
    loadMetrics();
    return () => {
      coverageSeq.current += 1;
      metricsSeq.current += 1;
    };
  }, [runId, loadCoverage, loadMetrics]);

  const refresh = (): void => {
    loadCoverage();
    loadMetrics();
  };

  const busy = coverage.loading || metrics.loading;

  return (
    <div class="flex min-h-0 flex-1 flex-col overflow-hidden">
      <div class="flex flex-none items-center gap-2 border-b border-neutral-800 px-3 py-1.5">
        <p class="text-xs font-medium text-neutral-300">Coverage and metrics of this run</p>
        <button
          type="button"
          class={`${BTN} ml-auto`}
          onClick={refresh}
          disabled={busy}
        >
          Refresh
        </button>
      </div>
      <div class="@container flex min-h-0 flex-1 flex-col overflow-y-auto p-3">
        {/*
          One column by default; side by side once the drawer itself is at
          least 960 px wide (container query, not the viewport): gaps keep a
          fixed 240 px and the metrics table takes the rest. The table has 16
          columns (Role, 7 or 8 task counters, Cost, Reviewed, Refuted, 5
          proposal counters), so the gap list leaves it the room to fit.
        */}
        <div class="grid min-h-0 flex-1 grid-cols-1 gap-3 @[960px]:grid-cols-[240px_minmax(0,1fr)]">
          <CoveragePanel state={coverage} onRetry={loadCoverage} />
          <MetricsPanel state={metrics} roleNames={roleNames} onRetry={loadMetrics} />
        </div>
      </div>
    </div>
  );
}

function PanelError({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <div
      role="alert"
      class="flex flex-wrap items-center gap-2 rounded-lg border border-danger-800 bg-danger-900/20 px-3 py-2 text-xs text-danger-300"
    >
      <span class="min-w-0 flex-1 break-words">{message}</span>
      <button type="button" class={BTN} onClick={onRetry}>
        Retry
      </button>
    </div>
  );
}

function CoveragePanel({
  state,
  onRetry,
}: {
  state: ReadState<RunCoverage>;
  onRetry: () => void;
}) {
  const coverage = state.data;
  return (
    <section class="flex min-h-0 min-w-0 flex-col gap-2" aria-label="Host coverage">
      {state.error !== null && <PanelError message={state.error} onRetry={onRetry} />}
      {coverage === null ? (
        state.loading ? (
          <p class="text-xs text-neutral-400">Loading coverage…</p>
        ) : state.error === null ? (
          <p class="text-xs text-neutral-400">{NO_DATA}</p>
        ) : null
      ) : !coverage.available ? (
        <p class="text-xs text-neutral-400">
          Coverage is not available: {coverage.reason ?? NO_DATA}
        </p>
      ) : (
        <>
          <p class="text-sm font-medium text-neutral-50">{coverageHeadline(coverage)}</p>
          <GapList coverage={coverage} />
        </>
      )}
    </section>
  );
}

function GapList({ coverage }: { coverage: RunCoverage }) {
  const rows = gapRows(coverage);
  const note = gapsShowingNote(coverage);
  if (rows.length === 0) {
    return <p class="text-xs text-neutral-400">No gaps in this run.</p>;
  }
  return (
    <>
      <h3 class="text-xs font-medium text-neutral-300">Gaps ({coverage.gaps_total ?? rows.length})</h3>
      <div
        role="region"
        tabIndex={0}
        aria-label="Host gaps"
        data-gap-list="true"
        class={`${SCROLL_REGION} min-h-0 overflow-y-auto rounded-md border border-neutral-800`}
      >
        <ul>
          {rows.map((gap, index) => (
            <li
              key={`${gap.host}-${index}`}
              class="flex min-w-0 flex-wrap items-baseline gap-x-2 gap-y-0.5 border-b border-neutral-800 px-2 py-1 text-xs last:border-b-0"
            >
              <span class="min-w-0 truncate text-neutral-100" title={gap.host}>
                {gap.host === "" ? NO_DATA : gap.host}
              </span>
              <span class="ml-auto min-w-0 max-w-full whitespace-normal break-words text-right text-muted-500">
                {gap.reason}
              </span>
            </li>
          ))}
        </ul>
      </div>
      {note !== null && <p class="text-[11px] text-muted-500">{note}</p>}
    </>
  );
}

function MetricsPanel({
  state,
  roleNames,
  onRetry,
}: {
  state: ReadState<RunMetrics>;
  roleNames?: RoleNameMap;
  onRetry: () => void;
}) {
  const metrics = state.data;
  const nameOf = (role: string): string => specialistName(role, roleNames);
  const rows = metrics === null ? [] : sortedRoles(metrics, nameOf);
  const taskColumns: ReadonlyArray<TaskColumn> = metrics === null ? [] : visibleTaskColumns(metrics);
  return (
    <section class="flex min-h-0 min-w-0 flex-col gap-2" aria-label="Metrics per role">
      {state.error !== null && <PanelError message={state.error} onRetry={onRetry} />}
      {metrics === null ? (
        state.loading ? (
          <p class="text-xs text-neutral-400">Loading metrics…</p>
        ) : state.error === null ? (
          <p class="text-xs text-neutral-400">{NO_DATA}</p>
        ) : null
      ) : rows.length === 0 ? (
        <p class="text-xs text-neutral-400">No role worked, reviewed or proposed a task in this run.</p>
      ) : (
        <div
          role="region"
          tabIndex={0}
          aria-label="Metrics per role table"
          class={`${SCROLL_REGION} min-h-0 overflow-auto rounded-md border border-neutral-800`}
        >
          <table class="w-max min-w-full border-collapse text-xs">
            <caption class="px-1.5 py-1 text-left text-[11px] text-muted-500">
              Tasks, cost, reviews and proposals per role in this run. A covered host only
              means it has a finished task.
            </caption>
            {/*
              16 columns: Role (1) + task counters (7, or 8 with Unknown) +
              Cost (1) + Reviewed (1) + Refuted (1) + proposal counters (5).
              The bare `<col>`s below match that order one by one.
            */}
            <colgroup>
              <col class="w-28" />
              {taskColumns.map((column) => (
                <col key={column.key} />
              ))}
              <col />
              <col />
              <col />
              {PROPOSAL_COLUMNS.map((column) => (
                <col key={column.key} />
              ))}
            </colgroup>
            <thead class="sticky top-0 z-20 bg-neutral-900">
              <tr class="border-b border-neutral-700">
                <th
                  scope="col"
                  rowSpan={2}
                  class={`${TH_LEFT} sticky left-0 z-30 w-28 bg-neutral-900 align-middle`}
                >
                  Role
                </th>
                <th
                  scope="colgroup"
                  colSpan={taskColumns.length}
                  class={`${GROUP_HEAD} ${GROUP_START}`}
                >
                  Tasks
                </th>
                {/*
                  Cost spans both header rows: it is the only column of its
                  group, so its name appears once, never twice. It is sticky
                  by itself because the sticky header row it would inherit
                  from only covers the first header row.
                */}
                <th
                  scope="col"
                  rowSpan={2}
                  class={`${TH_NUM} ${GROUP_START} sticky top-0 z-20 bg-neutral-900 align-middle`}
                >
                  Cost
                </th>
                <th scope="colgroup" colSpan={2} class={`${GROUP_HEAD} ${GROUP_START}`}>Reviews</th>
                <th scope="colgroup" colSpan={PROPOSAL_COLUMNS.length} class={`${GROUP_HEAD} ${GROUP_START}`}>
                  Proposals
                </th>
              </tr>
              {/*
                No `whitespace-nowrap` here: a header may break onto two lines
                at its own space when the drawer narrows, while a single-word
                label ("Candidate") still wants its own width and the data
                cells below it keep the numbers on one line.
              */}
              <tr>
                {taskColumns.map((column, index) => (
                  <th
                    key={column.key}
                    scope="col"
                    class={index === 0 ? `${TH_NUM} ${GROUP_START}` : TH_NUM}
                    title={column.hint}
                  >
                    {column.label}
                  </th>
                ))}
                <th scope="col" class={`${TH_NUM} ${GROUP_START}`}>Reviewed</th>
                <th scope="col" class={TH_NUM}>Refuted</th>
                {PROPOSAL_COLUMNS.map((column, index) => (
                  <th
                    key={column.key}
                    scope="col"
                    class={index === 0 ? `${TH_NUM} ${GROUP_START}` : TH_NUM}
                    title={column.hint}
                  >
                    {column.label}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <RoleRow
                  key={row.role}
                  row={row}
                  name={nameOf(row.role)}
                  taskColumns={taskColumns}
                />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function RoleRow({
  row,
  name,
  taskColumns,
}: {
  row: RoleMetrics;
  name: string;
  taskColumns: ReadonlyArray<TaskColumn>;
}) {
  const tasks = visibleTaskCells(row.tasks, taskColumns);
  const proposals = proposalCells(row.proposals);
  const review = reviewCells(row);
  const unknownNote = costUnknownNote(row.cost_unknown_calls);
  const unknownTitle = costUnknownNoteTitle(row.cost_unknown_calls);
  return (
    <tr class="border-t border-neutral-800">
      <th
        scope="row"
        class={`${TH_LEFT} sticky left-0 z-10 w-28 bg-neutral-950 py-1 font-medium normal-case tracking-normal text-neutral-100`}
        title={name}
      >
        <span class="block break-words">{name}</span>
      </th>
      {tasks.map((cell, index) => (
        <td
          key={taskColumns[index].key}
          class={index === 0 ? `${tdClass(cell)} ${GROUP_START}` : tdClass(cell)}
        >
          {cell.text}
        </td>
      ))}
      <td class={`${NUM_TD} ${GROUP_START} text-neutral-100`}>
        {costText(row.cost)}
        {unknownNote !== null && unknownTitle !== null && (
          <>
            <span
              class="block text-[10.5px] text-muted-600"
              aria-hidden="true"
              title={unknownTitle}
            >
              {unknownNote}
            </span>
            <span class="sr-only">{unknownTitle}</span>
          </>
        )}
      </td>
      <td class={`${tdClass(review.reviewed)} ${GROUP_START}`}>{review.reviewed.text}</td>
      <td class={tdClass(review.refuted)}>{review.refutedWithPercent}</td>
      {proposals.map((cell, index) => (
        <td
          key={PROPOSAL_COLUMNS[index].key}
          class={index === 0 ? `${tdClass(cell)} ${GROUP_START}` : tdClass(cell)}
        >
          {cell.text}
        </td>
      ))}
    </tr>
  );
}

function tdClass(cell: { zero: boolean; missing: boolean }): string {
  if (cell.missing) return `${NUM_TD} text-muted-500`;
  if (cell.zero) return `${NUM_TD} text-muted-600`;
  return `${NUM_TD} text-neutral-100`;
}

/** A scrollable region reachable with Tab (the keyboard can scroll it with the arrows). */
const SCROLL_REGION = "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400";
/**
 * A table group label of the first header row ("Tasks", "Cost", "Reviews",
 * "Proposals"). No uppercase and no tracking: the group name sits in one
 * line, spans its own columns and names the group by itself.
 */
const GROUP_HEAD =
  "whitespace-nowrap px-1 py-1 text-left text-[10.5px] font-semibold text-neutral-400";
/** A thin vertical divider at the first column of a group. */
const GROUP_START = "border-l border-neutral-700";
/**
 * A header cell: sentence case (no uppercase, no tracking), `font-normal` and
 * 10.5 px tabular figures so the 16 columns fit in ~860 px, aligned like the
 * numbers below it (`text-right` for counters, `text-left` only for Role) and
 * `align-middle` so every cell of a row shares one line. It may wrap onto two
 * lines at its own space when a column is tight.
 */
const TH_LEFT = "px-1 py-1 text-left align-middle text-[10.5px] font-normal leading-tight tabular-nums text-neutral-400";
const TH_NUM = `${TH_LEFT} text-right`;
const NUM_TD = "whitespace-nowrap px-1 py-1 text-right tabular-nums";
