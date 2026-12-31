/** @jsxImportSource preact */
import type { HuntCandidateItem } from "@/api/hunt/types";
import { countFindings, countTasks, type BoardCounts } from "./boardModel";

export interface FindingsStripProps {
  candidates: HuntCandidateItem[];
  /** Null while the candidates have not arrived yet (or the read failed): no 0 is invented. */
  loading: boolean;
  error: string | null;
  tasks: import("@/api/pwnagent/types").PwnAgentTask[];
  /** True when the run is closed: says so under "Tasks done". */
  closed: boolean;
  /** Actions of the same row (buttons): sit at the right, inside the same line. */
  children?: preact.ComponentChildren;
}

const CANDIDATE_CELLS: ReadonlyArray<{ key: "proposed" | "testing" | "confirmed" | "rejected"; label: string; hint: string }> = [
  { key: "proposed", label: "Proposed", hint: "waiting for a test" },
  { key: "testing", label: "Testing", hint: "being validated" },
  { key: "confirmed", label: "Confirmed", hint: "proven with evidence" },
  { key: "rejected", label: "Rejected", hint: "no impact" },
];

/**
 * The bottom row, ONE line tall: the findings of the run (chain candidates
 * per state, the hint in the `title`), the tasks done apart (a bordered
 * divider keeps it from reading as one more finding count) and — in the same
 * row, at the right — the page's actions (tasks & activity, a turn, stop, end
 * run). The tasks-count line the footer used to repeat ("2 needs you · 2
 * working…") is gone: the board already says it.
 *
 * While the candidates are loading or could not be read the numbers are "-"
 * and the failure is written out.
 */
export function FindingsStrip({ candidates, loading, error, tasks, closed, children }: FindingsStripProps) {
  const counts = countFindings(candidates);
  const taskCounts: BoardCounts = countTasks(tasks);
  const pending = loading || error !== null;
  return (
    <section
      aria-label="Findings"
      data-findings-strip="true"
      class="flex flex-none items-center gap-x-3 overflow-hidden border-t border-neutral-800 bg-neutral-900 px-3 py-1.5"
    >
      <span class="flex-none text-[10px] font-semibold uppercase tracking-wider text-muted-500">
        Findings
      </span>
      {CANDIDATE_CELLS.map((cell) => (
        <span
          key={cell.key}
          class="flex flex-none items-baseline gap-1"
          title={`${cell.label}: ${pending ? "" : counts[cell.key]} ${cell.hint}`}
        >
          <span class="text-sm font-semibold leading-none text-neutral-50">
            {pending ? "-" : counts[cell.key]}
          </span>
          <span class="hidden text-[11px] font-medium text-neutral-300 sm:inline">{cell.label}</span>
        </span>
      ))}
      <span
        class="flex flex-none items-baseline gap-1"
        title={
          error
            ? "Candidates: could not be read"
            : loading
              ? "Candidates: loading."
              : `Candidates: ${counts.total} this run`
        }
      >
        <span class="text-sm font-semibold leading-none text-neutral-50">
          {pending ? "-" : counts.total}
        </span>
        <span class="hidden text-[11px] font-medium text-neutral-300 sm:inline">Candidates</span>
      </span>
      {error && (
        <span class="hidden flex-none text-[11px] text-danger-400 sm:inline" role="status">
          Candidates could not be read
        </span>
      )}
      <span
        class="flex flex-none items-baseline gap-1 border-l border-neutral-800 pl-3"
        title={
          closed
            ? "Tasks done: run closed"
            : taskCounts.discarded > 0
              ? `Tasks done: ${taskCounts.done} done, ${taskCounts.discarded} discarded, not findings`
              : "Tasks done: not findings"
        }
      >
        <span class="text-sm font-semibold leading-none text-neutral-50">{taskCounts.done}</span>
        <span class="hidden text-[11px] font-medium text-neutral-300 sm:inline">Tasks done</span>
        {taskCounts.discarded > 0 && (
          <span class="hidden text-[11px] text-muted-500 md:inline">· {taskCounts.discarded} discarded</span>
        )}
        {closed && <span class="hidden text-[11px] text-muted-500 md:inline">· run closed</span>}
      </span>
      {children !== undefined && (
        <span class="ml-auto flex flex-none items-center gap-2" data-findings-actions="true">
          {children}
        </span>
      )}
    </section>
  );
}
