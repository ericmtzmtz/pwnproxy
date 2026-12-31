/** @jsxImportSource preact */
import type { HuntApprovalItem, HuntRunItem } from "@/api/hunt/types";
import type { PwnAgentTask, PwnAgentTurn } from "@/api/pwnagent/types";
import { formatDateTimeShort } from "@/utils/formatTimestamp";
import { ApprovalBanner } from "./ApprovalBanner";
import {
  boardBanner,
  costLabel,
  elapsedSeconds,
  formatDuration,
  requestsBandLabel,
  sortActiveTasks,
  taskStateOf,
  type BannerKind,
} from "./boardModel";
import { runStatusLabel } from "./agentsState";
import { useNow } from "./useNow";

export interface RunBandProps {
  run: HuntRunItem;
  runStatus: string;
  tasks: PwnAgentTask[];
  turns: PwnAgentTurn[];
  loading: boolean;
  terminal: boolean;
  /** True for a PwnAgent run (its own board, chat and turns); false for external/unknown runs. */
  pwnagent: boolean;
  /** Requests sent so far in the run, when the page knows them (else null -> "No data"). */
  totalRequests: number | null;
  pendingApprovals: HuntApprovalItem[];
  canDecideApprovals: boolean;
  decidingId: number | null;
  decisionReasons: Record<number, string>;
  onReasonChange: (approvalId: number, value: string) => void;
  onDecide: (approval: HuntApprovalItem, decision: "approved" | "rejected") => void;
  /** When the band says a task needs the person, opens the first one's detail. */
  onOpenWaitingTask?: (taskId: string) => void;
}

const BAND_TONE: Record<BannerKind, string> = {
  running: "border-l-primary-400",
  approval: "border-l-warning-400 bg-warning-900/20",
  needs_you: "border-l-warning-400 bg-warning-900/20",
  done: "border-l-success-400",
  failed: "border-l-danger-400 bg-danger-900/20",
  stopped: "border-l-neutral-600",
  idle: "border-l-neutral-600",
  empty: "border-l-neutral-600",
};

const TITLE_TONE: Record<BannerKind, string> = {
  running: "text-neutral-50",
  approval: "text-warning-300",
  needs_you: "text-warning-300",
  done: "text-success-300",
  failed: "text-danger-300",
  stopped: "text-neutral-100",
  idle: "text-neutral-50",
  empty: "text-neutral-50",
};

/**
 * The "what is going on now" band: one derived headline, one sub-line, the
 * time/cost/requests on the right and, when an approval is pending, the
 * approval itself (ApprovalBanner keeps its own wording and buttons). The
 * pending approvals are shown here and not repeated elsewhere: the banner
 * replaces the plain band when there is something to decide.
 */
export function RunBand({
  run,
  runStatus,
  tasks,
  turns,
  loading,
  terminal,
  pwnagent,
  totalRequests,
  pendingApprovals,
  canDecideApprovals,
  decidingId,
  decisionReasons,
  onReasonChange,
  onDecide,
  onOpenWaitingTask,
}: RunBandProps) {
  // The band owns its own one-second clock (shared timer): only this band
  // re-renders each second, never the page.
  const nowMs = useNow(pwnagent && !terminal);
  const derived = boardBanner({
    runStatus,
    runSummary: run.summary,
    tasks,
    approvesPending: pendingApprovals.length,
    lastTurn: turns.length > 0 ? turns[turns.length - 1] : null,
    loading,
  });
  // A run that is not ours has no board or turns here: only its status and
  // its approvals can be stated (never a task headline we cannot know).
  const banner: typeof derived = pwnagent
    ? derived
    : derived.kind === "approval"
      ? derived
      : terminal
        ? { kind: derived.kind === "failed" ? "failed" : "done", title: `${runStatusLabel(runStatus)} — external run`, detail: run.summary ?? "Closed by the client that owned it.", approvalNote: null }
        : { kind: "idle", title: `${runStatusLabel(runStatus)} — external run`, detail: "Another agent client drives this run; its board and chat are not shown here.", approvalNote: null };
  const elapsed = elapsedSeconds(run.started_at, terminal ? run.ended_at : null, nowMs);
  // A run that is not ours has no turns, chat or board data here: say so instead of 0.
  const cost = pwnagent ? costLabel(turns) : "No data";
  const requests = requestsBandLabel(totalRequests);
  const range = `${formatDateTimeShort(run.started_at)}${
    run.ended_at ? ` – ${formatDateTimeShort(run.ended_at)}` : " – now"
  }`;
  const showApproval = banner.kind === "approval" && canDecideApprovals && pendingApprovals.length > 0;
  const firstWaiting =
    banner.kind === "needs_you"
      ? sortActiveTasks(tasks).find((task) => taskStateOf(task.status).id === "needs_you") ?? null
      : null;

  return (
    <section
      aria-label="What is going on now"
      data-band-kind={banner.kind}
      class={`flex-none border-b border-l-4 border-neutral-800 ${BAND_TONE[banner.kind]}`}
    >
      <div class="flex flex-col gap-x-4 gap-y-1 px-3 py-2 sm:flex-row sm:items-center">
        <div class="min-w-0 flex-1">
          <div class="flex min-w-0 flex-wrap items-baseline gap-x-2">
            <h1
              class={`min-w-0 truncate text-base font-semibold leading-tight ${TITLE_TONE[banner.kind]}`}
              title={banner.title}
            >
              {banner.title}
            </h1>
            {firstWaiting && onOpenWaitingTask && (
              <button
                type="button"
                class="flex-none rounded-md border border-warning-700 bg-warning-900/20 px-2 py-0.5 text-left text-xs font-medium text-warning-300 hover:bg-warning-900/40 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400"
                onClick={() => onOpenWaitingTask(firstWaiting.id)}
              >
                Open “{firstWaiting.title}”
              </button>
            )}
          </div>
          <p class="mt-0.5 flex min-w-0 flex-wrap items-baseline gap-x-2 text-xs text-neutral-300">
            {banner.detail && <span class="min-w-0 break-words">{banner.detail}</span>}
            <span class="flex-none text-[11px] text-muted-500">
              {runStatusLabel(runStatus)}
              {run.summary && banner.kind === "running" ? ` · ${run.summary}` : ""}
              {` · ${range}`}
            </span>
          </p>
        </div>
        <dl class="flex flex-none flex-wrap items-baseline gap-x-4 gap-y-0.5 text-xs max-sm:w-full">
          <div class="flex items-baseline gap-1.5">
            <dt class="text-muted-500">Elapsed</dt>
            <dd class="font-medium text-neutral-100">{formatDuration(elapsed)}</dd>
          </div>
          <div class="flex items-baseline gap-1.5">
            <dt class="text-muted-500">Cost</dt>
            <dd class="font-medium text-neutral-100">{cost}</dd>
          </div>
          <div class="flex items-baseline gap-1.5">
            <dt class="text-muted-500">Requests</dt>
            <dd class="font-medium text-neutral-100">{requests}</dd>
          </div>
        </dl>
      </div>
      {showApproval && (
        <ApprovalBanner
          approvals={pendingApprovals}
          decidingId={decidingId}
          decisionReasons={decisionReasons}
          onReasonChange={onReasonChange}
          onDecide={onDecide}
        />
      )}
      {banner.kind === "approval" && !canDecideApprovals && (
        <p class="border-t border-warning-700 px-3 py-1.5 text-xs text-neutral-300">
          Pending approval — this run is read-only here.
        </p>
      )}
    </section>
  );
}
