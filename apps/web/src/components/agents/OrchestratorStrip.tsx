/** @jsxImportSource preact */
import type { PwnAgentTurn } from "@/api/pwnagent/types";
import { LINK_BTN } from "./agentsUi";
import { orchestratorState } from "./boardModel";

export interface OrchestratorLineProps {
  turns: PwnAgentTurn[];
  runStatus: string;
  approvesPending: number;
  terminal: boolean;
  /** Opens the participant and turn detail (participants live there). */
  onOpenDetail: () => void;
  /**
   * The turn's error is already shown elsewhere on screen (the run's failure
   * notice): it is not repeated in this line.
   */
  hideError?: boolean;
}

/**
 * The orchestrator's derived state in the board's toolbar: one truncated
 * line — the last turn's state in words, its error when it failed (unless the
 * failure notice already shows it), the turn count and «Detail» into the
 * participants & turns list. It used to be a strip of its own;
 * the strip is gone and the line lives with the layout controls so the board
 * gets that row back.
 *
 * The text truncates (`min-w-0 truncate` on its own span) and «Detail» is
 * `flex-none`: the button is NEVER clipped at the end of the line.
 */
export function OrchestratorLine({
  turns,
  runStatus,
  approvesPending,
  terminal,
  onOpenDetail,
  hideError = false,
}: OrchestratorLineProps) {
  const state = orchestratorState(turns, runStatus, approvesPending, terminal);
  const error = hideError ? null : state.error;
  // Red is for failures only: the text of a turn that was cancelled is the
  // server's error field but the turn did not fail, so it stays neutral.
  const lastTurn = turns.length > 0 ? turns[turns.length - 1] : null;
  const title = (lastTurn?.state ?? "").trim();
  return (
    <div
      class="flex min-w-0 flex-1 items-baseline gap-1.5 text-[11px] text-neutral-300"
      data-orchestrator-line="true"
    >
      <span class="flex min-w-0 flex-1 items-baseline gap-1.5 truncate">
        <span class="flex-none font-medium text-neutral-400">Orchestrator</span>
        <span class="flex-none text-primary-300" data-orchestrator-state="true">
          {state.label}
        </span>
        {error !== null && (
          <span
            class={`min-w-0 truncate ${title === "failed" ? "text-danger-300" : "text-neutral-300"}`}
            title={error}
          >
            · {error}
          </span>
        )}
        <span class="flex-none text-muted-500">
          · {state.turns === 0 ? "No turns yet" : state.turns === 1 ? "1 turn" : `${state.turns} turns`}
        </span>
      </span>
      <button
        type="button"
        class={`${BTN_DETAIL} flex-none`}
        onClick={onOpenDetail}
        aria-label="Participants and turns"
      >
        Detail
      </button>
    </div>
  );
}

/** The «Detail» link: a neutral, underlined text button with `flex-none` sizing. */
const BTN_DETAIL = `${LINK_BTN} whitespace-nowrap`;
