/** @jsxImportSource preact */
import type { PwnAgentTurn } from "@/api/pwnagent/types";
import { LINK_BTN } from "./agentsUi";
import { orchestratorState } from "./boardModel";

export interface OrchestratorStripProps {
  turns: PwnAgentTurn[];
  runStatus: string;
  approvesPending: number;
  terminal: boolean;
  /** Opens the participant and turn detail (participants live there). */
  onOpenDetail: () => void;
  turnsOpen?: boolean;
}

/**
 * Thin strip under the band: the orchestrator's derived state (the last
 * turn), the turn count and the way into the turn detail.
 */
export function OrchestratorStrip({
  turns,
  runStatus,
  approvesPending,
  terminal,
  onOpenDetail,
}: OrchestratorStripProps) {
  const state = orchestratorState(turns, runStatus, approvesPending, terminal);
  return (
    <div class="flex flex-none items-center gap-2 border-b border-neutral-800 bg-neutral-900 px-3 py-1">
      <span
        aria-hidden="true"
        class="inline-flex h-5 w-5 flex-none items-center justify-center rounded-full bg-neutral-800 text-[9px] font-semibold text-neutral-300"
      >
        OR
      </span>
      <span class="flex-none text-xs font-medium text-neutral-200">Orchestrator</span>
      <span class="flex-none text-xs text-primary-300">{state.label}</span>
      {state.error && (
        <span class="min-w-0 truncate text-[11px] text-danger-300" title={state.error}>
          {state.error}
        </span>
      )}
      <span class="ml-auto flex-none text-[11px] text-muted-500">
        {state.turns === 0 ? "No turns yet" : state.turns === 1 ? "1 turn" : `${state.turns} turns`}
      </span>
      <button
        type="button"
        class={`${LINK_BTN} flex-none`}
        onClick={onOpenDetail}
        aria-label="Participants and turns"
      >
        Detail
      </button>
    </div>
  );
}
