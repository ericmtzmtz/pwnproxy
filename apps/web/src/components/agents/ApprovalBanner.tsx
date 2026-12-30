/** @jsxImportSource preact */
import type { HuntApprovalItem } from "@/api/hunt/types";
import { endpointSummary } from "./agentsState";
import { INLINE_INPUT_CLS, BTN, BTN_PRIMARY } from "./agentsUi";
import { formatDateTimeShort } from "@/utils/formatTimestamp";

export interface ApprovalBannerProps {
  approvals: HuntApprovalItem[];
  decidingId: number | null;
  decisionReasons: Record<number, string>;
  onReasonChange: (approvalId: number, value: string) => void;
  onDecide: (approval: HuntApprovalItem, decision: "approved" | "rejected") => void;
}

/**
 * Pending approvals of the run on screen, one banner each. Shown in the
 * Workspace for both PwnAgent and external runs (approvals stay
 * decidable while the run is live), never in Activity.
 */
export function ApprovalBanner({
  approvals,
  decidingId,
  decisionReasons,
  onReasonChange,
  onDecide,
}: ApprovalBannerProps) {
  if (approvals.length === 0) return null;
  return (
    <div class="flex-none">
      {approvals.map((approval) => {
        const busy = decidingId === approval.id;
        const inputId = `approval-reason-${approval.id}`;
        return (
          <section
            key={approval.id}
            aria-label="Pending approval"
            class="flex flex-wrap items-start gap-3 border-b border-warning-700 bg-warning-900/20 px-3 py-2"
          >
            <svg
              class="mt-0.5 h-5 w-5 flex-none text-neutral-300"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              stroke-width="2"
              stroke-linecap="round"
              stroke-linejoin="round"
              aria-hidden="true"
            >
              <path d="M12 3 2.5 20h19L12 3Z" />
              <path d="M12 10v4M12 17.5h.01" />
            </svg>
            <div class="min-w-0 flex-1">
              <p class="text-xs font-semibold text-neutral-50">
                Approval needed: {endpointSummary(approval.action)}
              </p>
              <p class="mt-0.5 break-words text-xs text-neutral-300">
                {approval.action.reason || "No reason given"}
              </p>
              <p class="mt-0.5 text-[11px] text-muted-500">
                Requested {formatDateTimeShort(approval.requested_at)}
              </p>
            </div>
            <div class="flex flex-wrap items-center gap-2">
              <label class="sr-only" for={inputId}>
                Decision reason for approval {approval.id} (optional)
              </label>
              <input
                id={inputId}
                type="text"
                placeholder="Decision reason (optional)"
                value={decisionReasons[approval.id] ?? ""}
                onInput={(event) => onReasonChange(approval.id, event.currentTarget.value)}
                class={`${INLINE_INPUT_CLS} w-52`}
              />
              <button
                type="button"
                disabled={busy}
                onClick={() => onDecide(approval, "approved")}
                class={BTN_PRIMARY}
              >
                Approve
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => onDecide(approval, "rejected")}
                class={BTN}
              >
                Reject
              </button>
            </div>
          </section>
        );
      })}
    </div>
  );
}
