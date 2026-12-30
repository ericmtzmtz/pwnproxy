/** @jsxImportSource preact */
import { useEffect, useState } from "preact/hooks";
import { closeHuntRun } from "@/api/hunt/calls";
import type { HuntRunCloseStatus, HuntRunItem } from "@/api/hunt/types";
import { errorMessage, runStatusLabel } from "./agentsState";
import { useModalDialog } from "./useModalDialog";
import { BTN, BTN_PRIMARY, DIALOG_CLS, FIELD_LABEL_CLS, INPUT_CLS } from "./agentsUi";

const TITLE_ID = "agents-end-run-title";

const OUTCOMES: Array<{ value: HuntRunCloseStatus; label: string }> = [
  { value: "completed", label: "Completed" },
  { value: "failed", label: "Failed" },
  { value: "stopped_on_proof", label: "Stopped on proof" },
];

export interface EndRunDialogProps {
  open: boolean;
  runId: string;
  /** Readable run title shown in the question (never the run id). */
  runTitleText: string;
  onClose: () => void;
  onClosed: (run: HuntRunItem) => void | Promise<void>;
}

/**
 * «End this run?» dialog: records how the run ended (`completed`, `failed`
 * or `stopped_on_proof`) plus an optional summary through
 * `POST /hunt/runs/{run_id}/close`. `409` when the run is already
 * terminal and `404` for an unknown run are both shown inside the dialog.
 */
export function EndRunDialog({
  open,
  runId,
  runTitleText,
  onClose,
  onClosed,
}: EndRunDialogProps) {
  const dialogRef = useModalDialog(open, onClose);
  const [outcome, setOutcome] = useState<HuntRunCloseStatus>("completed");
  const [summary, setSummary] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setOutcome("completed");
      setSummary("");
      setError(null);
    }
  }, [open, runId]);

  const onSubmit = async (event: Event): Promise<void> => {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const text = summary.trim();
      const closed = await closeHuntRun(runId, {
        status: outcome,
        ...(text ? { summary: text } : {}),
      });
      await onClosed(closed);
      onClose();
    } catch (err) {
      setError(errorMessage(err, "Failed to end the run."));
    } finally {
      setBusy(false);
    }
  };

  return (
    <dialog ref={dialogRef} aria-labelledby={TITLE_ID} class={DIALOG_CLS}>
      <h2 id={TITLE_ID} class="text-sm font-semibold text-neutral-50">
        End this run?
      </h2>
      <p class="mt-1 break-words text-sm text-neutral-100">{runTitleText}</p>
      <p class="mt-1 text-xs text-neutral-400">
        Closing a run stops all further turns. This cannot be undone.
      </p>
      <form onSubmit={onSubmit} class="mt-3 space-y-3">
        <fieldset>
          <legend class={FIELD_LABEL_CLS}>Outcome</legend>
          <div class="mt-1.5 space-y-1.5">
            {OUTCOMES.map((item) => (
              <label key={item.value} class="flex items-center gap-2 text-sm text-neutral-200">
                <input
                  type="radio"
                  name="agents-end-outcome"
                  value={item.value}
                  checked={outcome === item.value}
                  onChange={() => setOutcome(item.value)}
                />
                {item.label}
              </label>
            ))}
          </div>
        </fieldset>
        <label class={FIELD_LABEL_CLS} for="agents-end-summary">
          Summary (optional)
          <textarea
            id="agents-end-summary"
            rows={3}
            value={summary}
            onInput={(event) => setSummary(event.currentTarget.value)}
            class={`${INPUT_CLS} mt-1`}
          />
        </label>
        {error !== null && (
          <p
            role="alert"
            class="break-words rounded-md border border-danger-800 bg-danger-900/20 px-3 py-2 text-xs text-danger-300"
          >
            {error}
          </p>
        )}
        <div class="flex justify-end gap-2 pt-1">
          <button type="button" class={BTN} onClick={onClose}>
            Cancel
          </button>
          <button type="submit" class={BTN_PRIMARY} disabled={busy}>
            {busy ? "Closing…" : `End run as ${runStatusLabel(outcome)}`}
          </button>
        </div>
      </form>
    </dialog>
  );
}
