/** @jsxImportSource preact */
import { useEffect, useState } from "preact/hooks";
import { useModalDialog } from "./useModalDialog";
import { BTN, BTN_PRIMARY, DIALOG_CLS, FIELD_LABEL_CLS, INPUT_CLS } from "./agentsUi";

const TITLE_ID = "agents-turn-title";

export interface TurnDialogProps {
  open: boolean;
  onClose: () => void;
  /** Returns null on success or an error message to show inside the dialog. */
  submit: (reason: string) => Promise<string | null>;
}

/**
 * «Run a turn» small dialog: the optional turn reason lives here instead
 * of taking a permanent line in the run header.
 */
export function TurnDialog({ open, onClose, submit }: TurnDialogProps) {
  const dialogRef = useModalDialog(open, onClose);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setError(null);
    }
  }, [open]);

  const onSubmit = async (event: Event): Promise<void> => {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const message = await submit(reason.trim());
      if (message !== null) {
        setError(message);
        return;
      }
      setReason("");
      onClose();
    } finally {
      setBusy(false);
    }
  };

  return (
    <dialog ref={dialogRef} aria-labelledby={TITLE_ID} class={DIALOG_CLS}>
      <h2 id={TITLE_ID} class="text-sm font-semibold text-neutral-50">
        Run a turn
      </h2>
      <p class="mt-1 text-xs text-neutral-400">
        Queues one agent turn now. The reason is optional and is attached to the turn.
      </p>
      <form onSubmit={onSubmit} class="mt-3 space-y-3">
        <label class={FIELD_LABEL_CLS} for="agents-turn-reason">
          Reason (optional)
          <input
            id="agents-turn-reason"
            type="text"
            value={reason}
            maxLength={300}
            onInput={(event) => setReason(event.currentTarget.value)}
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
            {busy ? "Queuing…" : "Queue turn"}
          </button>
        </div>
      </form>
    </dialog>
  );
}
