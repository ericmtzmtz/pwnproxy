/** @jsxImportSource preact */
/**
 * «Discard this task?» dialog: the ONE way a person discards a task from the
 * Web (board contract section 3). `reason` is optional for a person
 * (1..500 trimmed characters): a blank box sends no `reason` key at all.
 *
 * Mounted with `key={task.id}` by the caller, so another task is another
 * component instance: its draft, its error and any request still on the wire
 * belong to the old instance and cannot reach the new one.
 *
 * A failed call keeps the draft and shows the server's own `detail`. A second
 * submit while the PATCH is on the wire is ignored, and the dialog cannot be
 * dismissed (Cancel, Escape) while it runs so its open state never disagrees
 * with the dialog element.
 */
import { useEffect, useRef, useState } from "preact/hooks";
import type { PwnAgentTask } from "@/api/pwnagent/types";
import { BTN, BTN_DANGER, DIALOG_CLS, FIELD_LABEL_CLS, INPUT_CLS } from "./agentsUi";
import { useModalDialog } from "./useModalDialog";
import { DISCARD_REASON_MAX, reasonTooLong } from "./taskReviewModel";

const TITLE_ID = "agents-discard-title";
const REASON_ID = "agents-discard-reason";

export interface DiscardTaskDialogProps {
  open: boolean;
  task: PwnAgentTask;
  onClose: () => void;
  /** Send the discard; resolves to the server's detail on failure, or null on success. */
  onDiscard: (task: PwnAgentTask, reason: string) => Promise<string | null>;
}

export function DiscardTaskDialog({ open, task, onClose, onDiscard }: DiscardTaskDialogProps) {
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const inFlightRef = useRef(false);
  const aliveRef = useRef(true);
  const reasonRef = useRef<HTMLTextAreaElement | null>(null);

  useEffect(() => {
    aliveRef.current = true;
    return () => {
      aliveRef.current = false;
    };
  }, []);

  // Escape (the dialog's `cancel`) and the backdrop's close are refused while
  // the PATCH is on the wire: the dialog stays open showing «Discarding…».
  const requestClose = (): void => {
    if (inFlightRef.current) return;
    onClose();
  };
  const dialogRef = useModalDialog(open, requestClose);

  // Focus the reason box when the dialog opens (only then, never on a busy
  // flip: re-focusing mid-typing would steal the caret).
  useEffect(() => {
    if (open) reasonRef.current?.focus();
  }, [open]);

  const submit = async (event: Event): Promise<void> => {
    event.preventDefault();
    if (inFlightRef.current) return;
    if (reasonTooLong(reason)) {
      setError(`The reason cannot be longer than ${DISCARD_REASON_MAX} characters.`);
      return;
    }
    inFlightRef.current = true;
    setBusy(true);
    setError(null);
    try {
      const detail = await onDiscard(task, reason);
      if (!aliveRef.current) return;
      if (detail !== null) {
        // Server's own `detail`, draft kept for another try.
        setError(detail);
        return;
      }
      onClose();
    } finally {
      inFlightRef.current = false;
      if (aliveRef.current) setBusy(false);
    }
  };

  return (
    <dialog ref={dialogRef} aria-labelledby={TITLE_ID} data-discard-open={open ? "true" : "false"} class={DIALOG_CLS}>
      <h2 id={TITLE_ID} class="text-sm font-semibold text-neutral-50">
        Discard this task?
      </h2>
      <p class="mt-1 break-words text-sm text-neutral-100">{task.title}</p>
      <p class="mt-1 text-xs text-neutral-400">
        It leaves the open board and never changes state again.
      </p>
      <form onSubmit={submit} class="mt-3 space-y-3">
        <label class={FIELD_LABEL_CLS} for={REASON_ID}>
          Reason (optional)
          <textarea
            id={REASON_ID}
            ref={reasonRef}
            rows={3}
            maxLength={DISCARD_REASON_MAX}
            placeholder="Why this task is being discarded"
            value={reason}
            onInput={(event) => setReason(event.currentTarget.value)}
            class={`${INPUT_CLS} mt-1`}
          />
        </label>
        {error !== null && (
          <p
            role="alert"
            data-discard-error="true"
            class="break-words rounded-md border border-danger-800 bg-danger-900/20 px-3 py-2 text-xs text-danger-300"
          >
            {error}
          </p>
        )}
        <div class="flex justify-end gap-2 pt-1">
          <button type="button" class={BTN} onClick={requestClose} disabled={busy}>
            Cancel
          </button>
          <button type="submit" class={BTN_DANGER} disabled={busy}>
            {busy ? "Discarding…" : "Discard"}
          </button>
        </div>
      </form>
    </dialog>
  );
}
