/** @jsxImportSource preact */
import { useEffect, useRef, useState } from "preact/hooks";
import { kickPwnAgent } from "@/api/pwnagent/calls";
import { getRolesReadiness } from "@/api/pwnagent/readiness/calls";
import type { HuntRunItem } from "@/api/hunt/types";
import { errorMessage, isActiveRunConflict, newRunBlockNotice } from "./agentsState";
import { settleReadiness, type ReadinessState } from "./readinessModel";
import { useModalDialog } from "./useModalDialog";
import { BTN, BTN_PRIMARY, DIALOG_CLS, FIELD_LABEL_CLS, INPUT_CLS, LINK_BTN } from "./agentsUi";

const TITLE_ID = "agents-new-run-title";

/** The real roles page (`src/pages/agents/roles.astro`). */
const ROLES_HREF = "/agents/roles";

export interface NewRunDialogProps {
  open: boolean;
  onClose: () => void;
  /** The run that holds the single active slot right now, if the list knows it. */
  activeRun: HuntRunItem | null;
  onStarted: (runId: string) => Promise<void>;
  onOpenActive: (runId: string) => void;
  onReloadRuns: () => Promise<void>;
  notify: (message: string) => void;
}

/**
 * «New run» dialog: Title + Goal (both optional, the server accepts an
 * empty kick). The server refuses a kick with `409` while ANY run is live
 * (an external run included), so when the list already knows that run the
 * dialog says so at once and disables Start run; if the `409` arrives
 * anyway the same plain wording shows (never the raw server text) and
 * offers to open the run holding the slot. Any other refusal (e.g. a
 * scope `409`) shows its own detail.
 */
export function NewRunDialog({
  open,
  onClose,
  activeRun,
  onStarted,
  onOpenActive,
  onReloadRuns,
  notify,
}: NewRunDialogProps) {
  const dialogRef = useModalDialog(open, onClose);
  const [title, setTitle] = useState("");
  const [goal, setGoal] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [conflict, setConflict] = useState(false);
  const [readiness, setReadiness] = useState<ReadinessState>({ kind: "loading" });
  // Every open is a new check: an answer from an earlier open (or from a
  // dialog already closed) is dropped instead of overwriting what is shown.
  const requestSeq = useRef(0);

  useEffect(() => {
    if (open) {
      setError(null);
      setConflict(false);
    }
  }, [open]);

  useEffect(() => {
    if (!open) return undefined;
    const seq = ++requestSeq.current;
    setReadiness({ kind: "loading" });
    let active = true;
    getRolesReadiness().then(
      (body) => {
        if (!active || requestSeq.current !== seq) return;
        setReadiness(settleReadiness({ ok: true, body }));
      },
      () => {
        if (!active || requestSeq.current !== seq) return;
        setReadiness(settleReadiness({ ok: false }));
      },
    );
    return () => {
      active = false;
    };
  }, [open]);

  const blocked = activeRun !== null;
  const showBlockNotice = blocked || conflict;
  const blockNotice = newRunBlockNotice(activeRun?.origin);
  // A run already holds the slot: the dialog is about that, so the roles
  // check (which never disables anything) stays out of the way.
  const showReadiness = !blocked;

  const onSubmit = async (event: Event): Promise<void> => {
    event.preventDefault();
    if (busy || blocked) return;
    setBusy(true);
    setError(null);
    setConflict(false);
    try {
      const res = await kickPwnAgent({
        ...(title.trim() ? { title: title.trim() } : {}),
        ...(goal.trim() ? { goal: goal.trim() } : {}),
      });
      setTitle("");
      setGoal("");
      await onStarted(res.run.id);
      onClose();
      notify("Run started.");
    } catch (err) {
      const message = errorMessage(err, "Failed to start a run.");
      if (isActiveRunConflict(message)) {
        setConflict(true);
        setError(null);
        void onReloadRuns();
      } else {
        setError(message);
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <dialog ref={dialogRef} aria-labelledby={TITLE_ID} class={DIALOG_CLS}>
      <h2 id={TITLE_ID} class="text-sm font-semibold text-neutral-50">
        New run
      </h2>
      <p class="mt-1 text-xs text-neutral-400">
        Title and goal are optional. Either one lands as the first chat message of the run.
      </p>
      {showBlockNotice && (
        <div
          role="status"
          class="mt-3 flex flex-wrap items-center gap-2 rounded-md border border-warning-700 bg-warning-900/20 px-3 py-2 text-xs text-neutral-100"
        >
          <span class="min-w-0 flex-1 break-words">{blockNotice}</span>
          {activeRun !== null && (
            <button
              type="button"
              class={BTN_PRIMARY}
              onClick={() => {
                const target = activeRun.id;
                onClose();
                onOpenActive(target);
              }}
            >
              Open that run
            </button>
          )}
        </div>
      )}
      {showReadiness && readiness.kind === "notice" && (
        <div
          role="status"
          data-readiness-notice="true"
          class="mt-3 rounded-md border border-warning-700 bg-warning-900/20 px-3 py-2 text-xs text-neutral-100"
        >
          <p class="font-medium text-warning-200">Some roles a run needs are not ready</p>
          <ul class="mt-1 space-y-1">
            {readiness.roles.map((role) => (
              <li key={role.key} class="break-words" data-readiness-role={role.key}>
                <span class="font-medium">{role.name}</span>
                {role.text !== null && <span> — {role.text}</span>}
              </li>
            ))}
          </ul>
          <a href={ROLES_HREF} class={`${LINK_BTN} mt-2 inline-block`}>
            Open Roles
          </a>
        </div>
      )}
      {showReadiness && readiness.kind === "invalid" && (
        <p class="mt-3 text-xs text-neutral-400" data-readiness-unavailable="true">
          Could not check the roles.
        </p>
      )}
      <form onSubmit={onSubmit} class="mt-3 space-y-3">
        <label class={FIELD_LABEL_CLS} for="agents-new-run-title-input">
          Title
          <input
            id="agents-new-run-title-input"
            type="text"
            value={title}
            maxLength={200}
            onInput={(event) => setTitle(event.currentTarget.value)}
            class={`${INPUT_CLS} mt-1`}
          />
        </label>
        <label class={FIELD_LABEL_CLS} for="agents-new-run-goal-input">
          Goal
          <textarea
            id="agents-new-run-goal-input"
            rows={4}
            value={goal}
            onInput={(event) => setGoal(event.currentTarget.value)}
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
          <button type="submit" class={BTN_PRIMARY} disabled={busy || blocked}>
            {busy ? "Starting…" : "Start run"}
          </button>
        </div>
      </form>
    </dialog>
  );
}
