/** @jsxImportSource preact */
import { useEffect, useRef, useState } from "preact/hooks";
import { PwnAgentRequestError, PwnAgentRunControlError } from "@/api/pwnagent/calls";
import { getRunLimits, patchRunLimits } from "@/api/pwnagent/limits/calls";
import type { RunLimitsResponse } from "@/api/pwnagent/limits/types";
import type { PwnAgentRunItem, PwnAgentRunResponse } from "@/api/pwnagent/types";
import { isRunLimitsResponse, fieldKey, type RunLimitsDraft } from "./runLimitsModel";
import {
  runChangesFrom,
  runDraftChanged,
  runDraftFrom,
  usedSoFarText,
  validateRunDraft,
} from "./runChangeModel";
import { usageRows } from "./runUsageModel";
import { errorMessage } from "./agentsState";
import { RunModeFields } from "./RunModeFields";
import { useModalDialog } from "./useModalDialog";
import { BTN, BTN_PRIMARY, DIALOG_CLS } from "./agentsUi";

const TITLE_ID = "agents-run-limits-title";

/**
 * The dialog frame: the shared dialog look with NO height cap and NO scroll of
 * its own. The form column inside carries the cap (`max-h-[78vh]`) and the
 * body inside that scrolls, so the footer never scrolls away.
 */
const DIALOG_FRAME_CLS = DIALOG_CLS.replace(" max-h-[85vh]", "").replace(" overflow-y-auto", "");

/** Element ids of the limit fields inside this dialog. */
const FIELDS_ID_PREFIX = "agents-run-limits";

/** Where the `GET /limits` read stands for this open. */
type LimitsState =
  | { kind: "loading" }
  | { kind: "ready"; data: RunLimitsResponse }
  | { kind: "failed" };

/** A limit change that could not be sent, with the run another resume named. */
interface ChangeError {
  text: string;
  otherRunId: string | null;
}

export interface RunLimitsDialogProps {
  open: boolean;
  onClose: () => void;
  /** The run whose limits are edited; its `autonomy` carries limits, usage and state. */
  run: PwnAgentRunItem;
  /** The run still the one on screen, read after an await (a switch drops the answer). */
  isCurrentRun: () => boolean;
  /** A saved change: the `run` of the answer, and whether the run went on. */
  onSaved: (run: PwnAgentRunItem, resumed: boolean) => void;
  onOpenRun: (runId: string) => void;
}

/**
 * «Change limits» of one run (`PATCH /pwnagent/runs/{run_id}/limits`,
 * `docs/api.md` "Run limits and mode"). Reads `GET /limits` for the ranges and
 * fills the fields with THIS run's own limits (`autonomy.limits`), never the
 * saved defaults; a limit the run does not set shows empty and, untouched,
 * neither fails nor travels. Only the fields that changed are sent, all or
 * nothing; `mode` is never sent (the dialog says it cannot be changed).
 *
 * «Save limits» saves and leaves the run as it is; «Save and continue» (only
 * on a paused run) also resumes it, and the server puts the limits back when
 * the resume is refused — its error is shown here as it comes.
 */
export function RunLimitsDialog({
  open,
  onClose,
  run,
  isCurrentRun,
  onSaved,
  onOpenRun,
}: RunLimitsDialogProps) {
  const dialogRef = useModalDialog(open, onClose);
  const [limits, setLimits] = useState<LimitsState>({ kind: "loading" });
  const [start, setStart] = useState<RunLimitsDraft>({ mode: "", values: {} });
  const [draft, setDraft] = useState<RunLimitsDraft>({ mode: "", values: {} });
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [error, setError] = useState<ChangeError | null>(null);
  const [busy, setBusy] = useState(false);
  const [limitsSeq, setLimitsSeq] = useState(0);
  const [focusKey, setFocusKey] = useState<string | null>(null);
  // Every open is a new read: an answer from an earlier open (or from a dialog
  // already closed) is dropped instead of overwriting what is shown.
  const requestSeq = useRef(0);
  // Sync guard: a second click (a double click, or a submit before the button
  // disabled) sends nothing more while one change is in flight.
  const inFlight = useRef(false);
  // Which save is in flight (`false` = «Save limits», `true` = «Save and
  // continue»): only the button that was pressed reads «Saving…».
  const [savingResume, setSavingResume] = useState<boolean | null>(null);
  // Counts the opens: a dialog closed and opened again while a change was in
  // flight is a NEW open, and the late answer of the old one may not close it
  // nor paint its error on it. The change itself still happened, so `onSaved`
  // is reported whenever the run is the one on screen.
  const openSeq = useRef(0);

  // The run's own limits this open started from: the live `autonomy` updates
  // again and again while the dialog is open, and never touch what was typed.
  const ownLimits = run.autonomy?.limits ?? null;
  const paused = (run.autonomy?.state ?? "").trim() === "paused";

  useEffect(() => {
    if (open) {
      setError(null);
      setFieldErrors({});
      setFocusKey(null);
    }
  }, [open]);

  useEffect(() => {
    if (!open) return undefined;
    const seq = ++requestSeq.current;
    // A new open, even when the dialog was only closed and opened again while
    // a change of the old open was in flight.
    openSeq.current += 1;
    setLimits({ kind: "loading" });
    setFieldErrors({});
    setError(null);
    setFocusKey(null);
    let active = true;
    getRunLimits().then(
      (body) => {
        if (!active || requestSeq.current !== seq) return;
        if (!isRunLimitsResponse(body)) {
          setLimits({ kind: "failed" });
          return;
        }
        setLimits({ kind: "ready", data: body });
        // The draft starts from THIS run's own limits, never the defaults of
        // the answer: a limit the run does not set starts empty.
        const fresh = runDraftFrom(body, ownLimits);
        setStart(fresh);
        setDraft(fresh);
      },
      () => {
        if (!active || requestSeq.current !== seq) return;
        setLimits({ kind: "failed" });
      },
    );
    return () => {
      active = false;
    };
    // `ownLimits` is read on the open only: a live update of the run while
    // the dialog is open must not refill (or wipe) what the person typed.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, limitsSeq]);

  /** Ask for the ranges again (the Retry of a failed read). */
  const retryLimits = (): void => setLimitsSeq((n) => n + 1);

  // Put focus on the field an error named, only once it can take it: the
  // change finished (`!busy`), the field is rendered and not disabled. Then
  // the pending key is cleared.
  useEffect(() => {
    if (focusKey === null || busy || limits.kind !== "ready") return;
    const target = document.getElementById(`${FIELDS_ID_PREFIX}-${focusKey}`);
    if (!(target instanceof HTMLElement) || target.hasAttribute("disabled")) return;
    target.focus();
    setFocusKey(null);
  }, [focusKey, busy, limits]);

  const save = async (resume: boolean): Promise<void> => {
    if (inFlight.current || busy || limits.kind !== "ready") return;
    inFlight.current = true;
    setError(null);
    // Which open sent this request: read before any await, compared after.
    const openedAt = openSeq.current;
    try {
      const errors = validateRunDraft(limits.data, start, draft);
      const keys = Object.keys(errors);
      if (keys.length > 0) {
        setFieldErrors(errors);
        setFocusKey(keys[0] ?? null);
        return;
      }
      setFieldErrors({});
      const changed = runChangesFrom(limits.data, start, draft);
      if (Object.keys(changed).length === 0) return;
      setBusy(true);
      setSavingResume(resume);
      const answer: PwnAgentRunResponse = await patchRunLimits(run.id, changed, resume);
      // A late answer of a run the workspace left behind is dropped whole: it
      // never notifies nor applies anything to the run on screen now. An answer
      // of THIS run always reports the change (the server did save it); it only
      // closes the dialog when the open that sent it is still the one on screen
      // — one closed and opened again meanwhile keeps what it has.
      if (!isCurrentRun()) return;
      onSaved(answer.run, resume);
      if (openSeq.current === openedAt) onClose();
    } catch (err) {
      if (!isCurrentRun()) return;
      // The error goes on the open that sent the request; an open closed and
      // re-opened since neither closes nor paints the old one's refusal.
      if (openSeq.current !== openedAt) return;
      if (err instanceof PwnAgentRequestError && err.status === 422) {
        // `422 {detail:{field, message}}`: the server's sentence goes next to
        // its field and focus follows; a field not on screen is the dialog's
        // own error. Nothing typed is lost either way.
        const key = fieldKey(err.field);
        if (key !== null && limits.kind === "ready" && isShownField(limits.data, key)) {
          setFieldErrors({ [key]: errorMessage(err, "The limits were refused.") });
          setFocusKey(key);
          setError(null);
        } else {
          setError({ text: errorMessage(err, "Failed to save the limits."), otherRunId: null });
        }
      } else if (err instanceof PwnAgentRunControlError) {
        // Every `409 {code, text}` and the `403`/`404` text come as they are;
        // `other_run_active` names the run holding the slot.
        setError({ text: err.text, otherRunId: err.code === "other_run_active" ? err.runId : null });
      } else {
        setError({ text: errorMessage(err, "Failed to save the limits."), otherRunId: null });
      }
    } finally {
      inFlight.current = false;
      setBusy(false);
      setSavingResume(null);
    }
  };

  /** Whether *key* is a field this dialog renders: a limit of the loaded answer. */
  function isShownField(data: RunLimitsResponse, key: string): boolean {
    return data.limits.some((entry) => entry.key === key);
  }

  const ready = limits.kind === "ready";
  const loading = limits.kind === "loading";
  const failed = limits.kind === "failed";
  const changed = ready && runDraftChanged(start, draft);
  const actionsDisabled = busy || loading || !changed;
  const usedText: Record<string, string | undefined> = {};
  for (const row of usageRows(run.autonomy ?? null)) {
    usedText[row.key] = usedSoFarText(row.usedText) ?? undefined;
  }

  return (
    // The dialog itself does not scroll (`max-h-*` + `overflow-y-auto` live on
    // the form column inside, like the run state dialog): the fields scroll
    // in the body, and the general error plus the action row stay below,
    // always reachable even when the fields are taller than the viewport.
    <dialog ref={dialogRef} aria-labelledby={TITLE_ID} class={DIALOG_FRAME_CLS}>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          void save(false);
        }}
        class="flex min-h-0 max-h-[78vh] flex-col gap-3"
      >
        {/* `p-1 -m-1`: the scroll box grows 4 px on every side (the frame's
            overflow clips it back), so the fields' shadows and their focus
            edges are never cut at the box border; the negative margin keeps
            the fields aligned with the header and the footer. */}
        <div class="-m-1 flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto p-1">
          <div>
            <h2 id={TITLE_ID} class="text-sm font-semibold text-neutral-50">
              Change limits
            </h2>
            <p class="mt-1 text-xs text-neutral-400">
              Only the limits you change are sent. A limit this run does not set stays empty.
            </p>
          </div>
          {failed && (
            <div
              role="status"
              data-limits-unavailable="true"
              class="flex flex-wrap items-center gap-2 rounded-md border border-warning-700 bg-warning-900/20 px-3 py-2 text-xs text-neutral-100"
            >
              <span class="min-w-0 flex-1 break-words">
                Could not load the limits. Nothing was changed.
              </span>
              <button type="button" class={BTN} onClick={retryLimits}>
                Retry
              </button>
            </div>
          )}
          {loading && (
            <p class="text-xs text-neutral-400" data-limits-loading="true">
              Loading limits…
            </p>
          )}
          {ready && (
            <>
              <RunModeFields
                data={limits.data}
                draft={draft}
                errors={fieldErrors}
                onChange={(next) => {
                  setDraft(next);
                  setFieldErrors({});
                }}
                disabled={busy}
                idPrefix={FIELDS_ID_PREFIX}
                limitsOpen
                onLimitsOpenChange={() => {}}
                fieldsOnly
                usedText={usedText}
              />
              <p class="text-xs text-neutral-400" data-mode-immutable="true">
                The mode cannot be changed after the run starts.
              </p>
            </>
          )}
        </div>
        {error !== null && (
          <div
            role="alert"
            data-limits-error="true"
            class="flex flex-none flex-wrap items-center gap-2 break-words rounded-md border border-danger-800 bg-danger-900/20 px-3 py-2 text-xs text-danger-300"
          >
            <span class="min-w-0 flex-1 break-words">{error.text}</span>
            {error.otherRunId !== null && (
              <button
                type="button"
                class={BTN_PRIMARY}
                onClick={() => {
                  const target = error.otherRunId;
                  if (target === null) return;
                  onClose();
                  onOpenRun(target);
                }}
              >
                Open that run
              </button>
            )}
          </div>
        )}
        <div class="flex flex-none flex-wrap items-center justify-end gap-2">
          <button type="button" class={BTN} onClick={onClose}>
            Cancel
          </button>
          {/* The form's one submit: Enter in a text field saves, the browser's
              own form submission — no `onClick` of its own to send twice. */}
          <button
            type="submit"
            class={paused ? BTN : BTN_PRIMARY}
            disabled={actionsDisabled}
          >
            {savingResume === false ? "Saving…" : "Save limits"}
          </button>
          {paused && (
            <button
              type="button"
              class={BTN_PRIMARY}
              disabled={actionsDisabled}
              onClick={() => void save(true)}
            >
              {savingResume === true ? "Saving…" : "Save and continue"}
            </button>
          )}
        </div>
      </form>
    </dialog>
  );
}
