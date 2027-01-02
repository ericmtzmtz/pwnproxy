/** @jsxImportSource preact */
import { useEffect, useRef, useState } from "preact/hooks";
import { kickPwnAgent, PwnAgentRequestError } from "@/api/pwnagent/calls";
import { getRunLimits } from "@/api/pwnagent/limits/calls";
import type { RunLimitsResponse } from "@/api/pwnagent/limits/types";
import { getRolesReadiness } from "@/api/pwnagent/readiness/calls";
import type { HuntRunItem } from "@/api/hunt/types";
import { errorMessage, isActiveRunConflict, newRunBlockNotice } from "./agentsState";
import { settleReadiness, type ReadinessState } from "./readinessModel";
import {
  changesFrom,
  draftFrom,
  fieldKey,
  isRunLimitsResponse,
  validateDraft,
  type RunLimitsDraft,
} from "./runLimitsModel";
import { RunModeFields } from "./RunModeFields";
import { historyBody, INITIAL_RUN_HISTORY, type RunHistoryState } from "./runHistoryModel";
import { useModalDialog } from "./useModalDialog";
import { BTN, BTN_PRIMARY, DIALOG_CLS, FIELD_LABEL_CLS, INPUT_CLS, LINK_BTN } from "./agentsUi";

const TITLE_ID = "agents-new-run-title";

/** The real roles page (`src/pages/agents/roles.astro`). */
const ROLES_HREF = "/agents/roles";

/** Shown when mode and limits could not be read: the run still starts. */
const LIMITS_UNAVAILABLE = "Could not load mode and limits. The run uses the saved defaults.";

/** Where the mode and limits state stands for this open. */
type LimitsState =
  | { kind: "loading" }
  | { kind: "ready"; data: RunLimitsResponse }
  | { kind: "failed" };

/** Element ids of the mode and limits fields inside this dialog. */
const FIELDS_ID_PREFIX = "agents-new-run";

/** Ids of the "Earlier runs" checkboxes and their help text. */
const SAME_APP_ID = `${FIELDS_ID_PREFIX}-same-app`;
const SAME_APP_HELP_ID = `${SAME_APP_ID}-help`;
const IGNORE_HISTORY_ID = `${FIELDS_ID_PREFIX}-ignore-history`;
const IGNORE_HISTORY_HELP_ID = `${IGNORE_HISTORY_ID}-help`;
const HISTORY_NOTE_ID = `${FIELDS_ID_PREFIX}-history-note`;

/** What the "Earlier runs" fieldset says under its legend. */
const HISTORY_LINE =
  "By default, agents skip work that earlier runs of this session already finished on the same host.";

const SAME_APP_HELP =
  "Also skip work finished at earlier addresses that differ only in a long ID, like app-a1b2c3d4e5f6.example.com. Use it when a CTF instance restarts. A different domain counts as a new app.";

const IGNORE_HISTORY_HELP =
  "Ignore earlier runs. Agents may repeat work that is already finished.";

/** Why "Same app" is disabled while "Start from scratch" is checked. */
const SAME_APP_DISABLED_NOTE = "Not used: this run starts from scratch.";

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
  const [limits, setLimits] = useState<LimitsState>({ kind: "loading" });
  const [draft, setDraft] = useState<RunLimitsDraft>({ mode: "", values: {} });
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [limitsOpen, setLimitsOpen] = useState(false);
  const [limitsSeq, setLimitsSeq] = useState(0);
  // Both flags of "Earlier runs". Every open starts them false; nothing is
  // remembered across opens, like the chosen mode.
  const [history, setHistory] = useState<RunHistoryState>(INITIAL_RUN_HISTORY);
  // The field the next focus goes to, once the layout it needs exists (a
  // `<details>` opened first, no `disabled` from an in-flight kick, the error
  // rendered). Focusing before that render would be lost in a real browser.
  const [focusKey, setFocusKey] = useState<string | null>(null);
  // Every open is a new check: an answer from an earlier open (or from a
  // dialog already closed) is dropped instead of overwriting what is shown.
  // Readiness and limits keep their own counter so neither can drop the other.
  const requestSeq = useRef(0);
  const limitsRequestSeq = useRef(0);

  useEffect(() => {
    if (open) {
      setError(null);
      setConflict(false);
    }
  }, [open]);

  useEffect(() => {
    if (!open) return undefined;
    const seq = ++limitsRequestSeq.current;
    setLimits({ kind: "loading" });
    setFieldErrors({});
    setLimitsOpen(false);
    setFocusKey(null);
    // A fresh open starts with the default treatment of earlier runs: neither
    // checkbox is carried over from the last one.
    setHistory(INITIAL_RUN_HISTORY);
    let active = true;
    getRunLimits().then(
      (body) => {
        if (!active || limitsRequestSeq.current !== seq) return;
        if (!isRunLimitsResponse(body)) {
          setLimits({ kind: "failed" });
          return;
        }
        setLimits({ kind: "ready", data: body });
        // A fresh open always starts from the server's own defaults: a mode
        // chosen last time (YOLO included) is never carried over.
        setDraft(draftFrom(body));
      },
      () => {
        if (!active || limitsRequestSeq.current !== seq) return;
        setLimits({ kind: "failed" });
      },
    );
    return () => {
      active = false;
    };
  }, [open, limitsSeq]);

  /** Ask for mode and limits again (the Retry of a failed read). */
  const retryLimits = (): void => setLimitsSeq((n) => n + 1);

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
    if (busy || blocked || limits.kind === "loading") return;
    setError(null);
    setConflict(false);
    // A loaded draft is validated against the server's own ranges before any
    // request; nothing the person typed is lost when a field is refused.
    let mode: string | undefined;
    let limitOverrides: Record<string, number> | undefined;
    if (limits.kind === "ready") {
      const errors = validateDraft(limits.data, draft);
      const keys = Object.keys(errors);
      if (keys.length > 0) {
        setFieldErrors(errors);
        if (keys.some((key) => key !== "mode")) setLimitsOpen(true);
        setFocusKey(keys[0]);
        return;
      }
      setFieldErrors({});
      // The mode ALWAYS travels when the limits loaded: the saved default
      // could have changed in another window since it was read, and the
      // person chose the one on screen. Only the limits go when touched.
      const changes = changesFrom(limits.data, draft);
      mode = draft.mode;
      limitOverrides = changes.limits;
    }
    setBusy(true);
    try {
      const res = await kickPwnAgent({
        ...(title.trim() ? { title: title.trim() } : {}),
        ...(goal.trim() ? { goal: goal.trim() } : {}),
        ...(mode !== undefined ? { mode } : {}),
        ...(limitOverrides !== undefined ? { limits: limitOverrides } : {}),
        // Only the flags in true travel: the server defaults a missing one to
        // false, and `ignore_history` drops `same_app` (see historyBody).
        ...historyBody(history),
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
      } else if (err instanceof PwnAgentRequestError && err.status === 422) {
        // A `422 {detail: {field, message}}` names its own field: open Limits
        // and put the server's sentence next to it, without losing the draft.
        // A field that is not on screen (an unknown key, or the limits never
        // loaded) is the dialog's own error instead of nowhere.
        const key = fieldKey(err.field);
        if (key !== null && key !== undefined && limits.kind === "ready" && isShownField(limits.data, key)) {
          setFieldErrors({ [key]: message });
          if (key !== "mode") setLimitsOpen(true);
          setFocusKey(key);
          setError(null);
        } else {
          setError(message);
        }
      } else {
        setError(message);
      }
    } finally {
      setBusy(false);
    }
  };

  /** Whether *key* is a field this dialog renders: `mode` or a loaded limit. */
  function isShownField(data: RunLimitsResponse, key: string): boolean {
    if (key === "mode") return true;
    return data.limits.some((entry) => entry.key === key);
  }

  // Put focus on the field an error named, only once it can take it: the
  // kick finished (`!busy`), the field is rendered and not disabled, and the
  // `<details>` holding a limit is open. Then the pending key is cleared.
  useEffect(() => {
    if (focusKey === null || busy || limits.kind !== "ready") return;
    const isLimit = focusKey !== "mode";
    if (isLimit && !limitsOpen) return;
    const id =
      focusKey === "mode"
        ? `${FIELDS_ID_PREFIX}-mode-${limits.data.mode}`
        : `${FIELDS_ID_PREFIX}-${focusKey}`;
    const target = document.getElementById(id);
    if (!(target instanceof HTMLElement) || target.hasAttribute("disabled")) return;
    target.focus();
    setFocusKey(null);
  }, [focusKey, busy, limits, limitsOpen]);

  const limitsReady = limits.kind === "ready";
  const limitsLoading = limits.kind === "loading";
  const limitsFailed = limits.kind === "failed";
  const startDisabled = busy || blocked || limitsLoading;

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
      {limitsFailed && (
        <div
          role="status"
          data-limits-unavailable="true"
          class="mt-3 flex flex-wrap items-center gap-2 rounded-md border border-warning-700 bg-warning-900/20 px-3 py-2 text-xs text-neutral-100"
        >
          <span class="min-w-0 flex-1 break-words">{LIMITS_UNAVAILABLE}</span>
          <button type="button" class={BTN} onClick={retryLimits}>
            Retry
          </button>
        </div>
      )}
      {limitsLoading && (
        <p class="mt-3 text-xs text-neutral-400" data-limits-loading="true">
          Loading mode and limits…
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
        <fieldset class="min-w-0 space-y-2 rounded-md border border-neutral-800 px-3 py-2">
          <legend class="px-1 text-xs font-medium text-neutral-300">Earlier runs</legend>
          <p class="text-xs text-neutral-400" data-history-line="true">
            {HISTORY_LINE}
          </p>
          <div class="flex items-start gap-2">
            <input
              id={SAME_APP_ID}
              type="checkbox"
              checked={history.sameApp}
              disabled={busy || history.ignoreHistory}
              aria-describedby={history.ignoreHistory ? `${SAME_APP_HELP_ID} ${HISTORY_NOTE_ID}` : SAME_APP_HELP_ID}
              onInput={(event) => {
                const checked = event.currentTarget.checked;
                setHistory((prev) => ({ ...prev, sameApp: checked }));
              }}
              class="mt-0.5 h-3.5 w-3.5 flex-none accent-primary-500 disabled:opacity-50"
            />
            <div class="min-w-0">
              <label for={SAME_APP_ID} class={`${FIELD_LABEL_CLS} cursor-pointer`}>
                Same app at a new address
              </label>
              <p id={SAME_APP_HELP_ID} class="text-xs text-neutral-400">
                {SAME_APP_HELP}
              </p>
              {history.ignoreHistory && (
                <p id={HISTORY_NOTE_ID} data-same-app-disabled="true" class="text-xs text-warning-200">
                  {SAME_APP_DISABLED_NOTE}
                </p>
              )}
            </div>
          </div>
          <div class="flex items-start gap-2">
            <input
              id={IGNORE_HISTORY_ID}
              type="checkbox"
              checked={history.ignoreHistory}
              disabled={busy}
              aria-describedby={IGNORE_HISTORY_HELP_ID}
              onInput={(event) => {
                const checked = event.currentTarget.checked;
                setHistory((prev) => ({ ...prev, ignoreHistory: checked }));
              }}
              class="mt-0.5 h-3.5 w-3.5 flex-none accent-primary-500 disabled:opacity-50"
            />
            <div class="min-w-0">
              <label for={IGNORE_HISTORY_ID} class={`${FIELD_LABEL_CLS} cursor-pointer`}>
                Start from scratch
              </label>
              <p id={IGNORE_HISTORY_HELP_ID} class="text-xs text-neutral-400">
                {IGNORE_HISTORY_HELP}
              </p>
            </div>
          </div>
        </fieldset>
        {limitsReady && (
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
              limitsOpen={limitsOpen}
              onLimitsOpenChange={setLimitsOpen}
            />
            <p class="text-xs text-neutral-400" data-mode-immutable="true">
              The mode cannot be changed after the run starts.
            </p>
          </>
        )}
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
          <button type="submit" class={BTN_PRIMARY} disabled={startDisabled}>
            {busy ? "Starting…" : "Start run"}
          </button>
        </div>
      </form>
    </dialog>
  );
}
