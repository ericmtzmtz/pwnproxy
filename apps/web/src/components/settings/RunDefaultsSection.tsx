/** @jsxImportSource preact */
import { useEffect, useRef, useState } from "preact/hooks";
import { getRunLimits, putRunLimits } from "@/api/pwnagent/limits/calls";
import type { RunLimitsResponse } from "@/api/pwnagent/limits/types";
import { PwnAgentRequestError } from "@/api/pwnagent/calls";
import { RunModeFields } from "@/components/agents/RunModeFields";
import {
  changesFrom,
  draftFrom,
  fieldKey,
  isRunLimitsResponse,
  validateDraft,
  type RunLimitsDraft,
} from "@/components/agents/runLimitsModel";
import { BTN, BTN_PRIMARY, PANEL_CLS } from "@/components/agents/agentsUi";

/**
 * "Agent run defaults" in Settings: the mode (Ask me / YOLO) and the limits
 * every NEW run copies at launch. Contract: `docs/api.md`, "Run limits and mode"
 * (`GET`/`PUT /api/v1/pwnagent/limits`).
 *
 * Read with any token; `PUT` needs `full` (a `403` says so and changes
 * nothing). The server decides the modes, their labels, the bounds and the
 * factory value: nothing here computes a range or a default. The section loads
 * once; it never polls — a read happens on mount and on Retry only.
 *
 * A save sends ONLY what differs (`changesFrom`), and the answer of the PUT is
 * what is painted; text typed while the PUT was in flight is kept. A bad number
 * is reported next to its own field and nothing is sent; a `422` naming a
 * field (`mode`, `limits.cost_usd`) lands on that field and takes the focus. A
 * failure never clears what was typed.
 */

type FieldErrors = Record<string, string>;

/** The id prefix of the form; RunModeFields names each input `${prefix}-${key}`. */
const ID_PREFIX = "run-defaults";

function errorText(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback;
}

export function RunDefaultsSection() {
  const [data, setData] = useState<RunLimitsResponse | null>(null);
  const [draft, setDraft] = useState<RunLimitsDraft>({ mode: "", values: {} });
  const [errors, setErrors] = useState<FieldErrors>({});
  const [loadError, setLoadError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [saving, setSaving] = useState(false);
  const [confirmReset, setConfirmReset] = useState(false);
  // Open by default here: the limits are the point of this section.
  const [limitsOpen, setLimitsOpen] = useState(true);

  // Only the newest read is applied; a late answer from an earlier read (or
  // from a closed component) is dropped without touching what is on screen.
  const readTicket = useRef(0);
  const closed = useRef(false);
  // What the person typed since the PUT started: a save never overwrites it.
  const editedDuringSave = useRef(false);
  // The second click on Save is refused before the disabled attribute paints.
  const savingRef = useRef(false);
  // A save error the field must take the focus for: the message is put on
  // screen first, the focus lands in the effect right after that render.
  const focusAfterSave = useRef<string | null>(null);
  const [focusTick, setFocusTick] = useState(0);

  function applyServer(next: RunLimitsResponse, keepDraft: boolean): void {
    const fresh = draftFrom(next);
    // A Retry keeps what the person typed and did not save: a field is
    // overwritten by the server's value only when the person left it at what
    // the server already had. The first read (no draft yet) paints from the
    // server.
    if (keepDraft && draft.mode !== "" && data !== null) {
      const shown = draftFrom(data).values;
      const values: Record<string, string> = { ...fresh.values };
      for (const entry of next.limits) {
        const typed = draft.values[entry.key];
        if (typed !== undefined && typed !== shown[entry.key]) values[entry.key] = typed;
      }
      setData(next);
      setDraft({ mode: draft.mode, values });
    } else {
      setData(next);
      setDraft(fresh);
    }
    setErrors({});
  }

  async function load(): Promise<void> {
    const mine = readTicket.current + 1;
    readTicket.current = mine;
    setLoadError(null);
    try {
      const answer = await getRunLimits();
      if (closed.current || readTicket.current !== mine) return;
      if (!isRunLimitsResponse(answer)) {
        // A body that does not match the contract is not an answer: show the
        // error with its own Retry and keep whatever was already on screen.
        setLoadError("The server answered with an unexpected body.");
        return;
      }
      // A Retry after a save that failed on an unexpected body: the retry reads
      // the saved defaults, so it must not wipe a mode chosen but not saved.
      applyServer(answer, true);
    } catch (err) {
      if (closed.current || readTicket.current !== mine) return;
      // A failure never erases what was already on screen; the error is shown
      // next to it with its own Retry.
      setLoadError(errorText(err, "Could not read the run defaults."));
    } finally {
      if (!closed.current && readTicket.current === mine) setLoaded(true);
    }
  }

  useEffect(() => {
    void load();
    return () => {
      closed.current = true;
    };
  }, []);

  // The focus of a `422`: once the error is next to its field (the render that
  // set it has happened), the field the server named takes it.
  useEffect(() => {
    if (focusTick === 0) return;
    const target = focusAfterSave.current;
    focusAfterSave.current = null;
    if (target === null) return;
    const node = fieldNode(target);
    if (node && typeof node.focus === "function") node.focus();
  }, [focusTick]);

  function onDraftChange(next: RunLimitsDraft): void {
    if (savingRef.current) editedDuringSave.current = true;
    setDraft(next);
    setError(null);
    // Editing again makes the old "Saved." a lie.
    setNotice(null);
    // A field edited again loses the error that was next to it.
    setErrors((prev) => {
      const kept: FieldErrors = {};
      if (prev.mode !== undefined) kept.mode = prev.mode;
      return kept;
    });
  }

  /**
   * The element of a `422` field that takes the focus: only a field that is on
   * screen. `mode` names the radio group, so its first offered radio takes it;
   * a limit key that is not on screen has no node (and no focus).
   */
  function fieldNode(key: string): HTMLElement | null {
    if (typeof document === "undefined") return null;
    if (key === "mode") {
      return (
        (document.querySelector(`input[name="${ID_PREFIX}-mode"]`) as unknown as HTMLElement) ??
        null
      );
    }
    return (document.getElementById(`${ID_PREFIX}-${key}`) as unknown as HTMLElement) ?? null;
  }

  /** One failed save: a `403` says why, a `422` goes to its own field. */
  function showSaveFailure(failure: unknown, fallback: string): void {
    if (failure instanceof PwnAgentRequestError && failure.status === 403) {
      setErrors({});
      setError("Saving needs the full access token.");
      return;
    }
    const named =
      failure instanceof PwnAgentRequestError && failure.status === 422
        ? fieldKey(failure.field)
        : null;
    if (named !== null && fieldNode(named) !== null) {
      focusAfterSave.current = named;
      setErrors({ [named]: errorText(failure, "The server refused this value.") });
      setFocusTick((tick) => tick + 1);
      return;
    }
    // A `422` on a field that is not on screen has nowhere to land: general
    // error with the server's own sentence.
    setErrors({});
    setError(errorText(failure, fallback));
  }

  async function save(): Promise<void> {
    if (data === null || savingRef.current) return;
    // The range check runs BEFORE the diff: `changesFrom` drops an invalid
    // value, so a bad number would otherwise read as "nothing changed" and the
    // click would do nothing at all. A bad number never leaves the page.
    const invalid = validateDraft(data, draft);
    if (Object.keys(invalid).length > 0) {
      setErrors(invalid);
      setError(null);
      // The focus goes to the first field that is wrong, in the order the
      // fields appear (the mode group, then every limit the server sent).
      const first =
        invalid.mode !== undefined
          ? "mode"
          : (data.limits.find((entry) => invalid[entry.key] !== undefined)?.key ?? null);
      if (first !== null) {
        focusAfterSave.current = first;
        setFocusTick((tick) => tick + 1);
      }
      return;
    }
    const changes = changesFrom(data, draft);
    if (Object.keys(changes).length === 0) return;
    savingRef.current = true;
    editedDuringSave.current = false;
    setSaving(true);
    setError(null);
    setNotice(null);
    let answer: RunLimitsResponse | null = null;
    let failure: unknown = null;
    try {
      answer = await putRunLimits(changes);
    } catch (err) {
      failure = err;
    }
    if (closed.current) return;
    savingRef.current = false;
    setSaving(false);
    if (failure !== null) {
      showSaveFailure(failure, "Could not save the run defaults.");
      return;
    }
    if (!isRunLimitsResponse(answer)) {
      // An answer that is not the contract is not an answer: show it where the
      // Retry lives, and never touch what is on screen (what was typed stays).
      setErrors({});
      setLoadError("The server answered with an unexpected body.");
      return;
    }
    // The saved answer is what is painted, unless the person kept typing while
    // the PUT was in flight — then what they typed stays on screen.
    setData(answer);
    if (!editedDuringSave.current) {
      setDraft(draftFrom(answer));
      setErrors({});
    }
    setConfirmReset(false);
    setNotice("Saved.");
  }

  async function restoreFactory(): Promise<void> {
    if (data === null || savingRef.current) return;
    const limits: Record<string, number | null> = {};
    for (const row of data.limits) limits[row.key] = null;
    savingRef.current = true;
    editedDuringSave.current = false;
    setSaving(true);
    setError(null);
    setNotice(null);
    let answer: RunLimitsResponse | null = null;
    let failure: unknown = null;
    try {
      // Only the limits: the mode is not part of restoring the factory values.
      answer = await putRunLimits({ limits });
    } catch (err) {
      failure = err;
    }
    if (closed.current) return;
    savingRef.current = false;
    setSaving(false);
    setConfirmReset(false);
    if (failure !== null) {
      showSaveFailure(failure, "Could not restore the factory limits.");
      return;
    }
    if (!isRunLimitsResponse(answer)) {
      setErrors({});
      setLoadError("The server answered with an unexpected body.");
      return;
    }
    setData(answer);
    if (!editedDuringSave.current) {
      // Restoring changes the limits only: a mode chosen on screen and not
      // saved yet stays chosen, and Save stays on to save it.
      const fresh = draftFrom(answer);
      setDraft({ mode: draft.mode, values: fresh.values });
      setErrors({});
    }
    setNotice("Saved.");
  }

  const dirty = data !== null && Object.keys(changesFrom(data, draft)).length > 0;
  // What is wrong in the draft, reported next to its own field. `changesFrom`
  // drops an invalid value, so an invalid draft ALSO reads as "nothing
  // changed": those sentences are why the Save click is refused without a
  // request. A `422` from the server lands in the same map (it wins).
  //
  // The draft starts blank (`mode: ""`, no values) before the first read
  // lands: there is nothing to validate yet, or every field would paint an
  // error the moment the section mounts.
  const hasDraft = data !== null && draft.mode !== "";
  const invalid = hasDraft && data !== null ? validateDraft(data, draft) : {};
  const fieldErrors: FieldErrors = { ...invalid, ...errors };
  // Save is on when there is something to send; an invalid draft shows its
  // own sentences and its click is refused before any request is made.
  const canSave = dirty || Object.keys(invalid).length > 0;
  // Every SAVED limit already is its factory value: nothing to restore. Read
  // from what the server reported, never from the draft's text.
  const atFactory = data !== null && data.limits.every((entry) => entry.value === entry.default);

  return (
    <section id="agent-run-defaults" class="scroll-mt-6">
      <h2 class="text-sm font-semibold text-neutral-50">Agent run defaults</h2>
      <p class="mt-1 max-w-prose text-xs text-muted-500">
        Used by new runs. Runs that already exist keep their own mode and limits.
      </p>

      {!loaded ? (
        <p class="mt-2 text-xs text-muted-500" role="status" aria-busy="true">
          Loading…
        </p>
      ) : (
        <>
          {loadError !== null ? (
            <div
              role="alert"
              class="mt-2 rounded-md border border-danger-800 bg-danger-900/20 px-3 py-2"
            >
              <p class="text-xs font-medium text-danger-300">Run defaults unavailable</p>
              <p class="mt-0.5 text-xs text-neutral-300">{loadError}</p>
              <button
                type="button"
                onClick={() => {
                  void load();
                }}
                class={`mt-1.5 ${BTN}`}
              >
                Retry
              </button>
            </div>
          ) : null}

          {error !== null ? (
            <p
              role="alert"
              class="mt-2 rounded-md border border-danger-800 bg-danger-900/20 px-3 py-2 text-xs text-danger-300"
            >
              {error}
            </p>
          ) : null}
          {notice !== null ? (
            <p
              role="status"
              class="mt-2 rounded-md border border-neutral-800 bg-neutral-900 px-3 py-2 text-xs text-neutral-300"
            >
              {notice}
            </p>
          ) : null}

          {data !== null ? (
            <div class="mt-3 space-y-3">
              <div class={PANEL_CLS}>
                <RunModeFields
                  data={data}
                  draft={draft}
                  errors={fieldErrors}
                  onChange={onDraftChange}
                  disabled={saving}
                  idPrefix={ID_PREFIX}
                  limitsOpen={limitsOpen}
                  onLimitsOpenChange={setLimitsOpen}
                />
              </div>

              <div class="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  class={BTN_PRIMARY}
                  disabled={!canSave || saving}
                  onClick={() => {
                    void save();
                  }}
                >
                  {saving ? "Saving…" : "Save"}
                </button>
                <button
                  type="button"
                  class={BTN}
                  disabled={atFactory || saving}
                  onClick={() => setConfirmReset(true)}
                >
                  Restore factory limits
                </button>
              </div>

              {confirmReset ? (
                <div
                  role="group"
                  aria-label="Confirm restoring the factory limits"
                  class={`${PANEL_CLS} space-y-2`}
                >
                  <p class="text-xs text-neutral-300">
                    Restore the factory value of every limit? The mode you chose is not changed.
                  </p>
                  <div class="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      class={BTN_PRIMARY}
                      disabled={saving}
                      onClick={() => {
                        void restoreFactory();
                      }}
                    >
                      Restore limits
                    </button>
                    <button
                      type="button"
                      class={BTN}
                      disabled={saving}
                      onClick={() => setConfirmReset(false)}
                    >
                      Cancel
                    </button>
                  </div>
                </div>
              ) : null}
            </div>
          ) : null}
        </>
      )}
    </section>
  );
}

export default RunDefaultsSection;
