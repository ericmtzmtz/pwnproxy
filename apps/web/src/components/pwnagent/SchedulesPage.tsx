/** @jsxImportSource preact */
import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { EmptyState } from "@/components/EmptyState";
import { useModalDialog } from "@/components/agents/useModalDialog";
import {
  BTN,
  BTN_DANGER,
  BTN_PRIMARY,
  CHIP_CLS,
  DIALOG_CLS,
  FIELD_LABEL_CLS,
  INPUT_CLS,
  LINK_BTN,
  PANEL_CLS,
  SELECT_CLS,
} from "@/components/agents/agentsUi";
import { whoAmI } from "@/api/auth/calls";
import {
  SchedulesRequestError,
  createSchedule,
  deleteSchedule,
  listSchedules,
  patchSchedule,
} from "@/api/schedules/calls";
import type {
  Schedule,
  ScheduleAction,
  ScheduleKind,
} from "@/api/schedules/types";
import { formatTimestamp } from "@/utils/formatTimestamp";
import { CatalogTabs } from "./CatalogTabs";
import {
  ACTION_WORDS,
  EMPTY_IDS,
  KICK_ACTION_NOTE,
  READ_ONLY_NOTE,
  REFRESH_FAILED_NOTE,
  REFRESH_INTERVAL_MS,
  SCHEDULE_ACTIONS,
  SCHEDULE_KINDS,
  SCHEDULE_RUNTIME_NOTE,
  SCOPE_UNKNOWN_NOTE,
  WEEKDAYS,
  browserTimeZone,
  buildEditPatch,
  buildTogglePatch,
  canWriteWithScope,
  classifyError,
  draftDiffers,
  draftOfSchedule,
  fieldElementId,
  focusTargetIndex,
  isReadOnlyScope,
  lastResultText,
  lastRunFallback,
  newDraft,
  nextRunText,
  removeSchedule,
  rowControlLabel,
  savedNotice,
  scheduleWords,
  syncScheduleList,
  toggleWeekday,
  timeZoneOptions,
  upsertSchedule,
  withUtcZone,
  type FormError,
  type ScheduleDraft,
  type ScopeState,
} from "./schedulesModel";

/** Sentinels that let one list area show its own loading / error state. */
type ListState = "loading" | "ready" | "error";

/** Which dialog is up: the create/edit form, or the delete confirmation. */
type ModalState =
  | { kind: "none" }
  | { kind: "form"; schedule: Schedule | null }
  | { kind: "delete"; schedule: Schedule };

/** The status of a write: `status === null` means no answer (network failure). */
function errorOf(err: unknown): FormError {
  if (err instanceof SchedulesRequestError) return classifyError(err.status, err.message);
  const text = err instanceof Error && err.message ? err.message : "Request failed.";
  return classifyError(null, text);
}

const ERROR_BANNER_CLS =
  "break-words rounded-md border border-danger-800 bg-danger-900/20 px-3 py-2 text-xs text-danger-300";
const NOTICE_BANNER_CLS =
  "break-words rounded-md border border-neutral-800 bg-neutral-900 px-3 py-2 text-xs text-neutral-300";
/** Information the page always carries (the runtime rule): neutral, never yellow. */
const INFO_NOTE_CLS =
  "rounded-md border border-neutral-800 bg-neutral-900/60 px-3 py-2 text-xs text-neutral-300";
/** A warning (a read-only token, the kick action): the only yellow on the page. */
const WARN_NOTE_CLS =
  "rounded-md border border-warning-800/60 bg-warning-900/20 px-3 py-2 text-xs text-warning-300";

/**
 * `/agents/schedules`: the schedules of the ACTIVE session (the clock runs in
 * the API lifespan, per active session). The list is read with any token; a
 * write needs the `full` scope, so an `agent` token sees a read-only page and
 * an unknown scope (`whoAmI()` failed) says so instead of guessing.
 *
 * Every value the server owns (`next_run_at`, `last_run_at`, `last_result`)
 * is painted exactly as sent, and nothing here computes a state from it. The
 * form validates its own shape before sending and shows the server's own
 * `422`/`409`/`503` text when refused, keeping every typed value.
 *
 * Each write owns its own state and applies its own answer by id; a late
 * answer from a row that was already deleted is dropped (the deleted ids are
 * remembered). A visible tab re-reads the list every 30 s and on return.
 */
export function SchedulesPage() {
  const [schedules, setSchedules] = useState<Schedule[]>([]);
  const [listState, setListState] = useState<ListState>("loading");
  const [listError, setListError] = useState<string | null>(null);
  /** `unknown` until `whoAmI()` answers: the page refuses writes and explains. */
  const [scope, setScope] = useState<ScopeState>("unknown");
  const [notice, setNotice] = useState<string | null>(null);
  const [bannerError, setBannerError] = useState<string | null>(null);
  /** A background refresh failed: the list stays, a short note says so. */
  const [refreshError, setRefreshError] = useState<string | null>(null);
  /** The id of a row whose switch is in flight (only that switch is held). */
  const [busyRow, setBusyRow] = useState<string | null>(null);

  const zone = useMemo(() => browserTimeZone(), []);

  const [modal, setModal] = useState<ModalState>({ kind: "none" });
  const [draft, setDraft] = useState<ScheduleDraft>(() => newDraft(zone));
  const [formError, setFormError] = useState<FormError | null>(null);
  /** The field a refused form points at (`aria-invalid`, `aria-describedby`, focused). */
  const [invalidField, setInvalidField] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [deleting, setDeleting] = useState(false);

  // Guards against a double click while a request is in flight: the state
  // flag alone lags one render behind two clicks in the same tick.
  const savingRef = useRef(false);
  const deletingRef = useRef(false);
  const togglingRef = useRef<string | null>(null);
  // Each list read gets a token; an answer for an older token is dropped.
  const loadTokenRef = useRef(0);
  // Every write (toggle, save, delete) bumps this number. A read that started
  // before a write must not replace the row that write answered; a read that
  // starts after it reflects it.
  const writeClockRef = useRef(0);
  // The last known list state, for callbacks that must not be re-created on
  // every list change (a silent refresh says "could not refresh" only when a
  // list is already showing; an empty list keeps its load error).
  const listStateRef = useRef<ListState>("loading");
  listStateRef.current = listState;
  // Ids deleted on this page: a late answer of another write (or a read that
  // started before the delete) must not put the row back.
  const deletedIdsRef = useRef<Set<string>>(new Set());
  // The row a delete just removed, and where it was: focus lands on the row
  // that took its place once the delete dialog has closed and returned focus.
  const pendingFocusRef = useRef<{ index: number; remaining: number } | null>(null);
  const listRef = useRef<HTMLUListElement | null>(null);
  const newButtonRef = useRef<HTMLButtonElement | null>(null);
  const dialogOpen = modal.kind !== "none";
  // The hook keeps the latest callback in a ref, so `closeModal` stays
  // stable and the dialog is never closed mid-write (Escape included).
  const busyRef = useRef(false);
  busyRef.current = saving || deleting;

  const closeModal = useCallback((): void => {
    if (busyRef.current) return;
    setModal({ kind: "none" });
    setFormError(null);
    setInvalidField(null);
  }, []);

  const dialogRef = useModalDialog(dialogOpen, closeModal);

  const canWrite = canWriteWithScope(scope);
  const readOnly = isReadOnlyScope(scope);

  /** A silent re-read: never shows "loading", never closes a dialog, never moves focus. */
  const silentRefresh = useCallback(async (): Promise<void> => {
    const token = ++loadTokenRef.current;
    const clock = writeClockRef.current;
    try {
      const rows = await listSchedules();
      if (token !== loadTokenRef.current) return; // a newer read replaced this one
      if (clock !== writeClockRef.current) return; // a write answered while this read was in flight
      setSchedules(syncScheduleList(rows, deletedIdsRef.current));
      setListState((prev) => (prev === "error" ? "ready" : prev));
      setListError(null);
      setRefreshError(null);
    } catch (err) {
      if (token !== loadTokenRef.current) return;
      if (clock !== writeClockRef.current) return;
      // Keep the list that is already showing; only say it could not refresh.
      if (listStateRef.current === "ready") setRefreshError(REFRESH_FAILED_NOTE);
      else setListError(errorOf(err).text);
    }
  }, []);

  /** The first load and the Retry button: the list area may show "loading". */
  const refresh = useCallback(async (): Promise<void> => {
    const token = ++loadTokenRef.current;
    setListState("loading");
    setListError(null);
    setRefreshError(null);
    try {
      const rows = await listSchedules();
      if (token !== loadTokenRef.current) return; // a newer read replaced this one
      setSchedules(syncScheduleList(rows, deletedIdsRef.current));
      setListState("ready");
    } catch (err) {
      if (token !== loadTokenRef.current) return;
      setListError(errorOf(err).text);
      setListState("error");
    }
  }, []);

  const loadScope = useCallback((): void => {
    whoAmI()
      .then((answer) => setScope(answer.scope))
      .catch(() => setScope("unknown"));
  }, []);

  useEffect(() => {
    loadScope();
  }, [loadScope]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  // Re-read the server-owned cells while the tab is visible: every 30 s and
  // when it becomes visible again. Hidden tabs do neither.
  useEffect(() => {
    const onVisible = (): void => {
      if (document.visibilityState === "visible") void silentRefresh();
    };
    let timer: ReturnType<typeof setInterval> | null = null;
    const arm = (): void => {
      // Only a visible tab keeps a timer; a hidden one re-arms on return
      // (the listener stays, so nothing ticks while the page is hidden).
      if (document.visibilityState === "visible" && timer === null) {
        timer = setInterval(() => void silentRefresh(), REFRESH_INTERVAL_MS);
      } else if (document.visibilityState !== "visible" && timer !== null) {
        clearInterval(timer);
        timer = null;
      }
    };
    const onVisibility = (): void => {
      arm();
      onVisible();
    };
    arm();
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      if (timer !== null) clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [silentRefresh]);

  // Once the delete dialog has closed (and `useModalDialog` returned focus to
  // the button that no longer exists), move focus to the row that took its
  // place, the one before it, or «New schedule» when the list is empty.
  useEffect(() => {
    const pending = pendingFocusRef.current;
    if (pending === null || modal.kind === "delete") return;
    pendingFocusRef.current = null;
    const target = focusTargetIndex(pending.index, pending.remaining);
    // Each row carries two `data-row-control` buttons (Edit and Delete): the
    // first control of the target row is the one to focus.
    const controlsPerRow = 2;
    const controls = listRef.current?.querySelectorAll<HTMLButtonElement>("button[data-row-control]");
    const next =
      target >= 0 && controls ? (controls[target * controlsPerRow] ?? null) : null;
    if (next) next.focus();
    else newButtonRef.current?.focus();
  }, [modal, schedules]);

  const openCreate = (): void => {
    setDraft(newDraft(zone));
    setFormError(null);
    setInvalidField(null);
    setNotice(null);
    setBannerError(null);
    setModal({ kind: "form", schedule: null });
  };

  const openEdit = (schedule: Schedule): void => {
    setDraft(draftOfSchedule(schedule));
    setFormError(null);
    setInvalidField(null);
    setNotice(null);
    setBannerError(null);
    setModal({ kind: "form", schedule });
  };

  const updateDraft = (patch: Partial<ScheduleDraft>): void => {
    setDraft((prev) => ({ ...prev, ...patch }));
    // A fresh refusal names the previous values; it no longer applies.
    if (formError !== null) setFormError(null);
    if (invalidField !== null) setInvalidField(null);
  };

  /** Move focus to the field a local refusal points at (once it is painted). */
  useEffect(() => {
    if (invalidField === null) return;
    const el = document.getElementById(fieldElementId(invalidField));
    if (el instanceof HTMLElement) el.focus();
  }, [invalidField, formError]);

  /** The body to send for the current draft, or the local sentence that stops it. */
  const submitForm = async (event: Event): Promise<void> => {
    event.preventDefault();
    if (savingRef.current) return;
    if (modal.kind !== "form") return;
    if (!canWrite) return;
    const editing = modal.schedule;
    // One validation for both modes; the patch is the same fields minus `enabled`.
    const checked = buildEditPatch(draft);
    if (!checked.ok) {
      // A local refusal: keep every typed value, point at the field, focus it.
      setFormError({ status: null, text: checked.message, offerUtc: false });
      setInvalidField(checked.field);
      return;
    }
    savingRef.current = true;
    setSaving(true);
    setFormError(null);
    setInvalidField(null);
    setBannerError(null);
    setNotice(null);
    try {
      const answer =
        editing !== null && checked.patch !== undefined
          ? await patchSchedule(editing.id, checked.patch)
          : await createSchedule(checked.fields);
      writeClockRef.current += 1;
      deletedIdsRef.current.delete(answer.id);
      setSchedules((prev) => upsertSchedule(prev, answer, deletedIdsRef.current));
      setModal({ kind: "none" });
      setNotice(savedNotice(editing ? "edit" : "create"));
      setRefreshError(null);
    } catch (err) {
      // Keep the draft exactly as typed; only the message changes.
      setFormError(errorOf(err));
    } finally {
      savingRef.current = false;
      setSaving(false);
    }
  };

  const onToggleEnabled = async (schedule: Schedule): Promise<void> => {
    if (!canWrite || togglingRef.current !== null) return;
    togglingRef.current = schedule.id;
    setBusyRow(schedule.id);
    setBannerError(null);
    setNotice(null);
    try {
      const answer = await patchSchedule(schedule.id, buildTogglePatch(!schedule.enabled));
      writeClockRef.current += 1;
      // A toggle that lands after its row was deleted is dropped, never re-added.
      setSchedules((prev) => upsertSchedule(prev, answer, deletedIdsRef.current));
      setRefreshError(null);
    } catch (err) {
      const failure = errorOf(err);
      if (failure.status === 404) {
        // The row is gone on the server: drop it and say so.
        deletedIdsRef.current.add(schedule.id);
        setSchedules((prev) => removeSchedule(prev, schedule.id));
        setBannerError("That schedule no longer exists.");
      } else {
        setBannerError(`Could not change “${scheduleWords(schedule)}”: ${failure.text}`);
        // The list was not touched: what the server last said still shows.
      }
    } finally {
      togglingRef.current = null;
      setBusyRow((prev) => (prev === schedule.id ? null : prev));
    }
  };

  const confirmDelete = async (): Promise<void> => {
    if (deletingRef.current) return;
    if (modal.kind !== "delete") return;
    if (!canWrite) return;
    const target = modal.schedule;
    deletingRef.current = true;
    setDeleting(true);
    setBannerError(null);
    setNotice(null);
    try {
      await deleteSchedule(target.id);
      writeClockRef.current += 1;
      deletedIdsRef.current.add(target.id);
      const index = schedules.findIndex((row) => row.id === target.id);
      const remaining = removeSchedule(schedules, target.id);
      pendingFocusRef.current = { index, remaining: remaining.length };
      setSchedules(remaining);
      setModal({ kind: "none" });
      setNotice(savedNotice("delete"));
      setRefreshError(null);
    } catch (err) {
      const failure = errorOf(err);
      if (failure.status === 404) {
        // Already gone on the server: drop the row, say so.
        writeClockRef.current += 1;
        deletedIdsRef.current.add(target.id);
        const index = schedules.findIndex((row) => row.id === target.id);
        const remaining = removeSchedule(schedules, target.id);
        pendingFocusRef.current = { index, remaining: remaining.length };
        setSchedules(remaining);
        setModal({ kind: "none" });
        setBannerError("That schedule no longer exists.");
      } else {
        setBannerError(`Could not delete “${scheduleWords(target)}”: ${failure.text}`);
        setModal({ kind: "none" });
      }
    } finally {
      deletingRef.current = false;
      setDeleting(false);
    }
  };

  const formTitle = modal.kind === "form" && modal.schedule ? "Edit schedule" : "New schedule";
  const formZones = useMemo(
    () => timeZoneOptions(zone, schedules.map((row) => row.tz)),
    [zone, schedules],
  );

  // Which field a refusal points at: a local validation names its field; a
  // server `422` naming the time zone points at the zone field.
  const invalidFieldId =
    invalidField !== null
      ? fieldElementId(invalidField)
      : formError !== null && formError.offerUtc
        ? "schedule-tz"
        : null;
  const describedBy = (id: string, hintId: string | null = null): string | undefined =>
    [hintId, invalidFieldId === id ? "schedule-form-error" : null].filter(Boolean).join(" ") ||
    undefined;

  return (
    <div>
      <CatalogTabs current="schedules" />
      <div class="mb-6 flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 class="text-xl font-bold text-neutral-50">Schedules</h1>
          <p class="mt-0.5 text-sm text-neutral-400">
            Timed jobs for the active session — a turn, a cartographer pass or a new run.{" "}
            <a href="/agents" class="text-primary-300 hover:underline">
              Back to Agents
            </a>
          </p>
        </div>
        <button
          ref={newButtonRef}
          type="button"
          class={BTN_PRIMARY}
          onClick={openCreate}
          disabled={!canWrite}
          title={readOnly ? READ_ONLY_NOTE : undefined}
        >
          + New schedule
        </button>
      </div>

      <p class={INFO_NOTE_CLS}>
        {SCHEDULE_RUNTIME_NOTE}
      </p>

      {readOnly && <p class={`mt-3 ${WARN_NOTE_CLS}`}>{READ_ONLY_NOTE}</p>}

      {scope === "unknown" && (
        <div
          role="alert"
          class="mt-3 flex flex-wrap items-center justify-between gap-3 rounded-md border border-neutral-800 bg-neutral-900 px-3 py-2"
        >
          <p class="text-xs text-neutral-300">{SCOPE_UNKNOWN_NOTE}</p>
          <button type="button" class={BTN} onClick={loadScope}>
            Retry
          </button>
        </div>
      )}

      {bannerError !== null && (
        <p role="alert" class={`mt-3 ${ERROR_BANNER_CLS}`}>
          {bannerError}
        </p>
      )}
      {notice !== null && (
        <p role="status" class={`mt-3 ${NOTICE_BANNER_CLS}`}>
          {notice}
        </p>
      )}

      <div class="mt-4">
        {listState === "loading" && (
          <p class="text-sm text-neutral-400" role="status" aria-busy="true">
            Loading schedules…
          </p>
        )}

        {listState === "error" && (
          <div
            role="alert"
            class="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-danger-800 bg-danger-900/20 px-4 py-3"
          >
            <p class="text-sm text-danger-300">Could not load schedules: {listError}</p>
            <button type="button" class={BTN} onClick={() => void refresh()}>
              Retry
            </button>
          </div>
        )}

        {listState === "ready" && refreshError !== null && (
          <p role="status" class="mb-3 text-xs text-neutral-400">
            {refreshError}
          </p>
        )}

        {listState === "ready" && schedules.length === 0 && (
          <EmptyState
            compact
            title="No schedules in this session yet."
            hint="A schedule runs a turn, a cartographer pass or a new run at a fixed time. Use “+ New schedule” above to create the first one."
            action={canWrite ? { kind: "button", label: "New schedule", onClick: openCreate } : null}
          />
        )}

        {listState === "ready" && schedules.length > 0 && (
          <ul ref={listRef} class="space-y-3">
            {schedules.map((schedule) => (
              <ScheduleRow
                key={schedule.id}
                schedule={schedule}
                canWrite={canWrite}
                busy={busyRow === schedule.id}
                onToggle={() => void onToggleEnabled(schedule)}
                onEdit={() => openEdit(schedule)}
                onDelete={() => {
                  setNotice(null);
                  setBannerError(null);
                  setModal({ kind: "delete", schedule });
                }}
              />
            ))}
          </ul>
        )}
      </div>

      <dialog ref={dialogRef} aria-labelledby="schedule-dialog-title" class={DIALOG_CLS}>
        {modal.kind === "delete" ? (
          <div>
            <h2 id="schedule-dialog-title" class="text-sm font-semibold text-neutral-50">
              Delete this schedule?
            </h2>
            <p class="mt-2 text-xs text-neutral-300">
              “{scheduleWords(modal.schedule)}” — {ACTION_WORDS[modal.schedule.action]}. It
              stops running for this session right away; this cannot be undone.
            </p>
            {formError !== null && (
              <p role="alert" class={`mt-3 ${ERROR_BANNER_CLS}`}>
                {formError.text}
              </p>
            )}
            <div class="mt-4 flex justify-end gap-2">
              <button type="button" class={BTN} onClick={closeModal} disabled={deleting}>
                Cancel
              </button>
              <button
                type="button"
                class={BTN_DANGER}
                onClick={() => void confirmDelete()}
                disabled={deleting}
              >
                {deleting ? "Deleting…" : "Delete schedule"}
              </button>
            </div>
          </div>
        ) : (
          <form onSubmit={(event) => void submitForm(event)} class="space-y-3">
            <h2 id="schedule-dialog-title" class="text-sm font-semibold text-neutral-50">
              {formTitle}
            </h2>

            <label class={FIELD_LABEL_CLS} for="schedule-action">
              Action
              <select
                id="schedule-action"
                class={`${SELECT_CLS} mt-1 w-full`}
                value={draft.action}
                disabled={saving}
                aria-invalid={invalidFieldId === "schedule-action" ? true : undefined}
                aria-describedby={describedBy("schedule-action")}
                onChange={(event) =>
                  updateDraft({ action: event.currentTarget.value as ScheduleAction })
                }
              >
                {SCHEDULE_ACTIONS.map((action) => (
                  <option key={action} value={action}>
                    {ACTION_WORDS[action]}
                  </option>
                ))}
              </select>
            </label>
            {draft.action === "kick" && (
              <p class={WARN_NOTE_CLS}>{KICK_ACTION_NOTE}</p>
            )}

            <label class={FIELD_LABEL_CLS} for="schedule-kind">
              Repeat
              <select
                id="schedule-kind"
                class={`${SELECT_CLS} mt-1 w-full`}
                value={draft.kind}
                disabled={saving}
                aria-invalid={invalidFieldId === "schedule-kind" ? true : undefined}
                aria-describedby={describedBy("schedule-kind")}
                onChange={(event) => updateDraft({ kind: event.currentTarget.value as ScheduleKind })}
              >
                {SCHEDULE_KINDS.map((kind) => (
                  <option key={kind} value={kind}>
                    {kind === "interval" ? "Every N minutes" : kind === "daily" ? "Daily" : "Weekly"}
                  </option>
                ))}
              </select>
            </label>

            {draft.kind === "interval" ? (
              <label class={FIELD_LABEL_CLS} for="schedule-minutes">
                Minutes
                <input
                  id="schedule-minutes"
                  type="number"
                  min={15}
                  step={1}
                  inputMode="numeric"
                  class={`${INPUT_CLS} mt-1`}
                  value={draft.minutes}
                  disabled={saving}
                  aria-invalid={invalidFieldId === "schedule-minutes" ? true : undefined}
                  aria-describedby={describedBy("schedule-minutes", "schedule-minutes-hint")}
                  onInput={(event) => updateDraft({ minutes: event.currentTarget.value })}
                />
                <span id="schedule-minutes-hint" class="mt-1 block text-[11px] text-neutral-400">
                  At least 15 minutes between runs.
                </span>
              </label>
            ) : (
              <label class={FIELD_LABEL_CLS} for="schedule-time">
                Time (24-hour, in the time zone below)
                <input
                  id="schedule-time"
                  type="time"
                  step={60}
                  class={`${INPUT_CLS} mt-1`}
                  value={draft.time}
                  disabled={saving}
                  aria-invalid={invalidFieldId === "schedule-time" ? true : undefined}
                  aria-describedby={describedBy("schedule-time")}
                  onInput={(event) => updateDraft({ time: event.currentTarget.value })}
                />
              </label>
            )}

            {draft.kind === "weekly" && (
              <fieldset
                id="schedule-weekdays"
                tabindex={-1}
                aria-invalid={invalidFieldId === "schedule-weekdays" ? true : undefined}
                aria-describedby={describedBy("schedule-weekdays")}
                class="space-y-1.5"
              >
                <legend class={FIELD_LABEL_CLS}>Days</legend>
                <div class="flex flex-wrap gap-2">
                  {WEEKDAYS.map((day) => {
                    const on = draft.weekdays.includes(day.iso);
                    return (
                      <label
                        key={day.iso}
                        class={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 text-xs ${
                          on
                            ? "border-primary-700 bg-primary-900/30 text-neutral-100"
                            : "border-neutral-700 text-neutral-300"
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={on}
                          disabled={saving}
                          onChange={() => updateDraft({ weekdays: toggleWeekday(draft.weekdays, day.iso) })}
                          class="h-3.5 w-3.5"
                        />
                        {day.short}
                      </label>
                    );
                  })}
                </div>
              </fieldset>
            )}

            <label class={FIELD_LABEL_CLS} for="schedule-tz">
              Time zone
              <input
                id="schedule-tz"
                type="text"
                list="schedule-tz-options"
                class={`${INPUT_CLS} mt-1 font-mono text-xs`}
                value={draft.tz}
                disabled={saving}
                aria-invalid={invalidFieldId === "schedule-tz" ? true : undefined}
                aria-describedby={describedBy("schedule-tz", "schedule-tz-hint")}
                onInput={(event) => updateDraft({ tz: event.currentTarget.value })}
              />
              <datalist id="schedule-tz-options">
                {formZones.map((name) => (
                  <option key={name} value={name} />
                ))}
              </datalist>
              <span id="schedule-tz-hint" class="mt-1 block text-[11px] text-neutral-400">
                IANA name (default: this browser's zone). UTC always works; named zones need
                the server's zone database.
              </span>
            </label>

            {formError !== null && (
              <div id="schedule-form-error" role="alert" class={ERROR_BANNER_CLS}>
                <p>{formError.text}</p>
                {formError.offerUtc && (
                  <button
                    type="button"
                    class={`${LINK_BTN} mt-1`}
                    onClick={() => updateDraft(withUtcZone(draft))}
                    disabled={saving}
                  >
                    Use UTC
                  </button>
                )}
              </div>
            )}

            <div class="flex justify-end gap-2 pt-1">
              <button type="button" class={BTN} onClick={closeModal} disabled={saving}>
                Cancel
              </button>
              <button
                type="submit"
                class={BTN_PRIMARY}
                disabled={saving || (modal.kind === "form" && modal.schedule !== null && !draftDiffers(draft, modal.schedule))}
              >
                {saving ? "Saving…" : modal.kind === "form" && modal.schedule ? "Save schedule" : "Create schedule"}
              </button>
            </div>
          </form>
        )}
      </dialog>
    </div>
  );
}

interface ScheduleRowProps {
  schedule: Schedule;
  canWrite: boolean;
  busy: boolean;
  onToggle: () => void;
  onEdit: () => void;
  onDelete: () => void;
}

/** One schedule: its words, the zone, next/last run and the server's last_result verbatim. */
function ScheduleRow({ schedule, canWrite, busy, onToggle, onEdit, onDelete }: ScheduleRowProps) {
  const words = scheduleWords(schedule);
  const result = lastResultText(schedule.last_result);
  const disabled = !canWrite || busy;
  return (
    <li class={`${PANEL_CLS} flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between`}>
      <div class="min-w-0 space-y-1.5">
        <div class="flex flex-wrap items-center gap-2">
          <span class="text-sm font-semibold text-neutral-50">{words}</span>
          <span class={CHIP_CLS}>{schedule.tz}</span>
          {!schedule.enabled && <span class={CHIP_CLS}>Disabled</span>}
        </div>
        <p class="text-xs text-neutral-300">{ACTION_WORDS[schedule.action]}</p>
        <dl class="grid grid-cols-[max-content_1fr] gap-x-2 gap-y-0.5 text-xs">
          <dt class="text-neutral-400">Next run</dt>
          <dd class="text-neutral-200">
            {schedule.next_run_at === null ? nextRunText(null) : formatTimestamp(schedule.next_run_at)}
          </dd>
          <dt class="text-neutral-400">Last run</dt>
          <dd class="text-neutral-200">
            {schedule.last_run_at === null
              ? lastRunFallback(null)
              : formatTimestamp(schedule.last_run_at)}
          </dd>
          <dt class="text-neutral-400">Last result</dt>
          <dd class="break-words text-neutral-200">
            {result === null ? "No data" : result}
          </dd>
        </dl>
      </div>
      <div class="flex flex-none flex-wrap items-center gap-2">
        <label class="inline-flex items-center gap-1.5 text-xs text-neutral-300">
          <input
            type="checkbox"
            role="switch"
            checked={schedule.enabled}
            disabled={disabled}
            aria-label={rowControlLabel("toggle", schedule)}
            onChange={onToggle}
            class="h-4 w-4"
          />
          Enabled
        </label>
        <button
          type="button"
          class={BTN}
          onClick={onEdit}
          disabled={disabled}
          data-row-control="edit"
          aria-label={rowControlLabel("edit", schedule)}
        >
          Edit
        </button>
        <button
          type="button"
          class={BTN_DANGER}
          onClick={onDelete}
          disabled={disabled}
          data-row-control="delete"
          aria-label={rowControlLabel("delete", schedule)}
        >
          Delete
        </button>
      </div>
    </li>
  );
}
