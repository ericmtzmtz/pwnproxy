/** @jsxImportSource preact */
import type { RunLimitEntry, RunLimitsResponse } from "@/api/pwnagent/limits/types";
import {
  fieldRange,
  fieldUnit,
  acceptsDecimals,
  type RunLimitsDraft,
} from "./runLimitsModel";
import { FIELD_LABEL_CLS, INPUT_CLS, LINK_BTN } from "./agentsUi";

/**
 * Notes of the two modes the published contract names. A mode the server
 * offers but this map does not know shows only its label (never an invented
 * description).
 */
const MODE_NOTES: Record<string, string> = {
  ask_me: "The orchestrator decides what it can. Actions that need a person wait for you.",
  yolo: "Nobody is asked. The orchestrator approves or rejects each request; actions that require a person are rejected.",
};

/** What choosing YOLO means, in warning tokens (blocked states are yellow). */
const YOLO_WARNING = "Actions run without asking you. Limits and scope still apply.";

export interface RunModeFieldsProps {
  /** The answer of `GET /limits`: the modes offered and every limit. */
  data: RunLimitsResponse;
  draft: RunLimitsDraft;
  /** Errors keyed by limit key, plus `mode`. */
  errors: Record<string, string>;
  onChange: (draft: RunLimitsDraft) => void;
  disabled?: boolean;
  idPrefix: string;
  limitsOpen: boolean;
  onLimitsOpenChange: (open: boolean) => void;
  /**
   * Render ONLY the limits: no mode radios and no `<details>` around them (the
   * «Change limits» dialog of a run, whose mode is fixed at kick). Every field
   * is on screen then, so a limit error needs nothing opened first.
   */
  fieldsOnly?: boolean;
  /**
   * Extra line shown under a field's own range, keyed by limit key (the
   * «Used so far: …» sentence of the run). Keys with no text show nothing.
   */
  usedText?: Record<string, string | undefined>;
}

function LimitField({
  entry,
  idPrefix,
  draft,
  errors,
  onChange,
  disabled,
  usedText,
}: {
  entry: RunLimitEntry;
  idPrefix: string;
  draft: RunLimitsDraft;
  errors: Record<string, string>;
  onChange: (draft: RunLimitsDraft) => void;
  disabled: boolean;
  usedText?: Record<string, string | undefined>;
}) {
  const id = `${idPrefix}-${entry.key}`;
  const errorText = errors[entry.key] ?? null;
  const errorId = `${id}-error`;
  const hintId = `${id}-hint`;
  const used = usedText?.[entry.key];
  const hasUsed = used !== undefined && used !== "";
  // The range, the «Used so far» sentence and the error all describe the field
  // (`data-used-for` marks the sentence inside the hint paragraph).
  const describedBy = errorText !== null ? `${hintId} ${errorId}` : hintId;
  const value = draft.values[entry.key] ?? "";
  // Only `cost_usd` and the hours-edited duration take decimals on a keyboard.
  const decimal = acceptsDecimals(entry) || entry.key === "duration_s";
  return (
    <div>
      <label class={FIELD_LABEL_CLS} for={id}>
        <span>{entry.label}</span>
        <span class="ml-1 font-normal text-muted-500">({fieldUnit(entry)})</span>
      </label>
      <input
        id={id}
        type="text"
        inputMode={decimal ? "decimal" : "numeric"}
        value={value}
        disabled={disabled}
        aria-invalid={errorText !== null ? "true" : undefined}
        aria-describedby={describedBy}
        onInput={(event) => {
          const next = event.currentTarget.value;
          onChange({ ...draft, values: { ...draft.values, [entry.key]: next } });
        }}
        class={`${INPUT_CLS} mt-1`}
      />
      {/* The range and «Used so far» share one line (wrapping when it does
          not fit). The caveat stays inside this paragraph so
          `aria-describedby` names it too. */}
      <p id={hintId} class="mt-1 text-[11px] text-muted-500">
        {fieldRange(entry)}
        {hasUsed && (
          <>
            {" · "}
            <span data-used-for={entry.key} class="text-neutral-300">
              {used}
            </span>
          </>
        )}
        {/* The server counts every request an agent sends — `replay_flow` and
            `repeater_send`, plus the scans, plugin actions and Cartographer
            runs an agent starts — and never counts what a person launches by
            hand from the Web or the CLI. It is a fact, not a warning, so it
            reads in the hint's own colour and after a « · » like «Used so
            far», never glued to the unit («requests Requests»). */}
        {entry.key === "requests_per_host" && (
          <>
            {" · "}
            <span>Requests you send by hand are not counted.</span>
          </>
        )}
      </p>
      {errorText !== null && (
        <p id={errorId} role="alert" class="mt-1 break-words text-xs text-danger-300">
          {errorText}
        </p>
      )}
    </div>
  );
}

/**
 * Controlled mode and limits fields for a run: native radios inside a
 * `<fieldset>` (labelled by the server) and the limits inside a closed
 * `<details>` «Limits». Reusable by «New run» and by Settings; the caller
 * owns the draft and every error. With `fieldsOnly` the limits render bare
 * (no radios, no `<details>`), for a dialog that only edits a run's limits.
 */
export function RunModeFields({
  data,
  draft,
  errors,
  onChange,
  disabled = false,
  idPrefix,
  limitsOpen,
  onLimitsOpenChange,
  fieldsOnly = false,
  usedText,
}: RunModeFieldsProps) {
  const modeError = errors.mode ?? null;
  const modeErrorId = `${idPrefix}-mode-error`;
  const limitsId = `${idPrefix}-limits`;
  // The warning belongs to the `yolo` mode the contract names; a mode id the
  // server offered but this component does not know shows only its label.
  const yoloChosen = !fieldsOnly && draft.mode === "yolo";
  const limitFields = (
    <div class="space-y-2">
      {data.limits.map((entry) => (
        <LimitField
          key={entry.key}
          entry={entry}
          idPrefix={idPrefix}
          draft={draft}
          errors={errors}
          onChange={onChange}
          disabled={disabled}
          usedText={usedText}
        />
      ))}
    </div>
  );
  if (fieldsOnly) return limitFields;
  return (
    <div class="space-y-3">
      <fieldset aria-describedby={modeError !== null ? modeErrorId : undefined}>
        <legend class={FIELD_LABEL_CLS}>Mode</legend>
        <div class="mt-1 space-y-2">
          {data.modes.map((mode) => {
            const id = `${idPrefix}-mode-${mode.id}`;
            const note = MODE_NOTES[mode.id] ?? null;
            return (
              <label key={mode.id} class="block text-xs text-neutral-200" for={id}>
                <span class="flex items-center gap-2">
                  <input
                    id={id}
                    type="radio"
                    name={`${idPrefix}-mode`}
                    value={mode.id}
                    checked={draft.mode === mode.id}
                    disabled={disabled}
                    onChange={() => onChange({ ...draft, mode: mode.id })}
                  />
                  <span class="font-medium text-neutral-100">{mode.label}</span>
                </span>
                {note !== null && <span class="mt-0.5 block pl-5 text-neutral-300">{note}</span>}
              </label>
            );
          })}
        </div>
        {modeError !== null && (
          <p id={modeErrorId} role="alert" class="mt-1 break-words text-xs text-danger-300">
            {modeError}
          </p>
        )}
      </fieldset>
      {yoloChosen && (
        <p
          role="status"
          data-yolo-warning="true"
          class="rounded-md border border-warning-700 bg-warning-900/20 px-3 py-2 text-xs text-warning-200"
        >
          {YOLO_WARNING}
        </p>
      )}
      <details
        id={limitsId}
        open={limitsOpen}
        onToggle={(event) => onLimitsOpenChange(event.currentTarget.open)}
        class="rounded-md border border-neutral-800 bg-neutral-900 px-3 py-2"
      >
        <summary class={`${LINK_BTN} cursor-pointer select-none`}>Limits</summary>
        <div class="mt-2 space-y-2">
          {data.limits.map((entry) => (
            <LimitField
              key={entry.key}
              entry={entry}
              idPrefix={idPrefix}
              draft={draft}
              errors={errors}
              onChange={onChange}
              disabled={disabled}
              usedText={usedText}
            />
          ))}
        </div>
      </details>
    </div>
  );
}
