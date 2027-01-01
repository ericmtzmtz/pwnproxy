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

/**
 * Limits the server stores but does not enforce yet (`limit_guard.py` only
 * compares cost, duration and model calls). The note says so next to them.
 */
const NOT_ENFORCED_KEYS = new Set(["requests_per_host", "idle_turns"]);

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
}

function LimitField({
  entry,
  idPrefix,
  draft,
  errors,
  onChange,
  disabled,
}: {
  entry: RunLimitEntry;
  idPrefix: string;
  draft: RunLimitsDraft;
  errors: Record<string, string>;
  onChange: (draft: RunLimitsDraft) => void;
  disabled: boolean;
}) {
  const id = `${idPrefix}-${entry.key}`;
  const errorText = errors[entry.key] ?? null;
  const errorId = `${id}-error`;
  const hintId = `${id}-hint`;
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
        aria-describedby={errorText !== null ? `${hintId} ${errorId}` : hintId}
        onInput={(event) => {
          const next = event.currentTarget.value;
          onChange({ ...draft, values: { ...draft.values, [entry.key]: next } });
        }}
        class={`${INPUT_CLS} mt-1`}
      />
      <p id={hintId} class="mt-1 text-[11px] text-muted-500">
        {fieldRange(entry)}
        {NOT_ENFORCED_KEYS.has(entry.key) && (
          <span class="ml-1 text-warning-200">Saved, not enforced yet.</span>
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
 * owns the draft and every error.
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
}: RunModeFieldsProps) {
  const modeError = errors.mode ?? null;
  const modeErrorId = `${idPrefix}-mode-error`;
  const limitsId = `${idPrefix}-limits`;
  // The warning belongs to the `yolo` mode the contract names; a mode id the
  // server offered but this component does not know shows only its label.
  const yoloChosen = draft.mode === "yolo";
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
            />
          ))}
        </div>
      </details>
    </div>
  );
}
