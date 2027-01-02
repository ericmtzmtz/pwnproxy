/** @jsxImportSource preact */
import { useId } from "preact/hooks";
import type { AutoScanTone, AutoScanView } from "./proxyState";

/**
 * The auto-scan switch of the Proxy page header.
 *
 * The view decides every word and every tone (`autoScanView`); this component
 * only paints them. It keeps no state of its own: a change is reported up and
 * the server's answer paints it, never the click.
 */

/** The switch track, shared with the plugin switch (`PluginsSection`). */
const SWITCH_BASE =
  "relative inline-flex h-6 w-11 shrink-0 items-center rounded-full border-2 border-transparent transition-colors duration-200 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-400";

/** The label's color, one per tone. */
const LABEL_TONE: Record<AutoScanTone, string> = {
  neutral: "text-neutral-300",
  success: "text-success-300",
  warning: "text-warning-300",
};

export interface AutoScanSwitchProps {
  view: AutoScanView;
  onToggle: (next: boolean) => void;
}

export function AutoScanSwitch({ view, onToggle }: AutoScanSwitchProps) {
  const base = useId();
  const labelId = `${base}-label`;
  const reasonId = `${base}-reason`;
  const errorId = `${base}-error`;

  // Only the sentences that exist right now are linked to the switch.
  const describedBy = [
    labelId,
    view.reason !== null ? reasonId : null,
    view.error !== null ? errorId : null,
  ]
    .filter((id): id is string => id !== null)
    .join(" ");

  const on = view.checked === true;
  // A `null` state paints the track off and dimmed: the switch is not off.
  const unknown = view.checked === null;

  function handleClick() {
    if (view.disabled) return;
    onToggle(!view.checked);
  }

  return (
    <div class="flex flex-col gap-1">
      <div class="flex items-center gap-2 text-sm">
        <span class="whitespace-nowrap text-neutral-200">Auto-scan</span>
        <button
          type="button"
          role="switch"
          aria-label="Auto-scan captured flows"
          aria-checked={view.checked === true}
          aria-disabled={view.disabled ? "true" : undefined}
          aria-busy={view.busy ? "true" : undefined}
          aria-describedby={describedBy}
          onClick={handleClick}
          class={`${SWITCH_BASE} ${on ? "bg-solid" : "bg-neutral-700"} ${
            unknown ? "opacity-50" : ""
          } ${view.disabled ? "cursor-not-allowed" : "cursor-pointer"}`}
        >
          <span
            class={`inline-block h-4 w-4 transform rounded-full bg-knob shadow transition-transform duration-200 ${
              on ? "translate-x-6" : "translate-x-1"
            }`}
          />
        </button>
        <span id={labelId} class={LABEL_TONE[view.tone]}>
          {view.label}
        </span>
      </div>
      {view.reason !== null && (
        <p id={reasonId} role="status" class="text-xs text-warning-300">
          {view.reason}
        </p>
      )}
      {view.error !== null && (
        <p id={errorId} role="alert" class="text-xs text-danger-300">
          {view.error}
        </p>
      )}
    </div>
  );
}
